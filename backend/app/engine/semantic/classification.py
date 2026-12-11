"""Additive, evidence-backed architectural role claims; never mutate semantic facts."""
from collections import Counter, defaultdict
from hashlib import sha256
import ast
import re
from .audit import audit, digest
from ..contracts import ContractError, ident
from ..inventory import snapshot

VERSION='3.0.0-role-claims'
ANNOTATIONS={
 'org.springframework.boot.autoconfigure.SpringBootApplication':'APPLICATION_ENTRY_CONFIGURATION',
 'org.springframework.web.bind.annotation.RestController':'REST_CONTROLLER',
 'org.springframework.stereotype.Controller':'WEB_CONTROLLER',
 'org.springframework.stereotype.Service':'APPLICATION_SERVICE',
 'org.springframework.stereotype.Repository':'DATA_ACCESS',
 'org.springframework.stereotype.Component':'FRAMEWORK_COMPONENT',
 'org.springframework.context.annotation.Configuration':'FRAMEWORK_CONFIGURATION',
 'org.springframework.web.bind.annotation.RestControllerAdvice':'EXCEPTION_ADVICE',
 'org.springframework.web.bind.annotation.ControllerAdvice':'EXCEPTION_ADVICE',
 'org.springframework.messaging.handler.annotation.MessageMapping':'MESSAGE_HANDLER',
 'org.springframework.context.event.EventListener':'EVENT_LISTENER',
 'org.springframework.transaction.event.TransactionalEventListener':'EVENT_LISTENER',
 'jakarta.persistence.Entity':'PERSISTENCE_MODEL', 'javax.persistence.Entity':'PERSISTENCE_MODEL',
 'jakarta.persistence.Embeddable':'PERSISTENCE_MODEL','javax.persistence.Embeddable':'PERSISTENCE_MODEL',
 **{'org.springframework.web.bind.annotation.'+x:'HTTP_HANDLER' for x in ('GetMapping','PostMapping','PutMapping','DeleteMapping','PatchMapping','RequestMapping')},
}
BASES={
 'org.springframework.data.jpa.repository.JpaRepository':'DATA_ACCESS',
 'org.springframework.data.repository.CrudRepository':'DATA_ACCESS',
 'org.springframework.data.repository.Repository':'DATA_ACCESS',
 'org.springframework.data.repository.PagingAndSortingRepository':'DATA_ACCESS',
 'org.springframework.web.filter.OncePerRequestFilter':'HTTP_FILTER',
 'org.springframework.security.core.userdetails.UserDetailsService':'AUTHENTICATION_INTEGRATION',
 'org.springframework.web.socket.config.annotation.WebSocketMessageBrokerConfigurer':'MESSAGE_CONFIGURATION',
}
TYPES={'class','interface','record','enum','annotation_type'}
# Mask strings/comments, preserving offsets; do not interpret raw source as a role.
MASK=re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/')

def java_offset(data,offset):
    return len(data[:2*offset].decode('utf-16-le'))

def classify(report,root):
    # Require a fresh integrity audit before publishing role claims.
    checked=report.get('semantic_audit') or audit(report,root)
    if checked['status']!='PASS':raise ContractError('Classification requires valid semantic facts')
    files={f['path']:f for f in report['files']}; symbols={s['id']:s for s in report['symbols']}
    claims={}; by_file=defaultdict(list); refs=defaultdict(list)
    for s in symbols.values():by_file[s['evidence']['file']].append(s)
    for r in report['references']:refs[r['evidence']['file']].append(r)
    def add(subject,kind,role,status,evidence,rule,support=(),detail=None):
        key=(kind,subject,role,status,rule,tuple(support),evidence['file'],evidence.get('line'),evidence.get('column'))
        cid=ident('role',report['project_id'],*key)
        claims[cid]={'id':cid,'subject_id':subject,'subject_kind':kind,'role':role,'status':status,'rule':rule,'evidence':evidence,'support_fact_ids':list(support),'detail':detail}
    def fileid(p):return ident('classification-file',report['project_id'],p)
    def sev(s):return s['evidence']
    def inherited(s,role,status,r,rule,detail=None):add(s['id'],'symbol',role,status,r['evidence'],rule,[r['id']],detail)
    for p,f in files.items():
        if f['role']!='UNKNOWN':add(fileid(p),'file',f['role'],'CANDIDATE',{'file':p,'line':None,'column':None,'end_line':None,'method':'inventory_path'},'inventory_path_hint')
    for s in symbols.values():
        if s['source_set']=='TEST':add(s['id'],'symbol','TEST','CANDIDATE',sev(s),'source_set_hint',[s['id']])
        if s['source_set']=='BUILD':add(s['id'],'symbol','BUILD_CONFIGURATION','CANDIDATE',sev(s),'source_set_hint',[s['id']])
    for p,rs in refs.items():
        if files[p]['language']!='Java':continue
        data=(root/p).read_bytes()
        if sha256(data).hexdigest()!=files[p]['sha256']:raise ContractError('Source changed during classification')
        text=data.decode('utf-8'); utf16=text.encode('utf-16-le'); lines=text.splitlines(keepends=True); offsets=[0]
        for line in lines:offsets.append(offsets[-1]+len(line))
        masked=MASK.sub(lambda m:' '*len(m[0]),text)
        imports=[r for r in rs if r['kind']=='IMPORT' and r['spelling']]
        for r in rs:
            s=symbols.get(r['caller_id']);start=r.get('start_offset_utf16');end=r.get('end_offset_utf16')
            if not s or s['origin']=='GENERATED' or r['kind']!='TYPE_USE' or start is None or end is None:continue
            a,b=java_offset(utf16,start),java_offset(utf16,end)
            # Header role only: use declaration start and reject body / parameter annotations.
            e=sev(s); line=lines[e['line']-1]; off=offsets[e['line']-1]+len(line.encode()[:e['column']-1].decode())
            if a<off:continue
            prefix=masked[off:a]; token=masked[a:b]
            if not re.fullmatch(r'[\w.$]+',token):continue
            annotation=bool(re.search(r'@\s*$',prefix))
            if s['kind'] in TYPES:
                if annotation:
                    if re.search(r'\b(?:class|interface|record|enum)\s+'+re.escape(s['name'])+r'\b',prefix):continue
                elif not re.search(r'\b(?:extends|implements)\s*$',prefix) or '{' in prefix:continue
            elif s['kind']=='method':
                if not annotation or re.search(r'\b'+re.escape(s['name'])+r'\s*\(',prefix):continue
            else:continue
            rules=ANNOTATIONS if annotation else BASES
            q=r.get('target_qualified_name'); support=[r['id']]; status='STATIC_RESOLVED'
            if r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL' and q in rules:
                rule='compiler_bound_annotation' if annotation else 'compiler_bound_supertype'
            elif r['status']=='UNRESOLVED':
                # Missing dependency: explicit qualified spelling or import is a hypothesis only.
                options=[]
                for fq in rules:
                    if token==fq:options.append((fq,None))
                    elif token==fq.rsplit('.',1)[-1]:
                        for imp in imports:
                            if imp['spelling'] in (fq,fq.rsplit('.',1)[0]+'.*'):options.append((fq,imp['id']))
                names={x[0] for x in options}
                if len(names)!=1:continue
                q=next(iter(names));support.extend(sorted({i for _,i in options if i}));status='CANDIDATE';rule='unresolved_framework_import_hint'
            else:continue
            # RequestMapping on a class is not a handler declaration.
            if rules[q]=='HTTP_HANDLER' and s['kind']!='method':continue
            if rules[q] in {'MESSAGE_HANDLER','EVENT_LISTENER'} and s['kind']!='method':continue
            add(s['id'],'symbol',rules[q],status,r['evidence'],rule,support,q)
    http=set()
    for r in report['references']:
        if r['language'] not in {'TypeScript','JavaScript'}:continue
        s=symbols.get(r['caller_id']); q=r.get('target_qualified_name') or '';artifact=r.get('dependency_artifact') or {}
        if r['kind']=='JSX_COMPONENT' and r['status']=='STATIC_RESOLVED':
            for tid in r['target_ids']:
                add(tid,'symbol','JSX_COMPONENT','STATIC_RESOLVED',r['evidence'],'compiler_bound_jsx_use',[r['id']])
        if not s or r['kind']!='CALL' or r['status']!='EXTERNAL':continue
        if r['ownership']=='STANDARD_LIBRARY' and q=='fetch' and r['spelling']=='fetch':
            inherited(s,'HTTP_CLIENT','STATIC_RESOLVED',r,'browser_fetch_declaration');http.add(s['id'])
        if r['ownership']=='EXTERNAL' and artifact.get('name')=='@stomp/stompjs':
            inherited(s,'MESSAGING_CLIENT','STATIC_RESOLVED',r,'registered_stomp_call',artifact['name'])
    for r in report['references']:
        s=symbols.get(r['caller_id'])
        if s and r['kind']=='CALL' and r['status']=='STATIC_RESOLVED' and any(t in http for t in r['target_ids']):
            inherited(s,'HTTP_CLIENT_CALLER','STATIC_RESOLVED',r,'direct_call_to_http_client')
    # Python: top-level import/constructor/decorator syntax only, candidate not runtime proof.
    for p,ss in by_file.items():
        if files[p]['language']!='Python':continue
        data=(root/p).read_bytes()
        if sha256(data).hexdigest()!=files[p]['sha256']:raise ContractError('Source changed during classification')
        try:tree=ast.parse(data)
        except (SyntaxError,ValueError):continue
        binds=defaultdict(list)
        for n in tree.body:
            if isinstance(n,ast.ImportFrom) and n.level==0:
                for a in n.names:binds[a.asname or a.name].append((n.module+'.'+a.name,n))
            elif isinstance(n,ast.Import):
                for a in n.names:binds[a.asname or a.name.split('.')[0]].append((a.name,n))
            elif isinstance(n,ast.Assign):
                for t in n.targets:
                    if isinstance(t,ast.Name):binds[t.id].append((n.value,n))
            elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):binds[n.name].append((None,n))
        def fullname(n):
            if isinstance(n,ast.Name) and len(binds[n.id])==1 and isinstance(binds[n.id][0][0],str):return binds[n.id][0][0]
            if isinstance(n,ast.Attribute):
                base=fullname(n.value);return base+'.'+n.attr if base else None
        def ev(n):return {'file':p,'line':n.lineno,'column':n.col_offset+1,'end_line':n.end_lineno,'method':'python_ast_decorator_hint'}
        for n in tree.body:
            if not isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):continue
            matches=[s for s in ss if s['name']==n.name and s['owner_id'] is None and sev(s)['line']==n.lineno]
            if len(matches)!=1:continue
            s=matches[0]
            for d in n.decorator_list:
                f=d.func if isinstance(d,ast.Call) else d
                q=fullname(f)
                if isinstance(n,ast.ClassDef) and q=='dataclasses.dataclass':add(s['id'],'symbol','DATACLASS','CANDIDATE',ev(d),'python_imported_decorator_hint',[s['id']],q)
                if isinstance(f,ast.Attribute) and isinstance(f.value,ast.Name) and f.attr in {'get','post','put','patch','delete','route','websocket','api_route'} and len(binds[f.value.id])==1:
                    val,_=binds[f.value.id][0]
                    if isinstance(val,ast.Call) and fullname(val.func) in {'fastapi.FastAPI','fastapi.APIRouter','flask.Flask','flask.Blueprint'}:
                        add(s['id'],'symbol','HTTP_ROUTE_CANDIDATE' if f.attr!='websocket' else 'WEBSOCKET_ROUTE_CANDIDATE','CANDIDATE',ev(d),'python_router_decorator_hint',[s['id']],fullname(val.func))
    if snapshot(root)[0]!=report['source_snapshot']:raise ContractError('Source changed during classification')
    rows=sorted(claims.values(),key=lambda c:c['id']); grouped=defaultdict(list)
    for c in rows:
        if c['subject_kind']=='symbol':grouped[c['subject_id']].append(c['id'])
    classifications=[{'symbol_id':s['id'],'ownership':s['ownership'],'origin':s['origin'],'source_set':s['source_set'],'role_claim_ids':grouped[s['id']],'responsibility_status':('STATIC_RESOLVED' if any(claims[c]['status']=='STATIC_RESOLVED' for c in grouped[s['id']]) else 'CANDIDATE') if grouped[s['id']] else 'UNKNOWN','business_criticality':'UNKNOWN'} for s in sorted(symbols.values(),key=lambda s:s['id'])]
    return {'version':VERSION,'semantic_fact_digest':checked['fact_digest'],'counts':{'symbols':len(symbols),'symbols_with_role_claims':sum(bool(x['role_claim_ids']) for x in classifications),'unknown_symbols':sum(not x['role_claim_ids'] for x in classifications),'claims':len(rows),'by_status':dict(Counter(c['status'] for c in rows)),'by_role':dict(Counter(c['role'] for c in rows))},'digest':digest([rows,classifications]),'claims':rows,'symbols':classifications,'limitations':['Static role claims identify a declaration or observed use, not business logic, criticality or runtime behavior. Candidate import/path/decorator hints may be wrong.','Only direct selected annotations, direct first supertype, JSX use, fetch/STOMP calls, and selected Python decorator patterns are recognized. DTO and indirect callback roles remain unknown.','Origin and ownership copied from semantic index; project membership is not authorship. Generated members have no inherited business responsibility.']}
