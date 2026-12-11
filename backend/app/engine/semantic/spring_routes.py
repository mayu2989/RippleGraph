"""Spring direct annotation declarations, not a runtime route registry."""
import base64
from collections import Counter, defaultdict
import re
from .audit import digest
from ..contracts import ContractError, ident

PREFIX='org.springframework.web.bind.annotation.'
VERBS={'GetMapping':'GET','PostMapping':'POST','PutMapping':'PUT','DeleteMapping':'DELETE','PatchMapping':'PATCH'}
MAPPINGS={PREFIX+x for x in (*VERBS,'RequestMapping')}
CONTROLLERS={PREFIX+'RestController','org.springframework.stereotype.Controller'}
METHODS={'GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','TRACE'}

def unpack(packed):
    def scalar(v):
        if v.startswith('s'):return base64.b64decode(v[1:],validate=True).decode('utf-8')
        if v.startswith('e') and v[1:] in METHODS:return v[1:]
        raise ValueError('Unsupported annotation value')
    out={}
    for pair in packed.split(';') if packed else []:
        k,v=pair.split('=',1)
        if k in out:raise ValueError('Duplicate attribute')
        out[k]=[scalar(x) for x in v[1:].split(',')] if v.startswith('a') and v[1:] else [] if v=='a' else [scalar(v)]
    return out

def mapping(a):
    v=unpack(a['packed']); name=a['annotation'].rsplit('.',1)[-1]
    if set(v)-{'value','path','method','params','headers','consumes','produces','name','version'}:raise ValueError('Unsupported mapping attribute')
    left,right=v.get('value',[]),v.get('path',[])
    if left and right and left!=right:raise ValueError('Conflicting path aliases')
    paths=left or right or ['']
    for path in paths:
        # Only literal segments and simple template variables. Do not model placeholders,
        # regex/wildcard patterns, query strings, or ambiguous slash normalization.
        if len(path)>512 or not re.fullmatch(r'(?:[\w./~%-]|\{[\w-]+\})*',path) or '//' in path or any(x in ('.','..') for x in path.split('/')):
            raise ValueError('Unsupported or dynamic path pattern')
    methods=[VERBS[name]] if name in VERBS else v.get('method',[])
    if not set(methods)<=METHODS:raise ValueError('Unsupported HTTP method')
    conditions={k:v[k] for k in ('params','headers','consumes','produces','version') if v.get(k)}
    return paths,methods,conditions

def join_path(parent,child):
    # Empty method path leaves a class mapping unchanged; explicit slash stays explicit.
    if not child:return '/'+parent.lstrip('/') if parent else '/'
    if not parent:return '/'+child.lstrip('/')
    return '/'+parent.strip('/')+'/'+child.lstrip('/') if parent.strip('/') else '/'+child.lstrip('/')

def extract(report,annotations):
    if report['semantic_audit']['status']!='PASS':raise ContractError('Spring routes require valid semantic facts')
    sy={s['id']:s for s in report['symbols']}; refs=defaultdict(list)
    for r in report['references']:
        if r['kind']=='TYPE_USE' and r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL':refs[(r['caller_id'],r['evidence']['file'],r.get('start_offset_utf16'),r.get('end_offset_utf16'),r.get('target_qualified_name'))].append(r)
    bound=defaultdict(list); observed=defaultdict(list)
    for a in annotations:
        s=sy.get(a['subject_id']); k=(a['subject_id'],a['evidence']['file'],a['start_offset_utf16'],a['end_offset_utf16'],a['annotation']); matches=refs[k]
        if s:observed[s['id']].append(a)
        if not s or a['state']!='BOUND' or s['origin']!='HANDWRITTEN' or len(matches)!=1 or matches[0]['dependency_artifact']!=a['dependency_artifact']:continue
        bound[s['id']].append({**a,'support_fact_id':matches[0]['id']})
    # Start with all classified handler observations, including unresolved annotations.
    # Bound rows also cover any direct mapping missed by classification's header rules.
    candidates={c['subject_id'] for c in report['classification']['claims'] if c['subject_kind']=='symbol' and c['role']=='HTTP_HANDLER'}
    candidates|={sid for sid,aa in observed.items() if sy[sid]['kind']=='method' and any(a['annotation'] in MAPPINGS for a in aa)}
    routes=[]; links=[]; withheld=[]
    for sid in sorted(candidates):
        s=sy[sid]; owner=sy.get(s['owner_id']); aa=bound[sid]; bb=bound[owner['id']] if owner else []
        ma=[a for a in aa if a['annotation'] in MAPPINGS]; ca=[a for a in bb if a['annotation'] in MAPPINGS]; ct=[a for a in bb if a['annotation'] in CONTROLLERS]
        reason=None
        if s['source_set']!='PRODUCTION':reason='non_production_handler'
        elif not owner or not ct:reason='controller_binding_not_verified'
        elif len(ma)!=1 or len(ca)>1 or sum(a['annotation'] in MAPPINGS for a in observed[sid])!=len(ma):reason='missing_or_multiple_direct_mappings'
        # If class-level RequestMapping wasn't attributed, don't silently drop its prefix.
        elif sum(a['annotation'] in MAPPINGS for a in observed[owner['id']])!=len(ca):reason='class_mapping_not_verified'
        if not reason:
            try:
                pp,pm,pc=mapping(ca[0]) if ca else ([''],[],{})
                cp,cm,cc=mapping(ma[0]);
                if pm:raise ValueError('Class-level HTTP methods not modeled')
                if any(pc.values()) or any(cc.values()):raise ValueError('Conditional request mappings not modeled')
                if len(pp)*len(cp)*max(1,len(cm))>128:raise ValueError('Mapping expansion limit')
            except (ValueError,UnicodeError) as e:reason=str(e)
        if reason:
            withheld.append({'handler_id':sid,'handler':s['qualified_name'],'reason':reason,'evidence':s['evidence']});continue
        support=sorted({a['support_fact_id'] for a in ct+ca+ma}); ev=ma[0]['evidence']
        for path in sorted({join_path(p,c) for p in pp for c in cp}):
            for method in sorted(set(cm or ['ANY'])):
                rid=ident('spring-route',report['project_id'],s['module_id'],sid,method,path)
                route={'id':rid,'module_id':s['module_id'],'http_method':method,'path':path,'handler_id':sid,'handler':s['qualified_name'],'handler_signature':s['signature'],'controller_id':owner['id'],'status':'STATIC_RESOLVED','evidence':ev,'support_fact_ids':support,'class_mapping_evidence':ca[0]['evidence'] if ca else None,'controller_evidence':ct[0]['evidence']}
                routes.append(route);links.append({'id':ident('spring-route-link',rid,sid),'source':rid,'target':sid,'kind':'HANDLED_BY','status':'STATIC_RESOLVED','evidence':ev,'support_fact_ids':support})
    groups=defaultdict(list)
    for r in routes:groups[(r['module_id'],r['http_method'],r['path'])].append(r['id'])
    collisions=[{'module_id':k[0],'http_method':k[1],'path':k[2],'route_ids':v} for k,v in sorted(groups.items()) if len(v)>1]
    result={'version':'4.0.0-spring-direct-routes','semantic_fact_digest':report['semantic_audit']['fact_digest'],'counts':{'handler_observations':len(candidates),'mapped_handlers':len({r['handler_id'] for r in routes}),'routes':len(routes),'relationships':len(links),'withheld_handlers':len(withheld),'exact_route_collisions':len(collisions),'by_method':dict(Counter(r['http_method'] for r in routes))},'routes':routes,'relationships':links,'withheld':withheld,'exact_collisions':collisions,'limitations':['Direct registered Spring controller and mapping annotations only; compile-time declarations, not runtime endpoints.','Controllers with non-Object superclasses/interfaces are withheld. No custom composed mappings, conditional registrations, dynamic property placeholders, regex/wildcard patterns, class-level method conditions or request conditions. Unsupported observed mappings are withheld.','ANY is an unconstrained declared HTTP method, not a list of runtime methods. Implicit HEAD/OPTIONS, context paths, servlet paths and security rules are not modeled.','Exact same-module path/method collisions are reported; wildcard/template/ANY overlap detection is not implemented. No V2 Relate persistence yet.']}
    result['digest']=digest(result)
    return result
