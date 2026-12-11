"""Additive source-only architecture candidate revision. No benchmark labels enter discovery."""
import re
from copy import deepcopy
from collections import Counter,defaultdict
from pathlib import Path
import tempfile
from app.engine.inventory import snapshot
from app.engine.contracts import ident
from app.engine.semantic.audit import digest
from app.engine.semantic.spring_routes import join_path
from app.engine.adaptive17c3b.java_declarations import span
from app.graph import project_graph_v2 as graph
from .source import collect,MODELS
from .contract import record
SPRING,JPA=MODELS['models']; CT=set(SPRING['roles']['controller']); MT=set(SPRING['roles']['mount']); RT=SPRING['roles']['route']; EN=set(JPA['roles']['entity']); TB=set(JPA['roles']['table'])
ACCEPTED={'QUALIFIED_SYNTAX','EXPLICIT_IMPORT','SINGLE_WILDCARD_IMPORT'}
MAPPING_NAMES={q.rsplit('.',1)[-1] for q in RT}; TABLE_NAMES={'Entity','Table'}
TIER='SOURCE_APPLICATION_CANDIDATE'

def qname(a):
    r=a['payload']['resolution'];return r['candidates'][0] if r['state'] in ACCEPTED and len(r['candidates'])==1 else None

def arguments(a):
    result={}
    for x in a['payload']['arguments']:
        if x['name'] in result:raise ValueError('DUPLICATE_ARGUMENT')
        result[x['name']]=x['expr']
    return result

def literals(x):
    if x['op']=='literal':return [x['value']]
    if x['op']=='array' and all(v['op']=='literal' for v in x['items']):return [v['value'] for v in x['items']]
    raise ValueError('UNRESOLVED_VALUE')

def paths(a):
    v=arguments(a)
    if set(v)-{'value','path'}:raise ValueError('UNSUPPORTED_MAPPING_CONDITIONS_OR_ATTRIBUTES')
    left=literals(v['value']) if 'value' in v else [];right=literals(v['path']) if 'path' in v else []
    if left and right and left!=right:raise ValueError('CONFLICTING_PATH_ALIASES')
    p=left or right or ['']
    if any(len(x)>512 or not re.fullmatch(r'(?:[\w./~%-]|\{[\w-]+\})*',x) or '//' in x or any(y in ('.','..') for y in x.split('/')) for x in p):raise ValueError('UNSUPPORTED_PATH_PATTERN')
    return sorted(set(p))

def table_values(a):
    v=arguments(a)
    if set(v)-{'name','schema','catalog'}:raise ValueError('UNSUPPORTED_TABLE_ATTRIBUTES')
    out=[]
    for k in ('name','schema','catalog'):
        if k not in v:out.append(None);continue
        x=literals(v[k]);
        if len(x)!=1 or (x[0] and not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$]{0,127}',x[0])):raise ValueError('UNSUPPORTED_TABLE_IDENTIFIER')
        out.append(x[0] or None)
    if not out[0]:raise ValueError('IMPLICIT_TABLE_NAMING_UNRESOLVED')
    return out

def simple(a):return a['payload']['name'].rsplit('.',1)[-1]
def reconcile(root,base,snap,rows,observations,coverage):
    original=digest(base);pid=base['project_id'];out=deepcopy(base);ns={n['id']:n for n in out['nodes']};es={e['id']:e for e in out['relationships']};hashes={p:h for p,_,h in rows};texts={};bydecl=defaultdict(list);owners=defaultdict(list);counts=Counter();declarations=[];decisions=[];proposals=[]
    for n in ns.values():
        f=n['fact'];e=n['evidence']
        if n['layer']=='semantic' and n['kind'] in {'method','class'} and f.get('language')=='Java' and f.get('origin')=='HANDWRITTEN':bydecl[(e.get('file'),e.get('line'),e.get('column'),e.get('end_line'),f.get('name'),n['kind'])].append(n)
    def source(file):
        if file not in texts:
            import hashlib
            b=(root/file).read_bytes()
            if hashlib.sha256(b).hexdigest()!=hashes[file]:raise ValueError('stale source')
            texts[file]=b.decode('utf-8')
        return texts[file]
    def mapped(a,kind):
        p=a['payload'];file=a['site']['file'];s=span(file,source(file),p['owner_start'],p['owner_end']);end=s['end_line']-(s['end_column']==1);hits=bydecl[(file,s['line'],s['column'],end,p['owner_name'],kind)]
        return hits[0] if len(hits)==1 and hits[0]['fact'].get('module_id')==p['module_id'] and hits[0]['fact'].get('source_set')=='PRODUCTION' else None
    def node(n):
        if n['id'] in ns:raise ValueError('duplicate node')
        ns[n['id']]=n
    def obsnode(o):
        node(dict(id=o['obs_id'],kind='analysis_observation',name=o['kind'],status='OBSERVATION',layer='adaptive_observations',evidence={**o['site'],'method':'source_application'},fact=o))
    def declare(a,kind,parts,reason,**details):
        payload=dict(declaration_kind=kind,state='PARTIAL' if reason else 'CANDIDATE',reason=reason,**details)
        d=record('DECLARATION',a['provider'],snap['sha256'],a['site'],a['file_sha256'],payload,[x['obs_id'] for x in parts]);declarations.append(d);obsnode(d);counts['PARTIAL_DECLARATION' if reason else 'DECLARATION_CANDIDATE']+=1
        if reason:
            u=record('UNRESOLVED',a['provider'],snap['sha256'],a['site'],a['file_sha256'],dict(capability=kind,reason=reason),[d['obs_id']]);obsnode(u);counts['UNRESOLVED']+=1
        return d
    for a in observations:
        if a['snapshot_sha256']!=snap['sha256'] or a['file_sha256']!=hashes.get(a['site']['file']) or a['runtime_verified'] is not False or a['obs_id']!='observation:'+digest({k:v for k,v in a.items() if k!='obs_id'}):raise ValueError('invalid observation')
        obsnode(a);counts[a['kind']]+=1
        if a['kind']=='APPLICATION':
            p=a['payload'];s=a['site'];actual=span(s['file'],source(s['file']),s['start_utf16'],s['end_utf16'])
            if actual!=s:raise ValueError('span mismatch')
            owners[(s['file'],p['owner_start'])].append(a)
    for (file,start),aa in sorted(owners.items()):
        p=aa[0]['payload'];kind=p['owner_kind']
        if p['source_set']!='PRODUCTION':continue
        if kind=='METHOD' and any(simple(a) in MAPPING_NAMES for a in aa):
            ma=[a for a in aa if simple(a) in MAPPING_NAMES];a=ma[0];bb=owners.get((file,p['parent_start']),[]);ct=[x for x in bb if qname(x) in CT];ca=[x for x in bb if simple(x) in MAPPING_NAMES];handler=mapped(a,'method');controller=mapped(ct[0],'class') if len(ct)==1 else None;reason=None;local=None;prefix=None;method=RT.get(qname(a));full=[]
            try:local=paths(a)
            except ValueError as e:reason=str(e)
            if len(ma)!=1 or not method:reason='UNRESOLVED_OR_MULTIPLE_MAPPING_IDENTITY'
            elif len(ct)!=1 or ct[0]['payload']['shape']!='PLAIN_CLASS' or p['shape']!='INSTANCE_METHOD':reason='UNVERIFIED_CONTROLLER_OR_HANDLER_SHAPE'
            elif not handler or not controller or handler['fact'].get('owner_id')!=controller['id']:reason='UNMAPPED_OR_AMBIGUOUS_HANDLER'
            elif len(ca)>1 or (ca and qname(ca[0]) not in MT):reason='UNRESOLVED_CLASS_MAPPING'
            elif any(qname(x) is None for x in bb if x not in ct+ca):reason='UNRESOLVED_CLASS_APPLICATION_POSSIBLE_COMPOSITION'
            else:
                try:prefix=paths(ca[0]) if ca else [''];
                except ValueError as e:reason=str(e)
            if not reason:
                if len(local)*len(prefix)>128:reason='MAPPING_EXPANSION_LIMIT'
                else:full=sorted({join_path(x,y) for x in prefix for y in local})
            # A partial declaration preserves local paths and the raw prefix application; no endpoint fabricated.
            d=declare(a,'HTTP_INTERFACE',ma+ct+ca,reason,handler_id=handler['id'] if handler else None,method=method,local_paths=local,prefix_paths=prefix,composed_paths=full,full_path_status='DECLARED_MAPPING_ONLY' if full else 'PARTIAL',deployment_path_status='UNRESOLVED',model=SPRING['id'],assumptions=['direct annotation semantics only','unmodeled composed annotations or registration conditions may change mapping','classpath not verified'])
            for path in full:proposals.append(dict(kind='route',declaration=d,anchor=a,subject=handler,controller=controller,path=path,method=method,module=p['module_id']))
        elif kind=='CLASS' and any(simple(a)=='Entity' for a in aa):
            entities=[x for x in aa if simple(x)=='Entity'];tables=[x for x in aa if simple(x)=='Table'];a=tables[0] if tables else entities[0];subject=mapped(a,'class');reason=None;values=None
            if len(entities)!=1 or qname(entities[0]) not in EN or len(tables)>1:reason='UNRESOLVED_ENTITY_OR_TABLE_IDENTITY'
            elif p['shape']!='PLAIN_CLASS' or not subject:reason='UNVERIFIED_ENTITY_SHAPE_OR_IDENTITY'
            elif not tables:reason='IMPLICIT_TABLE_NAMING_UNRESOLVED'
            elif qname(a) not in TB or qname(a).rsplit('.',1)[0]!=qname(entities[0]).rsplit('.',1)[0]:reason='UNRESOLVED_OR_CONFLICTING_TABLE_IDENTITY'
            else:
                try:values=table_values(a)
                except ValueError as e:reason=str(e)
            d=declare(a,'LOGICAL_DATA_MODEL',entities+tables,reason,entity_id=subject['id'] if subject else None,logical_table_name=values[0] if values else None,model=JPA['id'],physical_name=None,schema_complete=False,assumptions=['explicit annotation intent only','ORM validity and physical mapping unverified'])
            if not reason:proposals.append(dict(kind='table',declaration=d,anchor=a,subject=subject,values=values,module=p['module_id']))
    route_index=defaultdict(list);entity_index=defaultdict(list);groups=defaultdict(list);original_endpoints=[n for n in ns.values() if n['kind']=='endpoint' and n['layer']=='spring_routes']
    shape=lambda path:re.sub(r'\{[\w-]+\}','{}',path)
    for n in ns.values():
        f=n['fact']
        if n['kind']=='endpoint' and n['layer']=='spring_routes':route_index[(f.get('module_id'),shape(f['path']))].append(n)
        if n['kind']=='logical_table' and n['layer']=='jpa_schema':entity_index[f.get('entity_id')].append(n)
    for p in proposals:
        if p['kind']=='route':groups[(p['module'],shape(p['path']))].append(p)
    def overlap(a,b):return a==b or 'ANY' in (a,b)
    def link(nid,a,b,k,layer,ev,d):
        if nid in es or a not in ns or b not in ns:raise ValueError('invalid new edge')
        fact=dict(id=nid,source=a,target=b,kind=k,status='CANDIDATE',evidence=ev,channels=[d['obs_id'],*d['premises']],support_fact_ids=[d['obs_id']],tier=TIER,qualifiers=['source_application_identity_unverified','runtime_unverified'],runtime_verified=False)
        es[nid]=dict(id=nid,source=a,target=b,relationship=k,status='CANDIDATE',layer=layer,evidence=ev,fact=fact,verified_impact_allowed=False)
    for p in proposals:
        d=p['declaration'];a=p['anchor'];sid=p['subject']['id'];ev={**a['site'],'method':'source_application_candidate'};decision=None;target=None
        if p['kind']=='route':
            key=(p['module'],shape(p['path']));existing=[n for n in route_index[key] if overlap(n['fact']['http_method'],p['method'])];peers=[q for q in groups[key] if overlap(q['method'],p['method'])];same=[n for n in existing if n['fact']['handler_id']==sid and n['fact']['http_method']==p['method'] and n['fact']['path']==p['path']]
            other=[n for n in original_endpoints if n['fact'].get('handler_id')==sid]
            if len(same)==1 and len(existing)==1:decision='EXISTING_AGREEMENT';target=same[0]['id']
            elif existing or other or len(peers)!=1:decision='ROUTE_CONFLICT_WITHHELD'
            else:
                target=ident('spring-route',pid,p['module'],sid,p['method'],p['path']);fact=dict(id=target,module_id=p['module'],http_method=p['method'],path=p['path'],handler_id=sid,handler=p['subject']['name'],handler_signature=p['subject']['fact']['signature'],controller_id=p['controller']['id'],status='CANDIDATE',evidence=ev,channels=[d['obs_id'],*d['premises']],tier=TIER,runtime_verified=False,deployment_path_status='UNRESOLVED',support_fact_ids=[d['obs_id']]);node(dict(id=target,kind='endpoint',name=p['path'],status='CANDIDATE',layer='spring_routes',evidence=ev,fact=fact));link(ident('spring-route-link',target,sid),target,sid,'HANDLED_BY','spring_routes',ev,d);decision='ADDED_ROUTE_CANDIDATE'
        else:
            name,schema,catalog=p['values'];existing=entity_index[sid];same=[n for n in existing if (n['fact'].get('logical_name'),n['fact'].get('schema'),n['fact'].get('catalog'))==(name,schema,catalog)]
            if len(same)==1 and len(existing)==1:decision='EXISTING_AGREEMENT';target=same[0]['id']
            elif existing:decision='TABLE_CONFLICT_WITHHELD'
            else:
                target=ident('jpa-logical-table',pid,p['module'],sid,name,schema,catalog);fact=dict(id=target,entity_id=sid,entity=p['subject']['name'],logical_name=name,schema=schema,catalog=catalog,physical_name=None,name_basis='SOURCE_EXPLICIT',status='CANDIDATE',evidence=ev,complete=False,tier=TIER,channels=[d['obs_id'],*d['premises']],support_fact_ids=[d['obs_id']],runtime_verified=False);node(dict(id=target,kind='logical_table',name=name,status='CANDIDATE',layer='jpa_schema',evidence=ev,fact=fact));link(ident('jpa-schema-edge',pid,sid,target,'MAPS_TO_TABLE'),sid,target,'MAPS_TO_TABLE','jpa_schema',ev,d);decision='ADDED_TABLE_CANDIDATE'
        counts[decision]+=1;decisions.append(dict(declaration_id=d['obs_id'],decision=decision,target_id=target,subject_id=sid,kind=p['kind']))
    if len(ns)>graph.MAX_NODES or len(es)>graph.MAX_EDGES:raise ValueError('graph budget')
    ns['@v2-project:'+pid]['fact']['adaptive_revision']=dict(version='17D1-v1',baseline_graph_digest=original,counts=dict(counts),runtime_verified=False,no_automatic_promotion=True,coverage=coverage)
    out['nodes']=sorted(ns.values(),key=lambda n:n['id']);out['relationships']=sorted(es.values(),key=lambda e:e['id'])
    if digest(base)!=original:raise ValueError('baseline mutated')
    return out,dict(counts=dict(counts),decisions=decisions,declarations=declarations,coverage=coverage,baseline_graph_digest=original,candidate_graph_digest=digest(out),runtime_verified=False,provider_called=False)

def prepare(root,base,include_java_calls=False):
    snap,rows=snapshot(root);meta=next(n['fact'] for n in base['nodes'] if n['id']=='@v2-project:'+base['project_id'])
    if meta['source_snapshot']!=snap or meta.get('adaptive_revision') or any(n['layer']=='hybrid' or n['status']=='AI_INFERRED' for n in base['nodes']+base['relationships']):raise ValueError('original deterministic graph required')
    parent=base;previous=None
    if include_java_calls:
        from app.engine.adaptive17c3b import java_declarations
        parent,previous=java_declarations.prepare(root,base)
    observations,coverage=collect(root,base['project_id'],snap,rows);candidate,report=reconcile(root,parent,snap,rows,observations,coverage)
    if previous is not None:
        m=next(n['fact']['adaptive_revision'] for n in candidate['nodes'] if n['id']=='@v2-project:'+base['project_id']);m['parent_graph_digest']=digest(parent);m['baseline_graph_digest']=digest(base);m['previous_adaptive_revision']=next(n['fact']['adaptive_revision'] for n in parent['nodes'] if n['id']=='@v2-project:'+base['project_id']);report.update(parent_graph_digest=digest(parent),baseline_graph_digest=digest(base),candidate_graph_digest=digest(candidate),previous_java_calls=previous)
    if snapshot(root)[0]!=snap:raise ValueError('source changed')
    return candidate,dict(report,source_snapshot=snap,observations=observations)

def persist_shadow(pid,base,candidate):
    with graph.LOCK:
        path=graph.store_path(pid);root=path.parent/'source';original=digest(base)
        if digest(graph.load(pid))!=original:raise ValueError('baseline changed')
        folder=Path(tempfile.mkdtemp(prefix='adaptive-17d1-',dir=path.parent));target=folder/'graph.rl';h=graph.persist(target,candidate,root)
        with graph.connection(target,True) as c:back=graph.read_graph(c,pid)
        if h!=digest(candidate) or digest(back)!=h or digest(graph.load(pid))!=original:raise ValueError('persistence mismatch')
        return target,h
