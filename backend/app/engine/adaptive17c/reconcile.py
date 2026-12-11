"""Candidate revision of a V2 graph; original snapshot and static evidence preserved."""
from collections import defaultdict,Counter
from copy import deepcopy
from app.engine.contracts import ident
from app.graph import project_graph_v2 as graph
from app.engine.semantic.fastapi_dependencies import PATH_PARAMETER
from ..adaptive.provider import key,digest
from .index import source_index


def reconcile(root,baseline,snap,rows,provider,routes,*,indexed=None):
    pid=baseline['project_id'];base_digest=digest(baseline);hashes={f:h for f,_,h in rows};py=[r for r in rows if r[0].endswith('.py')]
    defs,calls,_,_=indexed if indexed is not None else source_index(root,py);out=deepcopy(baseline);nodes={n['id']:n for n in out['nodes']};edges={e['id']:e for e in out['relationships']};bydecl=defaultdict(list);bycall=defaultdict(list);refs=defaultdict(list)
    for n in nodes.values():
        ev=n['evidence'];f=n['fact']
        if n['layer']=='semantic' and n['kind'] in {'function','method'} and f.get('language')=='Python':
            bydecl[(ev.get('file'),ev.get('line'),ev.get('column'),ev.get('end_line'),f.get('name'))].append(n['id'])
        if n['kind']=='reference' and f.get('kind')=='CALL' and f.get('language')=='Python':
            refs[(f.get('caller_id'),ev.get('file'),ev.get('line'),ev.get('column'),ev.get('end_line'),f.get('end_column'))].append(n)
    for e in edges.values():
        if e['layer']=='semantic' and e['relationship']=='CALLS':
            v=e['evidence'];bycall[(e['source'],v.get('file'),v.get('line'),v.get('column'),v.get('end_line'))].append(e)
    counts=Counter();decisions=[]
    def mapped(k):
        d=defs.get(k)
        if d is None:return None
        a=bydecl.get((k[0],k[1],k[2],k[3],d['name']),[])
        return a[0] if len(a)==1 else None
    def ev(s,method):return dict(s,method=method)
    def node(nid,kind,name,status,layer,evidence,fact):
        if nid in nodes:raise ValueError('duplicate revision node')
        nodes[nid]=dict(id=nid,kind=kind,name=name,status=status,layer=layer,evidence=evidence,fact=fact)
    def edge(nid,a,b,k,status,layer,evidence,**fact):
        if nid in edges or a not in nodes or b not in nodes:raise ValueError('invalid revision edge')
        edges[nid]=dict(id=nid,source=a,target=b,relationship=k,status=status,layer=layer,evidence=evidence,fact=dict(id=nid,source=a,target=b,kind=k,status=status,evidence=evidence,**fact),verified_impact_allowed=False)
    def validate_ob(o):
        if o['snapshot_sha256']!=snap['sha256'] or o['file_sha256']!=hashes.get(o['site']['file']) or o['obs_id']!='observation:'+digest({k:v for k,v in o.items() if k!='obs_id'}):raise ValueError('stale or corrupt observation')
        if o.get('runtime_verified') is not False:raise ValueError('observation claims runtime')
    def record(o,decision,**detail):
        validate_ob(o);fact=dict(o,decision=decision,**detail);nid=o['obs_id']
        node(nid,'analysis_observation',o['kind'],'OBSERVATION','adaptive_observations',ev(o['site'],'adaptive_observation'),fact)
        counts[decision]+=1;decisions.append(dict(obs_id=nid,decision=decision,**detail))
    # Multiple providers may agree or disagree; validate every proposal before publication.
    site_targets=defaultdict(set)
    for o in provider['observations']:
        validate_ob(o)
        if o['resolution']=='UNIQUE_LOCAL_DECLARATION' and len(o['targets'])==1:
            site_targets[key(o['site'])].add(key(o['targets'][0]['span']))
    published={}
    for o in sorted(provider['observations'],key=lambda o:o['obs_id']):
        validate_ob(o);site=key(o['site']);c=calls.get(site)
        if c is None or c['owner']!=key(o['owner']) or c['callee']!=o['callee']:raise ValueError('provider site not bound to AST')
        a=mapped(c['owner']);targets=[]
        for t in o['targets']:
            k=key(t['span']);d=defs.get(k)
            if not d or t['file_sha256']!=hashes.get(k[0]) or any(t[x]!=d[x] for x in ('name','qualname','decorated')):raise ValueError('provider target not bound to declaration')
            targets.append(mapped(k))
        if o['resolution']!='UNIQUE_LOCAL_DECLARATION' or len(targets)!=1 or not a or not targets[0]:
            record(o,'UNRESOLVED_OR_UNMAPPED');continue
        b=targets[0];loc=(a,*site[:4]);same_start=bycall.get(loc,[])
        # Exact reference identifies the span; do not confuse nested calls with equal starts.
        ref=refs.get((a,*site),[])
        if len(ref)>1:record(o,'AMBIGUOUS_SITE');continue
        if ref:
            rr=ref[0];existing=[e for e in same_start if e['id']==ident('relationship',rr['id'],a,e['target'])]
            if not existing and same_start:record(o,'AMBIGUOUS_SITE');continue
        else:
            if same_start:record(o,'AMBIGUOUS_SITE');continue
            existing=[]
        if len(site_targets[site])>1 or (existing and any(e['target']!=b for e in existing)):
            ids=[]
            for e in existing:
                e['status']='AMBIGUOUS';e['fact']['status']='AMBIGUOUS';e['fact']['adaptive_conflict_observation']=o['obs_id'];ids.append(e['id'])
            record(o,'CONFLICT_WITHHELD',baseline_edge_ids=ids,provider_target=b);continue
        if existing:
            record(o,'AGREEMENT',baseline_edge_ids=[e['id'] for e in existing],provider_target=b);continue
        if site in published:
            eid=published[site];edges[eid]['fact']['channels'].append(o['obs_id']);record(o,'PROVIDER_AGREEMENT',edge_id=eid,provider_target=b);continue
        eid=ident('adaptive-call',pid,o['obs_id'],a,b);quals=['declaration_not_dispatch']
        if o['targets'][0]['decorated']:quals.append('decorator_wrapped')
        if c['spelling']!=o['targets'][0]['name']:quals.append('alias_resolution')
        edge(eid,a,b,'CALLS','CANDIDATE','semantic',ev(o['site'],'adaptive_jedi_declaration'),channels=[o['obs_id']],qualifiers=quals,tier='CANDIDATE_PROVIDER',resolution_method='jedi_unique_local_declaration',runtime_verified=False)
        published[site]=eid;record(o,'ADDED_CALL_CANDIDATE',edge_id=eid,provider_target=b)
    for o in routes['observations']:
        record(o,'SOURCE_REGISTRATION_OBSERVATION')
    projections=[]
    for o in routes['observations']:
        if o['kind']!='REGISTRATION':continue
        a=o['route_id'];b=o['handler_id'];profiles=routes['profiles'].get(a,[])
        if b not in nodes:raise ValueError('route handler absent')
        fact=dict(o,profiles=profiles,full_path_status='UNRESOLVED' if not profiles or any(p['full_path']['value'] is None for p in profiles) else 'PROFILE_VALUES',tier='SOURCE_DECLARATION_CANDIDATE')
        node(a,'route_declaration',o['method']+' '+(o['local_path']['value'] if o['local_path']['value'] is not None else '?'),'CANDIDATE','adaptive_routes',ev(o['site'],'adaptive_route_declaration'),fact)
        edge(ident('adaptive-decl-handler',a,b),a,b,'DECLARES_HANDLER','CANDIDATE','adaptive_routes',ev(o['site'],'adaptive_route_declaration'),channels=[o['obs_id']],runtime_verified=False)
        for p in profiles:
            if p['full_path']['value'] is not None:projections.append((o,p))
    # Preserve existing endpoints. A matching baseline registration gets an observation, not a duplicate endpoint.
    endpoint_index=defaultdict(list)
    for n in nodes.values():
        if n['kind']=='endpoint' and n['layer']=='fastapi_architecture':
            f=n['fact'];endpoint_index[(f.get('app_id'),f.get('http_method'),f.get('path'))].append(n)
    groups=defaultdict(list)
    shape=lambda p: PATH_PARAMETER.sub(lambda m:'{'+(m[1] or 'str')+'}',p)
    shape_groups=defaultdict(list)
    for o,p in projections:
        g=(p['app_id'],o['method'],p['full_path']['value']);groups[g].append((o,p));shape_groups[(g[0],g[1],shape(g[2]))].append((o,p))
    base_shapes=defaultdict(list)
    for (app,method,path),ns in endpoint_index.items():
        if isinstance(path,str):base_shapes[(app,method,shape(path))].extend(ns)
    for group,items in sorted(groups.items()):
        existing=endpoint_index[group];app,method,path=group
        if len(shape_groups[(app,method,shape(path))])!=1:
            counts['AMBIGUOUS_PROFILE']+=len(items);continue
        if any(n['fact'].get('path')!=path for n in base_shapes[(app,method,shape(path))]):
            counts['ENDPOINT_PROFILE_CONFLICT']+=1;continue
        o,p=items[0];b=o['handler_id']
        if existing:
            if len(existing)==1 and existing[0]['fact'].get('handler_id')==b:counts['EXISTING_ENDPOINT_AGREEMENT']+=1
            else:counts['ENDPOINT_PROFILE_CONFLICT']+=1
            continue
        # A profile projection is not the route declaration identity. No runtime assertion.
        nid=ident('adaptive-endpoint-profile',o['route_id'],app,p['mount_observation_ids'],p['full_path'])
        fact=dict(id=nid,name=path,path=path,http_method=method,handler_id=b,app_id=app,router_id=o['router_id'],route_declaration_id=o['route_id'],profile=p,channels=[o['obs_id'],*p['mount_observation_ids']],qualifiers=[*o['qualifiers'],'deployment_unverified'],status='CANDIDATE',runtime_verified=False,tier='CANDIDATE_PROFILE',evidence=ev(o['site'],'adaptive_profile_composition'))
        node(nid,'endpoint',path,'CANDIDATE','fastapi_architecture',fact['evidence'],fact)
        edge(ident('adaptive-profile-handler',nid,b),nid,b,'HANDLED_BY','CANDIDATE','fastapi_architecture',fact['evidence'],channels=fact['channels'],tier='CANDIDATE_PROFILE',runtime_verified=False)
        counts['ADDED_ENDPOINT_PROFILE']+=1
    if len(nodes)>graph.MAX_NODES or len(edges)>graph.MAX_EDGES:raise ValueError('candidate graph limit')
    meta=nodes['@v2-project:'+pid]['fact'];meta['adaptive_revision']={'version':'17C1-v1','baseline_graph_digest':base_digest,'provider':provider.get('provider'),'counts':dict(counts),'route_counts':routes['counts'],'runtime_verified':False,'no_automatic_promotion':True}
    out['nodes']=sorted(nodes.values(),key=lambda n:n['id']);out['relationships']=sorted(edges.values(),key=lambda e:e['id'])
    if digest(baseline)!=base_digest:raise ValueError('baseline mutated')
    return out,dict(counts=dict(counts),decisions=decisions,route_counts=routes['counts'],baseline_graph_digest=base_digest,candidate_graph_digest=digest(out),runtime_verified=False)
