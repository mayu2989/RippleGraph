"""New immutable graph revision. Only snapshot-bound, explicit premises are used."""
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
from urllib.parse import urlsplit
import ast,re
from app.engine.adaptive18a2.context import build
from app.engine.adaptive18a2.framework import SharedDBBindings
from app.engine.semantic.python_database import body_nodes
from app.engine.semantic.audit import digest, Coordinates
from app.engine.inventory import snapshot
from app.engine.contracts import ident
from app.engine.http_communication import route_candidates
from app.graph import project_graph_v2 as graph

VERSION='18A4-v1'
METHODS={'get','post','put','patch','delete','head','options'}
ROUTE_LAYERS={'spring_routes','fastapi_architecture','javascript_architecture'}
ALLOWED={'DECLARED','STATIC_RESOLVED','CANDIDATE'}

def origin_and_path(url):
    if not isinstance(url,str) or len(url)>2048 or any(ord(c)<33 or ord(c)>126 for c in url):return None
    try:
        u=urlsplit(url)
        if u.scheme not in {'http','https'} or not u.hostname or u.username is not None or u.password is not None or u.fragment or '\\' in url:return None
        if not re.fullmatch(r'[A-Za-z0-9.-]+',u.hostname):return None
        port=u.port
        origin=u.scheme+'://'+u.hostname.lower()+((':'+str(port)) if port is not None and port!=(443 if u.scheme=='https' else 80) else '')
        path=u.path or '/'
        if not re.fullmatch(r'/[A-Za-z0-9_~./-]*',path) or any(x in {'.','..'} for x in path.split('/')):return None
        return origin,path,bool(u.query)
    except (ValueError,UnicodeError):return None

def normalize_origins(config,modules):
    """Operator-supplied deployment hypothesis, never inferred from a hostname."""
    if not isinstance(config,dict) or len(config)>128:raise ValueError('invalid origin map')
    roots=defaultdict(list)
    for m in modules:roots[m['root']].append(m['id'])
    out={}
    for k,v in config.items():
        q=origin_and_path(k)
        if not q or q[1:]!=('/',False) or k.rstrip('/')!=q[0] or not isinstance(v,str) or len(roots.get(v,[]))!=1 or q[0] in out:raise ValueError('origin map requires canonical origin and unique module root')
        out[q[0]]=roots[v][0]
    return out

def scopes(worker):
    pending=list(worker.scopes.values())
    while pending:
        s=pending.pop();pending.extend(s.children.values())
        if s.symbol and isinstance(s.node,(ast.FunctionDef,ast.AsyncFunctionDef)) and s.file.source_set=='PRODUCTION' and not s.blocked:yield s

def loc(ev):return tuple(ev.get(k) for k in ('file','line','column','end_line'))

def prepare(root,parent,origins=None):
    root=Path(root).resolve();pid=parent['project_id'];snap,_=snapshot(root);before=digest(parent)
    meta=next(n['fact'] for n in parent['nodes'] if n['id']=='@v2-project:'+pid)
    if meta['source_snapshot']!=snap or not meta.get('database_lineage_revision') or meta.get('binding_http_revision') or any(n['status']=='AI_INFERRED' or n['layer']=='hybrid' for n in parent['nodes']+parent['relationships']):raise ValueError('18A3 deterministic parent required')
    report,worker,context=build(root,pid,meta['root_revision']['roots'])
    if context!=meta['shared_context_revision']['context']:raise ValueError('shared context drift')
    config=normalize_origins({} if origins is None else origins,report['modules'])
    out=deepcopy(parent);ns={n['id']:n for n in out['nodes']};es={e['id']:e for e in out['relationships']};counts=Counter();decisions=[];coords={};files={f['path']:f for f in report['files']}
    refs={r['id']:r for r in report['references']};symbols={s['id']:s for s in report['symbols']}
    byloc=defaultdict(list);sites=defaultdict(list)
    for r in refs.values():
        if r['kind']=='CALL':byloc[(r['caller_id'],*loc(r['evidence']))].append(r)
    for e in es.values():
        if e['relationship'] in {'CALLS','CONSTRUCTS'}:sites[(e['source'],*loc(e['evidence']))].append(e)
    def valid(ev):
        f=files.get(ev.get('file'))
        if not f or f['source_set']!='PRODUCTION':return False
        path=f['path']
        if path not in coords:coords[path]=Coordinates((root/path).read_bytes(),f['language'])
        return coords[path].valid(ev)
    def record(state,**fields):counts[state]+=1;decisions.append(dict(state=state,**fields))
    for sid,s in symbols.items():
        n=ns.get(sid)
        if not n or n['evidence']!=s['evidence'] or n['kind']!=s['kind'] or n['name']!=s['qualified_name']:raise ValueError('declaration identity mismatch')
    # Reprove candidates using the exact original reference and declared package-dir.
    # Inferred roots, decorated/dynamic declarations, conflicting call-site targets
    # and source sets outside the production module are never upgraded here.
    for e in sorted(es.values(),key=lambda x:x['id']):
        f=e['fact'];proof=f.get('root_evidence',{})
        if e['status']!='CANDIDATE' or e['layer']!='semantic' or e['relationship']!='CALLS' or f.get('resolution_method')!='python_root_aware_scope_binding':continue
        mid=proof.get('module_id');rroot=context['roots'].get(mid,{})
        if rroot.get('status')!='DECLARED_ROOT':record('INFERRED_ROOT_RETAINED',id=e['id']);continue
        support=f.get('support_fact_ids',[]);rid=support[0] if support else None;r=refs.get(rid);old=ns.get(rid);a,b=e['source'],e['target'];an,bn=ns[a],ns[b]
        same=(r and old and old['kind']=='reference' and old['status']=='UNRESOLVED' and r['status']=='STATIC_RESOLVED' and r['caller_id']==a and tuple(r['target_ids'])==(b,) and loc(r['evidence'])==loc(e['evidence'])==loc(old['evidence']) and r.get('end_column')==old['fact'].get('end_column') and proof.get('proof_digest')==digest(rroot) and an['fact'].get('module_id')==bn['fact'].get('module_id')==mid and valid(e['evidence']) and valid(an['evidence']) and valid(bn['evidence']) and all(x['target']==b for x in sites[(a,*loc(e['evidence']))]))
        if not same:record('STATIC_PROOF_WITHHELD',id=e['id']);continue
        manifest=rroot['manifest'];mf=files.get(manifest)
        if not mf:record('STATIC_PROOF_WITHHELD',id=e['id']);continue
        # Static resolution is relative to the declared build source root,
        # not a claim of actual sys.path or execution in a deployment.
        e['status']='STATIC_RESOLVED';f.update(status='STATIC_RESOLVED',tier='DECLARED_ROOT_STATIC_BINDING',static_binding_proof={'manifest':manifest,'manifest_sha256':mf['sha256'],'context_digest':context['context_digest'],'reference_id':rid,'target_id':b,'observed_reference':r,'prior_status':'CANDIDATE','root_evidence_digest':digest(rroot),'scope':'DECLARED_BUILD_CONTEXT'},runtime_verified=False)
        record('STATIC_BINDING_VERIFIED',id=e['id'],reference_id=rid)
    # A single request-to-route contract works across framework/language layers.
    # Restrict route resolution to explicitly mapped origin + module + method + path.
    routes=[];handlers=defaultdict(list)
    for e in es.values():
        if e['relationship']=='HANDLED_BY' and e['layer'] in ROUTE_LAYERS and e['status'] in ALLOWED:handlers[e['source']].append(e)
    for n in ns.values():
        if n['kind']!='endpoint' or n['layer'] not in ROUTE_LAYERS or not isinstance(n['evidence'],dict):continue
        f=n['fact'];fi=files.get(n['evidence'].get('file'),{});mid=fi.get('module_id')
        if n['kind']!='endpoint' or n['layer'] not in ROUTE_LAYERS or n['status'] not in ALLOWED|{'AMBIGUOUS'} or not mid or not isinstance(f.get('path'),str) or not isinstance(f.get('http_method'),str) or not valid(n['evidence']):continue
        # A known but ineligible route must still participate in overlap detection.
        status='AMBIGUOUS' if n['layer']=='javascript_architecture' and not f.get('http_match_eligible') else n['status']
        routes.append(dict(id=n['id'],module_id=mid,path=f['path'],http_method=f['http_method'],status=status))
    bindings=SharedDBBindings(report,worker,worker.aliases)
    mutated_transports=set()
    for scope,node in worker.attribute_writes:
        tag,value=worker.expr(scope,node.value,node.lineno,set())
        if tag=='external_import' and isinstance(value,str) and value.split('.')[0] in {'requests','httpx'}:mutated_transports.add(value+'.'+node.attr)
    def edge(rid,a,b,kind,ev,support):
        eid=ident('http-link',rid,a,b,kind);f=dict(id=eid,source=a,target=b,kind=kind,status='CANDIDATE',evidence=ev,support_fact_ids=support,runtime_verified=False,verified_impact_allowed=False)
        if eid in es:raise ValueError('HTTP edge identity conflict')
        es[eid]=dict(id=eid,source=a,target=b,relationship=kind,status='CANDIDATE',layer='http_communication',evidence=ev,fact=f,verified_impact_allowed=False)
    for s in scopes(worker):
        for node,_ in body_nodes(s.node):
            if not isinstance(node,ast.Call):continue
            transport=bindings.imported_name(s,node.func)
            if not transport or transport not in {p+'.'+m for p in ('requests','httpx') for m in METHODS}:continue
            if transport in mutated_transports:record('HTTP_TRANSPORT_MUTATION_WITHHELD',file=s.file.path,line=node.lineno);continue
            a=s.symbol.id;ev=dict(file=s.file.path,line=node.lineno,column=node.col_offset+1,end_line=node.end_lineno,end_column=node.end_col_offset+1,method='python_ast_http_import_binding')
            candidates=byloc[(a,*loc(ev))]
            if len(candidates)!=1 or candidates[0]['id'] not in ns or a not in ns or not valid(ev) or not valid(ns[a]['evidence']):record('HTTP_SITE_WITHHELD',site=ev,reason='unmapped_reference');continue
            r=candidates[0];oldref=ns[r['id']]
            if oldref['kind']!='reference' or loc(oldref['evidence'])!=loc(ev) or oldref['fact'].get('caller_id')!=a or oldref['fact'].get('end_column')!=ev['end_column'] or r.get('status')!='UNRESOLVED' or sites[(a,*loc(ev))]:record('HTTP_SITE_WITHHELD',site=ev,reason='conflicting_call_binding');continue
            kw={k.arg:k.value for k in node.keywords}
            if len(kw)!=len(node.keywords) or set(kw)-{'url','params','headers','json','data','timeout','cookies','auth','verify','allow_redirects','follow_redirects'} or len(node.args)>1 or (node.args and 'url' in kw):record('HTTP_SITE_WITHHELD',site=ev,reason='unsupported_arguments');continue
            arg=node.args[0] if node.args else kw.get('url');url=origin_and_path(arg.value) if isinstance(arg,ast.Constant) else None
            if not url:record('HTTP_SITE_WITHHELD',site=ev,reason='nonliteral_or_unsupported_url');continue
            origin,path,query=url;method=transport.rsplit('.',1)[1].upper();mid=config.get(origin)
            rid=ident('http-request',pid,r['id'])
            if rid in ns:record('HTTP_EXISTING_SITE',id=rid);continue
            hits=route_candidates(path,method,[x for x in routes if x['module_id']==mid],prefer_specific=False) if mid else []
            h=handlers[hits[0]['id']] if len(hits)==1 else []
            match=(len(hits)==1 and hits[0]['status'] in ALLOWED and len(h)==1 and h[0]['target'] in ns and valid(h[0]['evidence']) and valid(ns[h[0]['target']]['evidence']))
            state='MATCHED_CANDIDATE' if match else 'ORIGIN_UNMAPPED' if not mid else 'AMBIGUOUS' if len(hits)>1 or len(h)>1 else 'UNMATCHED_OR_UNSUPPORTED'
            fact=dict(id=rid,reference_id=r['id'],caller_id=a,transport_basis='PYTHON_SOURCE_IMPORTED_HTTP_FUNCTION',transport=transport,origin=origin,path=path,http_method=method,query_present=query or 'params' in kw,status='CANDIDATE',match_status=state,route_ids=[x['id'] for x in hits],handler_ids=[h[0]['target']] if match else [],origin_mapping_basis='OPERATOR_DECLARED_HYPOTHESIS' if mid else None,mapped_module_id=mid,evidence=ev,runtime_verified=False,verified_impact_allowed=False)
            ns[rid]=dict(id=rid,kind='http_request',name=method+' '+path,layer='http_communication',status='CANDIDATE',evidence=ev,fact=fact)
            edge(rid,a,rid,'DECLARES_HTTP_REQUEST',ev,[r['id'],a]);record('HTTP_REQUEST_ADDED',id=rid,match_status=state)
            if match:
                edge(rid,rid,hits[0]['id'],'POSSIBLE_HTTP_ROUTE',ev,[r['id'],hits[0]['id'],h[0]['id']]);record('HTTP_ROUTE_LINK_ADDED',id=rid,target=hits[0]['id'])
            if len(ns)>graph.MAX_NODES or len(es)>graph.MAX_EDGES:raise ValueError('graph budget')
    detail=dict(version=VERSION,context_digest=context['context_digest'],origin_map=config,origin_map_digest=digest(config),counts=dict(counts),decisions=decisions,runtime_verified=False)
    ns['@v2-project:'+pid]['fact']['binding_http_revision']={**detail,'parent_digest':before}
    out['nodes']=sorted(ns.values(),key=lambda n:n['id']);out['relationships']=sorted(es.values(),key=lambda e:e['id'])
    if digest(parent)!=before or snapshot(root)[0]!=snap:raise ValueError('parent/source changed')
    return out,{**detail,'parent_digest':before,'candidate_digest':digest(out),'source_snapshot':snap}
