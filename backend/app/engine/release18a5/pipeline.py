"""Unified local analysis. All stages consume a common snapshot; no uploaded code execution."""
from copy import deepcopy
from pathlib import Path
import logging, json, os, tempfile, re
from app.engine.inventory import snapshot,inventory
from app.engine.semantic.audit import digest
from app.engine.integrated import analyze_project
from app.ingestion import importer
from app.graph import project_graph_v2 as graph
from app.engine.adaptive17c import revision as py_adaptive
from app.engine.adaptive17c3 import declarations as ts_adaptive
from app.engine.adaptive17d1 import revision as java_adaptive
from app.engine.adaptive17d2 import revision as dispatch, traversal
from app.engine.adaptive18a1 import revision as roots
from app.engine.adaptive18a2 import revision as shared
from app.engine.adaptive18a3 import revision as database
from app.engine.adaptive18a4 import revision as bindings

VERSION='18A5-v1'
log=logging.getLogger(__name__)

def meta(g):return next(n['fact'] for n in g['nodes'] if n['id']=='@v2-project:'+g['project_id'])

def merge(base,branches):
    """Merge changes relative to one immutable base, not sequential provider overrides."""
    result=deepcopy(base);pid=base['project_id'];project_id='@v2-project:'+pid
    for field,maximum in [('nodes',graph.MAX_NODES),('relationships',graph.MAX_EDGES)]:
        original={x['id']:x for x in base[field]};combined=dict(original);changed={}
        for name,g in branches:
            if g['project_id']!=pid or meta(g)['source_snapshot']!=meta(base)['source_snapshot']:raise ValueError('Provider snapshot mismatch')
            rows={x['id']:x for x in g[field]}
            if len(rows)!=len(g[field]) or original.keys()-rows.keys():raise ValueError('Provider removed or duplicated baseline identities')
            for key,row in rows.items():
                if key==project_id or original.get(key)==row:continue
                if key in changed and changed[key]!=row:raise ValueError('Provider identity conflict: '+key)
                changed[key]=row
        combined.update(changed)
        if len(combined)>maximum:raise ValueError('Unified graph budget exceeded')
        result[field]=[deepcopy(combined[k]) for k in sorted(combined)]
    nodes={n['id'] for n in result['nodes']}
    if any(e['source'] not in nodes or e['target'] not in nodes for e in result['relationships']):raise ValueError('Unified dangling relationship')
    meta(result)['provider_revisions']={name:deepcopy(meta(g).get('adaptive_revision',{})) for name,g in branches}
    return result

def compute(pid,registered_dependencies=False,origins=None):
    importer.get_report(pid);root=importer.ROOT/pid/'source';snap,rows=snapshot(root)
    files,modules=inventory(pid,rows);langs={f.language for f in files};py='Python' in langs;java='Java' in langs;ts=bool(langs&{'TypeScript','JavaScript'})
    origins={} if origins is None else origins
    if origins:bindings.normalize_origins(origins,modules)
    opts=dict(registered_dependencies=registered_dependencies,generated_code=False,python_refined=py,fastapi_dependencies=py,fastapi_architecture=py,python_database=py,javascript_architecture=ts)
    base=graph.assemble(analyze_project(pid,**opts));before=digest(base);stages={};branches=[]
    def run(name,fn,parent):
        parent_hash=digest(parent)
        try:
            child,detail=fn(root,parent)
            if digest(parent)!=parent_hash:raise RuntimeError('Parent mutated')
            if meta(child)['source_snapshot']!=snap:raise RuntimeError('Stage snapshot mismatch')
            stages[name]={'status':'COMPLETED','counts':detail.get('counts',{}),'coverage':detail.get('coverage',detail.get('provider_summary',{}))}
            return child,True
        except Exception as exc:
            if digest(parent)!=parent_hash or snapshot(root)[0]!=snap:raise
            log.exception('Analysis stage %s withheld',name)
            stages[name]={'status':'PARTIAL','reason':type(exc).__name__,'notice':'Stage failed; prior graph retained. See local backend logs.'}
            return parent,False
    for enabled,name,fn in [(py,'python_semantics',py_adaptive.prepare),(java,'java_declarations',lambda r,g:java_adaptive.prepare(r,g,include_java_calls=True)),(ts,'typescript_declarations',ts_adaptive.prepare)]:
        if enabled:
            child,ok=run(name,fn,base)
            if ok:branches.append((name,child))
        else:stages[name]={'status':'NOT_APPLICABLE'}
    candidate=merge(base,branches)
    if py or java:candidate,_=run('dispatch',dispatch.prepare,candidate)
    else:stages['dispatch']={'status':'NOT_APPLICABLE'}
    ready=py
    for name,fn in [('source_roots',roots.prepare),('shared_context',shared.prepare),('database_lineage',database.prepare),('binding_http',lambda r,g:bindings.prepare(r,g,origins))]:
        if ready:candidate,ready=run(name,fn,candidate)
        else:stages[name]={'status':'BLOCKED' if py else 'NOT_APPLICABLE'}
    if digest(base)!=before or snapshot(root)[0]!=snap:raise ValueError('Source or baseline changed')
    m=meta(candidate);m['unified_release']={'version':VERSION,'baseline_digest':before,'stages':stages,'provider_called':False,'runtime_verified':False,'options':opts,'origin_map':origins}
    m['integration']['stages'].update({'unified_'+k:{'status':v['status'],**({'counts':v['counts']} if 'counts' in v else {}),**({'notice':v['notice']} if 'notice' in v else {})} for k,v in stages.items()})
    m['integration']['limitations'] += ['Unified local release candidate; completed stages are not accuracy claims. New candidates are not runtime verified.','Language and framework coverage varies; partial or missing paths do not establish safety.','Cross-service HTTP mappings require explicit operator origins; unsupported dynamic behavior remains unresolved.']
    return candidate

def pointer(pid):
    path=graph.store_path(pid).parent/'unified-18a5.json'
    if path.is_symlink():raise graph.GraphProblem('Unsafe graph pointer')
    return path

def atomic_json(path,value):
    fd,name=tempfile.mkstemp(prefix='.rg-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:json.dump(value,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)

def build(pid,registered_dependencies=False,origins=None):
    with graph.LOCK:
        dest=pointer(pid);root=dest.parent/'source';candidate=compute(pid,registered_dependencies,origins)
        folder=Path(tempfile.mkdtemp(prefix='unified-18a5-',dir=dest.parent));target=folder/'graph.rl'
        sha=graph.persist(target,candidate,root)
        with graph.connection(target,True) as conn:back=graph.read_graph(conn,pid)
        if sha!=digest(back) or sha!=digest(candidate) or snapshot(root)[0]!=meta(back)['source_snapshot']:raise graph.GraphProblem('Unified graph readback mismatch')
        atomic_json(dest,{'version':VERSION,'revision':folder.name,'graph_digest':sha})
        return {**stats(back),'persisted':True,'readback_verified':True,'database':str(target.relative_to(importer.ROOT.parent)),'v1_graph_untouched':True}

def load(pid):
    with graph.LOCK:
        p=pointer(pid)
        if not p.is_file():raise graph.GraphNotBuilt('Build the unified graph first')
        d=json.loads(p.read_text());name=d.get('revision','')
        if d.get('version')!=VERSION or not re.fullmatch(r'unified-18a5-[a-zA-Z0-9_]+',name):raise graph.GraphProblem('Invalid unified pointer')
        folder=p.parent/name;target=folder/'graph.rl'
        if folder.is_symlink() or target.is_symlink() or not target.is_file():raise graph.GraphProblem('Invalid unified graph path')
        with graph.connection(target,True) as c:g=graph.read_graph(c,pid)
        if digest(g)!=d.get('graph_digest') or meta(g).get('unified_release',{}).get('version')!=VERSION:raise graph.GraphProblem('Unified graph digest mismatch')
        if snapshot(p.parent/'source')[0]!=meta(g)['source_snapshot']:raise graph.GraphProblem('Unified graph is stale; rebuild it')
        return g

def stats(g):return {**graph.stats(g),'unified_release':meta(g)['unified_release']}

def neighbors(g,node_id,direction,limit):
    ns={n['id']:n for n in g['nodes']}
    if node_id not in ns:raise graph.NodeNotFound(node_id)
    field='source' if direction=='outgoing' else 'target'
    es=[e for e in g['relationships'] if e[field]==node_id];selected=es[:limit];ids={node_id}|{e[k] for e in selected for k in ('source','target')}
    return {'project_id':g['project_id'],'root':node_id,'direction':direction,'storage':'Relate','nodes':[ns[k] for k in sorted(ids)],'relationships':selected,'truncated':len(es)>limit,'interpretation':'One-hop persisted graph inspection, not runtime verification.'}
