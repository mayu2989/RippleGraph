"""Project-isolated Relate graph. No uploaded code is executed."""
from collections import Counter, defaultdict, deque
from contextlib import contextmanager
from hashlib import sha256
from threading import RLock
from pathlib import Path
import json
from app.ingestion import importer
from app.analyzers.architecture_analysis import analyze_architecture

LOCK = RLock()  # Run the MVP with one Uvicorn worker.
MAX_NODES, MAX_EDGES = 20000, 60000
BATCH = 200
TYPES = frozenset('DECLARES IMPORTS CALLS HANDLED_BY MAKES_REQUEST POTENTIALLY_CALLS_API DEFINES_MODEL HAS_FIELD MAPS_TO ASSOCIATED_MODEL HAS_COLUMN HAS_FOREIGN_KEY REFERENCES_TABLE HAS_CONSTRAINT STARTUP_DEPENDS_ON CONTAINS_FILE DECLARES_PACKAGE DECLARES_FRAMEWORK EVIDENCED_IN HAS_SOURCE_FIELD HAS_REFERENCE'.split())
DEPENDENCY_TYPES = frozenset('IMPORTS CALLS HANDLED_BY MAKES_REQUEST POTENTIALLY_CALLS_API MAPS_TO ASSOCIATED_MODEL REFERENCES_TABLE STARTUP_DEPENDS_ON'.split())

class GraphNotBuilt(FileNotFoundError): pass
class GraphProblem(ValueError): pass
class NodeNotFound(LookupError): pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def uid(kind, *parts):
    return '@'+kind+':'+sha256(canonical(parts).encode()).hexdigest()


def assemble(discovery, architecture):
    """Convert prior reports into a graph; do not invent missing dependencies."""
    if discovery['project_id'] != architecture['project_id']:
        raise GraphProblem('Analysis project ID mismatch')
    nodes, edges = {}, {}
    source = architecture['source_analysis']
    if source['project_id'] != discovery['project_id']:
        raise GraphProblem('Source analysis project ID mismatch')
    warnings = list(discovery.get('warnings', []))+list(source.get('warnings', []))+list(architecture.get('warnings', []))
    limitations = list(dict.fromkeys(source.get('limitations', [])+architecture.get('limitations', [])))
    project = '@project:'+discovery['project_id']
    def add(n):
        if n['id'] in nodes and nodes[n['id']] != n:
            raise GraphProblem('Conflicting node ID; source analyzer must disambiguate it')
        nodes[n['id']] = n
        if len(nodes)>MAX_NODES: raise GraphProblem('Graph node limit exceeded')
    def edge(s,t,k,status,evidence):
        if k not in TYPES: raise GraphProblem('Unsupported relationship type: '+k)
        if s not in nodes or t not in nodes: raise GraphProblem('Relationship references a missing node')
        e = {'source':s,'target':t,'relationship':k,'status':status,'evidence':evidence}
        e['id']=uid('edge', e)
        edges[e['id']]=e
        if len(edges)>MAX_EDGES: raise GraphProblem('Graph relationship limit exceeded')
    add({'id':project,'kind':'project','name':discovery.get('project_name') or 'Project','status':'IMPORTED',
         'project_id':discovery['project_id'],'import_source':discovery.get('import_source'),
         'languages':discovery.get('languages',[]),'coverage':architecture.get('coverage',{}),
         'source_coverage':source.get('coverage',{}),'analysis_warnings':warnings,'limitations':limitations})
    for f in discovery['files']:
        path=f['path']
        add({'id':path,'kind':'file','name':Path(path).name,'file':path,'language':f.get('language'),'bytes':f['bytes'],'status':'DISCOVERED','evidence':{'file':path,'line':None}})
        edge(project,path,'CONTAINS_FILE','DECLARED',{'file':path,'line':None})
    for s in source['symbols']:
        add({**s,'status':'DECLARED','evidence':{'file':s['file'],'line':s['line']}})
    for n in architecture['nodes']:
        add(dict(n))
        file=n['evidence']['file']
        edge(n['id'],file,'EVIDENCED_IN','DECLARED',n['evidence'])
    for e in source['relationships']+architecture['relationships']:
        edge(e['source'],e['target'],e['relationship'],e['status'],e['evidence'])
    for d in discovery.get('declared_dependencies',[]):
        n=uid('package',d['source'],d['name'],d.get('kind'),d.get('version'))
        add({'id':n,'kind':'package','name':d['name'],'version':d.get('version'),'dependency_kind':d.get('kind'),'status':'DECLARED_DEPENDENCY','evidence':{'file':d['source'],'line':None}})
        edge(d['source'],n,'DECLARES_PACKAGE','DECLARED',{'file':d['source'],'line':None})
    for f in discovery.get('frameworks',[]):
        n=uid('framework',f['name']); add({'id':n,'kind':'framework','name':f['name'],'status':'DECLARED_DEPENDENCY','evidence_files':f['evidence']})
        for path in f['evidence']:
            edge(path,n,'DECLARES_FRAMEWORK','DECLARED',{'file':path,'line':None})
    for f in source.get('fields',[]):
        n=uid('source_field',f); ev={'file':f['file'],'line':f['line']}
        add({**f,'id':n,'kind':'source_field','status':'DECLARED','evidence':ev})
        edge(f['owner'] or f['file'],n,'HAS_SOURCE_FIELD','DECLARED',ev)
    # Preserve uncertain references as observations, never as invented target edges.
    for group in ('calls','imports'):
        for i,r in enumerate(source.get(group,[])):
            if r['status']=='CANDIDATE': continue  # successful candidates already represented by edges
            n=uid('reference',group,i,r); ev={'file':r['file'],'line':r['line']}
            add({**r,'id':n,'kind':'unresolved_reference','name':r.get('callee') or r.get('module') or '?','reference_kind':group,'evidence':ev})
            edge(r.get('caller') or r['file'],n,'HAS_REFERENCE','DECLARED',ev)
    return {'project_id':discovery['project_id'],'nodes':list(nodes.values()),'relationships':list(edges.values())}


def store_path(project_id):
    importer.get_report(project_id)  # validates ID and existing import
    return importer.ROOT/project_id/'graph.rl'


@contextmanager
def connection(path, read_only=False):
    try: import relate
    except ImportError as exc: raise RuntimeError('Install relate-db in the backend environment') from exc
    conn=relate.connect(str(path),read_only=read_only)
    try: yield conn
    finally: conn.close()


def rows(conn, statement, params=None):
    return [dict(r) for r in conn.execute(statement,params or {}).fetchall()]


def counts(conn):
    n=rows(conn,'MATCH (n:RGNode) RETURN count(n) AS total')[0]['total']
    e=rows(conn,'MATCH (:RGNode)-[r]->(:RGNode) RETURN count(r) AS total')[0]['total']
    return {'nodes':n,'relationships':e}


def batches(items):
    for i in range(0,len(items),BATCH): yield items[i:i+BATCH]


def persist(path, graph):
    """Atomic rebuild of the dedicated RippleGraph namespace; no demo store access."""
    expected={'nodes':len(graph['nodes']),'relationships':len(graph['relationships'])}
    with connection(path) as conn:
        conn.autocommit=False
        try:
            rows(conn,'MATCH (n:RGNode) DETACH DELETE n')
            for batch in batches(graph['nodes']):
                payload=[{'id':n['id'],'name':n['name'],'kind':n['kind'],'status':n.get('status','OBSERVED_SYNTAX'),
                          'file':(n.get('evidence') or {}).get('file') or '', 'line':(n.get('evidence') or {}).get('line') or 0,
                          'payload':canonical(n)} for n in batch]
                rows(conn,'UNWIND $items AS x CREATE (:RGNode {id:x.id, name:x.name, kind:x.kind, status:x.status, file:x.file, line:x.line, payload:x.payload})',{'items':payload})
            groups=defaultdict(list)
            for e in graph['relationships']:
                if e['relationship'] not in TYPES: raise GraphProblem('Invalid relationship type')
                groups[e['relationship']].append({'id':e['id'],'source':e['source'],'target':e['target'],'status':e['status'],'file':e['evidence'].get('file') or '', 'line':e['evidence'].get('line') or 0,'payload':canonical(e)})
            for kind, items in groups.items():
                for batch in batches(items):
                    rows(conn, 'UNWIND $items AS x MATCH (a:RGNode {id:x.source}), (b:RGNode {id:x.target}) CREATE (a)-[r:'+kind+' {id:x.id,status:x.status,file:x.file,line:x.line,payload:x.payload}]->(b)',{'items':batch})
            if counts(conn)!=expected: raise GraphProblem('Database counts do not match assembled graph')
            conn.commit()
        except Exception:
            conn.rollback(); raise
    # Reopen from disk, not from the original report.
    with connection(path,True) as conn:
        if counts(conn)!=expected: raise GraphProblem('Persistent readback count mismatch')
    return expected


def build(project_id):
    with LOCK:
        path=store_path(project_id)
        graph=assemble(importer.get_report(project_id),analyze_architecture(project_id))
        totals=persist(path,graph)
        return {'project_id':project_id,'storage':'Relate','database':f'projects/{project_id}/graph.rl','persisted':True,'readback_verified':True,**totals}


def load(project_id):
    with LOCK:
        path=store_path(project_id)
        if not path.exists(): raise GraphNotBuilt('Build the project graph first')
        with connection(path,True) as conn:
            total=counts(conn)
            if total['nodes']>MAX_NODES or total['relationships']>MAX_EDGES: raise GraphProblem('Graph read limit exceeded')
            ns=rows(conn,'MATCH (n:RGNode) RETURN n.payload AS payload')
            es=rows(conn,'MATCH (:RGNode)-[r]->(:RGNode) RETURN r.payload AS payload')
        nodes=[json.loads(n['payload']) for n in ns]; edges=[json.loads(e['payload']) for e in es]
        if not any(n['id']=='@project:'+project_id for n in nodes): raise GraphNotBuilt('No completed project graph')
        return {'project_id':project_id,'nodes':nodes,'relationships':edges}


def stats(graph):
    return {'project_id':graph['project_id'],'storage':'Relate','nodes':len(graph['nodes']),'relationships':len(graph['relationships']),
            'node_kinds':dict(Counter(n['kind'] for n in graph['nodes'])), 'relationship_types':dict(Counter(e['relationship'] for e in graph['relationships'])),
            'relationship_statuses':dict(Counter(e['status'] for e in graph['relationships']))}


def filtered(graph, kind=None, search=None, limit=500, offset=0):
    nodes=sorted((n for n in graph['nodes'] if (not kind or n['kind']==kind) and (not search or search.casefold() in (n['name']+' '+n['id']).casefold())),key=lambda n:n['id'])
    page=nodes[offset:offset+limit]; ids={n['id'] for n in page}
    return {'project_id':graph['project_id'],'nodes':page,'relationships':[e for e in graph['relationships'] if e['source'] in ids and e['target'] in ids], 'matched_nodes':len(nodes),'offset':offset,'limit':limit,'truncated':offset+len(page)<len(nodes)}


def neighborhood(graph, node_id, direction='outgoing', depth=3, limit=200, dependency_only=True):
    """Bounded shortest-hop BFS over persisted edges, not a failure simulator."""
    nodes={n['id']:n for n in graph['nodes']}
    if node_id not in nodes: raise NodeNotFound(node_id)
    adj=defaultdict(list)
    for e in graph['relationships']:
        if dependency_only and e['relationship'] not in DEPENDENCY_TYPES: continue
        if direction in ('outgoing','both'): adj[e['source']].append((e['target'],e))
        if direction in ('incoming','both'): adj[e['target']].append((e['source'],e))
    seen={node_id:0}; paths={node_id:[]}; queue=deque([node_id]); truncated=False
    while queue:
        a=queue.popleft()
        if seen[a]>=depth: continue
        for b,e in sorted(adj[a],key=lambda x:(x[0],x[1]['id'])):
            if b in seen: continue
            if len(seen)>=limit: truncated=True; continue
            seen[b]=seen[a]+1; paths[b]=paths[a]+[e['id']]; queue.append(b)
    # Include every eligible edge whose endpoints are both present; paths use IDs.
    es={e['id']:e for a in seen for b,e in adj[a] if b in seen}
    return {'project_id':graph['project_id'],'root':node_id,'direction':direction,'depth':depth,'dependency_only':dependency_only,'truncated':truncated,
            'nodes':[dict(nodes[n],distance=d,path_relationship_ids=paths[n]) for n,d in seen.items()], 'relationships':list(es.values()),
            'interpretation':'Static graph reachability only. Candidate links and startup ordering do not establish runtime failure or confirmed impact.'}
