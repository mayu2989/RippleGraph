"""Persistent V2 graph, isolated from V1. Original fact records are never rewritten."""
from collections import Counter
from threading import RLock
import json
from app.ingestion import importer
from app.engine.contracts import ContractError, ident
from app.engine.inventory import snapshot
from app.engine.semantic.audit import digest
from app.engine.integrated import analyze_project
from app.graph.project_graph import connection, rows, batches, GraphNotBuilt, GraphProblem, NodeNotFound, filtered

LOCK=RLock()  # single worker only, like V1
MAX_NODES=45000
MAX_EDGES=70000
# Explicit record families. No recursive guessing of IDs or fabrication of missing endpoints.
FAMILIES={
 'spring_routes':{'routes':'endpoint'},
 'fastapi_dependencies':{},
 'fastapi_architecture':{'routers':'fastapi_router','endpoints':'endpoint'},
 'javascript_architecture':{'routers':'javascript_router','endpoints':'endpoint','react_entries':'react_entry'},
 'python_database':{'tables':'logical_table','columns':'logical_column','associations':'orm_association',
                    'queries':'database_query','operations':'database_operation'},
 'spring_repositories':{'injection_points':'injection_point'},
 'jpa_schema':{'tables':'logical_table','columns':'logical_column','associations':'jpa_association','constraints':'logical_constraint'},
 'database_operations':{'operations':'database_operation'},
 'query_dependencies':{},
 'sql_migrations':{'catalogs':'migration_catalog','migration_events':'migration_event','native_queries':'native_sql_query'},
 'physical_schema':{'datasources':'datasource','metadata_snapshots':'catalog_snapshot','observed_tables':'physical_table','observed_columns':'physical_column','observed_constraints':'physical_constraint'},
 'transaction_effects':{'declarations':'transaction_declaration','orm_cascades':'orm_cascade_policy','fk_policies':'fk_action_policy','effects':'conditional_db_effect','mutations':'entity_mutation'},
 'http_communication':{'requests':'http_request'},
 'message_communication':{'sites':'message_site'},
 'hybrid':{},
}

OBSERVATIONS={
 'spring_routes':('withheld','exact_collisions'),
 'fastapi_dependencies':('withheld',),
 'fastapi_architecture':('withheld',),
 'javascript_architecture':('withheld',),
 'python_database':('withheld',),
 'spring_repositories':('repositories','withheld_repositories','repository_calls','withheld_repository_calls','bean_declarations'),
 'jpa_schema':('withheld_entities','withheld_fields','excluded_fields','inverse_associations'),
 'query_dependencies':('queries',),
 'sql_migrations':('migration_files','other_sql_files'),
 'physical_schema':('mappings','association_matches','migration_matches','issues'),
 'transaction_effects':('operation_contexts','notices'),
 'hybrid':('rejected',),
}

def canonical(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'))

def assemble(report):
    pid=report['project_id']; nodes={}; edges={}
    if report.get('semantic_audit',{}).get('status')!='PASS':raise GraphProblem('Semantic audit did not pass')
    def add(nid,kind,name,fact,layer,status=None):
        if not isinstance(nid,str) or not nid:raise GraphProblem('Invalid node ID')
        ev=fact.get('evidence') or fact.get('call_evidence') or {}
        n=dict(id=nid,kind=kind,name=str(name or kind),status=status or fact.get('status','DECLARED'),layer=layer,evidence=ev,fact=fact)
        if nid in nodes:raise GraphProblem('Duplicate graph node identity: '+nid)
        nodes[nid]=n
        if len(nodes)>MAX_NODES:raise GraphProblem('V2 node limit exceeded')
    def edge(fact,layer):
        eid=fact['id'];a,b=fact['source'],fact['target'];k=fact['kind'];st=fact['status']
        if a not in nodes or b not in nodes:raise GraphProblem('Dangling V2 relationship: '+k+' '+str(a)+' -> '+str(b))
        if eid in edges:raise GraphProblem('Duplicate V2 relationship ID: '+eid)
        # No impact promotion. All traversal here is inspection, not causal proof.
        edges[eid]=dict(id=eid,source=a,target=b,relationship=k,status=st,layer=layer,evidence=fact.get('evidence',{}),fact=fact,
                        verified_impact_allowed=False)
        if len(edges)>MAX_EDGES:raise GraphProblem('V2 edge limit exceeded')
    def structural(a,b,k,ev):
        edge(dict(id=ident('v2-inventory-edge',pid,a,b,k),source=a,target=b,kind=k,status='DECLARED',evidence=ev),'inventory')
    project='@v2-project:'+pid
    layers={k:{'version':report[k].get('version'),'digest':report[k].get('digest'),'counts':report[k].get('counts',{}),'limitations':report[k].get('limitations',[])} for k in (*FAMILIES,'classification','classification_refinement') if k in report}
    if 'classification_refinement' in layers:
        r=report['classification_refinement'];layers['classification_refinement']['counts']={'coverage':r.get('coverage',{}),'by_kind':r.get('counts_by_kind',{}),'by_status':r.get('counts_by_status',{})}
    meta=dict(project_id=pid,source_snapshot=report['source_snapshot'],semantic_fact_digest=report['semantic_audit']['fact_digest'],integration=report['integration'],coverage=report['coverage'],limitations=report['limitations'],layers=layers)
    add(project,'project',report.get('project_name') or 'Project',meta,'inventory','IMPORTED')
    for m in report['modules']:add(m['id'],'module',m['root'],m,'inventory')
    file_ids={f['path']:ident('classification-file',pid,f['path']) for f in report['files']}
    for f in report['files']:add(file_ids[f['path']],'file',f['path'],{**f,'evidence':{'file':f['path']}},'inventory','DISCOVERED')
    for s in report['symbols']:add(s['id'],s['kind'],s['qualified_name'] or s['name'],s,'semantic')
    for r in report['references']:add(r['id'],'reference',r['spelling'],r,'semantic')
    for key in ('classification','classification_refinement'):
        for c in report.get(key,{}).get('claims',[]):add(c['id'],'role_claim',c.get('role') or c.get('kind'),c,key)
    def record(r,kind,layer):
        name=r.get('logical_name') or r.get('name') or r.get('path') or r.get('subject') or r.get('declaration') or r.get('operation') or r.get('role') or r.get('kind') or r.get('schema') or r.get('location') or kind
        add(r['id'],kind,name,r,layer)
    for layer,families in FAMILIES.items():
        overlay=report.get(layer)
        if overlay is None:continue
        if overlay.get('project_id',pid)!=pid or overlay.get('source_snapshot',report['source_snapshot'])!=report['source_snapshot']:
            raise GraphProblem('Overlay project/snapshot mismatch: '+layer)
        if overlay.get('semantic_fact_digest',meta['semantic_fact_digest'])!=meta['semantic_fact_digest']:
            raise GraphProblem('Overlay semantic digest mismatch: '+layer)
        if layer=='hybrid' and overlay.get('base_fact_digest')!=digest({k:report[k] for k in ('symbols','references','relationships')}):
            raise GraphProblem('Hybrid base digest mismatch')
        for group,kind in families.items():
            for r in overlay[group]:record(r,kind,layer)
        if layer=='sql_migrations':
            for cat in overlay['catalogs']:
                for t in cat['tables']:
                    record(t,'migration_table',layer)
                    for c in t['columns']:record(c,'migration_column',layer)
                    for c in t['constraints']:record(c,'migration_constraint',layer)
    # Supplemental observations preserve unresolved/withheld records without
    # guessing dependencies. The IDs identify observations, not new source symbols.
    observation_links=[]
    for layer,groups in OBSERVATIONS.items():
        overlay=report.get(layer,{})
        for group in groups:
            occurrences=Counter()
            for r in overlay.get(group,[]):
                h=digest(r);occurrences[h]+=1
                oid=ident('v2-analysis-observation',pid,layer,group,h,occurrences[h])
                add(oid,'analysis_observation',group,r,layer,r.get('status') or 'OBSERVATION')
                # Only explicit, existing identity fields, never a name match.
                subject=next((r.get(k) for k in ('operation_id','logical_id','source_id','association_id','subject_id','symbol_id','repository_id','reference_id') if isinstance(r.get(k),str) and r[k] in nodes),project)
                observation_links.append((subject,oid,r.get('evidence') or r.get('call_evidence') or {}))
    for subject,oid,ev in observation_links:structural(subject,oid,'HAS_ANALYSIS_OBSERVATION',ev)
    for m in report['modules']:structural(project,m['id'],'CONTAINS_MODULE',{})
    for f in report['files']:structural(f['module_id'],file_ids[f['path']],'CONTAINS_FILE',{'file':f['path']})
    for s in report['symbols']:
        structural(s.get('owner_id') or file_ids[s['evidence']['file']],s['id'],'DECLARES_SYMBOL',s['evidence'])
    for r in report['references']:
        structural(r.get('caller_id') or file_ids[r['evidence']['file']],r['id'],'HAS_REFERENCE',r['evidence'])
    for key in ('classification','classification_refinement'):
        for c in report.get(key,{}).get('claims',[]):
            # Role claims are descriptive, never dependency edges.
            structural(c.get('symbol_id') or c['subject_id'],c['id'],'HAS_ROLE_CLAIM',c.get('evidence') or {})
    for e in report['relationships']:edge(e,'semantic')
    for layer in FAMILIES:
        for e in report.get(layer,{}).get('relationships',[]):edge(e,layer)
    # A receiving site is a declaration/registration, not proof that its caller
    # executes. Explicit reverse anchor enables future evidence-path traversal.
    for site in report.get('message_communication',{}).get('sites',[]):
        if site.get('caller_id') and site['role'] in ('HANDLER','EVENT_LISTENER','CLIENT_SUBSCRIBE'):
            structural(site['id'],site['caller_id'],'MESSAGE_SITE_OWNER',site['evidence'])
    graph=dict(project_id=pid,nodes=sorted(nodes.values(),key=lambda n:n['id']),relationships=sorted(edges.values(),key=lambda e:e['id']))
    return graph


def store_path(pid):
    importer.get_report(pid)
    path=importer.ROOT/pid/'graph-v2.rl'
    if path.is_symlink():raise GraphProblem('Unsafe V2 database path')
    return path


def read_graph(conn,pid):
    ns=rows(conn,'MATCH (n:RGV2Node) RETURN count(n) AS total')[0]['total']
    es=rows(conn,'MATCH (:RGV2Node)-[r:RGV2Link]->(:RGV2Node) RETURN count(r) AS total')[0]['total']
    if ns>MAX_NODES or es>MAX_EDGES:raise GraphProblem('V2 read limit exceeded')
    nodes=[]
    for x in rows(conn,'MATCH (n:RGV2Node) RETURN n.id AS id,n.name AS name,n.kind AS kind,n.status AS status,n.payload AS payload'):
        n=json.loads(x['payload'])
        if any(n[k]!=x[k] for k in ('id','name','kind','status')):raise GraphProblem('Relate node readback mismatch')
        nodes.append(n)
    rels=rows(conn,'MATCH (a:RGV2Node)-[r:RGV2Link]->(b:RGV2Node) RETURN a.id AS source,b.id AS target,r.payload AS payload,r.kind AS kind,r.status AS status,r.id AS id')
    edges=[]
    for x in rels:
        e=json.loads(x['payload'])
        if any(e[k]!=x[k] for k in ('source','target','status','id')) or e['relationship']!=x['kind']:raise GraphProblem('Relate relationship readback mismatch')
        edges.append(e)
    if len(nodes)!=ns or len(edges)!=es or len({n['id'] for n in nodes})!=ns or len({e['id'] for e in edges})!=es:raise GraphProblem('V2 persisted identity/count mismatch')
    ids={n['id'] for n in nodes}
    if any(e['source'] not in ids or e['target'] not in ids for e in edges):raise GraphProblem('Persisted dangling V2 relationship')
    if '@v2-project:'+pid not in ids:raise GraphNotBuilt('No completed V2 graph')
    return dict(project_id=pid,nodes=sorted(nodes,key=lambda n:n['id']),relationships=sorted(edges,key=lambda e:e['id']))


def persist(path,graph,root):
    expected=digest(graph);pid=graph['project_id'];meta=next(n['fact'] for n in graph['nodes'] if n['id']=='@v2-project:'+pid)
    with connection(path) as conn:
        conn.autocommit=False
        try:
            rows(conn,'MATCH (n:RGV2Node) DETACH DELETE n')
            for batch in batches(graph['nodes']):
                payload=[dict(id=n['id'],kind=n['kind'],name=n['name'],status=n['status'],payload=canonical(n)) for n in batch]
                rows(conn,'UNWIND $items AS x CREATE (:RGV2Node {id:x.id,kind:x.kind,name:x.name,status:x.status,payload:x.payload})',{'items':payload})
            for batch in batches(graph['relationships']):
                payload=[dict(id=e['id'],source=e['source'],target=e['target'],kind=e['relationship'],status=e['status'],payload=canonical(e)) for e in batch]
                rows(conn,'UNWIND $items AS x MATCH (a:RGV2Node {id:x.source}), (b:RGV2Node {id:x.target}) CREATE (a)-[:RGV2Link {id:x.id,kind:x.kind,status:x.status,payload:x.payload}]->(b)',{'items':payload})
            if digest(read_graph(conn,pid))!=expected:raise GraphProblem('Transactional V2 graph readback mismatch')
            if snapshot(root)[0]!=meta['source_snapshot']:raise GraphProblem('Source changed before graph commit')
            conn.commit()
        except Exception:
            conn.rollback();raise
    with connection(path,True) as conn:
        if digest(read_graph(conn,pid))!=expected:raise GraphProblem('Reopened V2 graph readback mismatch')
    return expected


def build(pid,**options):
    with LOCK:
        path=store_path(pid);root=path.parent/'source';report=analyze_project(pid,**options);graph=assemble(report)
        fingerprint=persist(path,graph,root)
        return {**stats(graph),'database':f'projects/{pid}/graph-v2.rl','persisted':True,'readback_verified':True,'graph_digest':fingerprint,'v1_graph_untouched':True}


def load(pid):
    with LOCK:
        path=store_path(pid)
        if not path.exists():raise GraphNotBuilt('Build the V2 project graph first')
        with connection(path,True) as conn:graph=read_graph(conn,pid)
        meta=next(n['fact'] for n in graph['nodes'] if n['id']=='@v2-project:'+pid)
        if snapshot(path.parent/'source')[0]!=meta['source_snapshot']:raise GraphProblem('V2 graph is stale; rebuild it')
        return graph


def stats(graph):
    pid=graph['project_id'];m=next(n['fact'] for n in graph['nodes'] if n['id']=='@v2-project:'+pid)
    return dict(project_id=pid,storage='Relate',graph_version=2,nodes=len(graph['nodes']),relationships=len(graph['relationships']),node_kinds=dict(Counter(n['kind'] for n in graph['nodes'])),relationship_types=dict(Counter(e['relationship'] for e in graph['relationships'])),relationship_statuses=dict(Counter(e['status'] for e in graph['relationships'])),source_snapshot=m['source_snapshot'],semantic_fact_digest=m['semantic_fact_digest'],integration=m['integration'],layers=m['layers'],coverage_summary={k:v for k,v in m['coverage'].items() if k!='file_details'},graph_digest=digest(graph),freshness='source snapshot checked on read; dependency/catalog registrations reflect the last build')


def neighbors(pid,node_id,direction,limit):
    """One-hop Cypher traversal of the actual Relate database, not a cached graph."""
    with LOCK:
        path=store_path(pid)
        if not path.exists():raise GraphNotBuilt('Build the V2 project graph first')
        with connection(path,True) as conn:
            meta=rows(conn,'MATCH (n:RGV2Node {id:$id}) RETURN n.payload AS payload',{'id':'@v2-project:'+pid})
            if len(meta)!=1:raise GraphNotBuilt('No completed V2 graph')
            if snapshot(path.parent/'source')[0]!=json.loads(meta[0]['payload'])['fact']['source_snapshot']:raise GraphProblem('V2 graph is stale; rebuild it')
            root=rows(conn,'MATCH (n:RGV2Node {id:$id}) RETURN n.payload AS payload',{'id':node_id})
            if len(root)!=1:raise NodeNotFound(node_id)
            patterns={'outgoing':'(a:RGV2Node {id:$id})-[r:RGV2Link]->(b:RGV2Node)','incoming':'(a:RGV2Node)-[r:RGV2Link]->(b:RGV2Node {id:$id})'}
            if direction not in patterns:raise GraphProblem('Invalid direction')
            if type(limit)!=int or not 1<=limit<=500:raise GraphProblem('Invalid limit')
            found=rows(conn,'MATCH '+patterns[direction]+' RETURN a.payload AS a,b.payload AS b,r.payload AS edge ORDER BY r.id LIMIT '+str(limit+1),{'id':node_id})
    ns={node_id:json.loads(root[0]['payload'])};es=[]
    for item in found[:limit]:
        for k in ('a','b'):
            n=json.loads(item[k]);ns[n['id']]=n
        es.append(json.loads(item['edge']))
    return dict(project_id=pid,root=node_id,direction=direction,storage='Relate',nodes=list(ns.values()),relationships=es,truncated=len(found)>limit,interpretation='One-hop persisted relationship inspection, not verified runtime impact.')
