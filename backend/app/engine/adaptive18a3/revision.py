"""Add database operation lineage to a snapshot-bound shared-context graph."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
from app.engine.inventory import snapshot
from app.engine.semantic.audit import digest,Coordinates
from app.engine.adaptive18a2.context import build
from app.graph import project_graph_v2 as graph
from .database import FactoryAnalysis
VERSION='18A3-v1'

def prepare(root,parent):
    root=Path(root).resolve();pid=parent['project_id'];before=digest(parent);snap,_=snapshot(root)
    meta=next(n['fact'] for n in parent['nodes'] if n['id']=='@v2-project:'+pid)
    if meta['source_snapshot']!=snap or not meta.get('shared_context_revision') or meta.get('database_lineage_revision') or any(n['status']=='AI_INFERRED' or n['layer']=='hybrid' for n in parent['nodes']+parent['relationships']):raise ValueError('18A2 deterministic parent required')
    report,worker,context=build(root,pid,meta['root_revision']['roots'])
    if context!=meta['shared_context_revision']['context']:raise ValueError('shared context drift')
    db=FactoryAnalysis(report,worker).run();report['python_database']=db
    observed=graph.assemble(report);out=deepcopy(parent);ns={n['id']:n for n in out['nodes']};es={e['id']:e for e in out['relationships']};counts=Counter();decisions=[];coords={};files={f['path']:f for f in report['files']}
    def valid(ev):
        path=ev.get('file');f=files.get(path)
        if not f or f['language']!='Python' or f['source_set']!='PRODUCTION':return False
        if path not in coords:coords[path]=Coordinates((root/path).read_bytes(),'Python')
        return coords[path].valid(ev)
    def decision(state,row):
        counts[state]+=1;decisions.append({'id':row['id'],'state':state,'kind':row.get('relationship',row.get('kind'))})
    for n in observed['nodes']:
        if n['layer']=='semantic' and n['kind']!='reference':
            old=ns.get(n['id'])
            if not old or any(old[k]!=n[k] for k in ('kind','name','evidence')):raise ValueError('semantic declaration identity conflict')
    accepted=set()
    # Only new operations (not table schemas or speculative cross-model facts).
    for n in observed['nodes']:
        if n['layer']!='python_database' or n['kind']!='database_operation':continue
        if n['id'] in ns:decision('EXISTING_OPERATION',n);continue
        f=n['fact'];tables=f.get('table_ids',[]);subject=f.get('subject_id');proof=f.get('session_lineage')
        if (f.get('query_id') and f['query_id'] not in ns) or not tables or subject not in ns or not valid(n['evidence']) or any(t not in ns or ns[t]['kind']!='logical_table' or not valid(ns[t]['evidence']) for t in tables) or (proof and not all(valid(proof[k]) for k in ('factory','context'))):decision('OPERATION_WITHHELD',n);continue
        # Require unique operation owner and exact existing logical-table identity.
        if not valid(ns[subject]['evidence']):decision('OPERATION_WITHHELD',n);continue
        n=deepcopy(n);n['fact'].update(shared_context_digest=context['context_digest'],runtime_verified=False);ns[n['id']]=n;accepted.add(n['id']);decision('ADDED_OPERATION',n)
    for e in observed['relationships']:
        if e['layer']!='python_database' or e['relationship'] not in {'HAS_DATABASE_OPERATION','POSSIBLY_READS_FROM','POSSIBLY_WRITES_TO','USES_QUERY'}:continue
        if not ({e['source'],e['target']}&accepted):continue
        if e['id'] in es or e['source'] not in ns or e['target'] not in ns or e['status']!='CANDIDATE' or not valid(e['evidence']) or (e['fact'].get('model_evidence') and not valid(e['fact']['model_evidence'])):raise ValueError('operation edge reconciliation conflict')
        e=deepcopy(e);e['fact'].update(shared_context_digest=context['context_digest'],runtime_verified=False);es[e['id']]=e;decision('ADDED_EDGE',e)
    if len(ns)>graph.MAX_NODES or len(es)>graph.MAX_EDGES:raise ValueError('graph budget')
    detail=dict(version=VERSION,context_digest=context['context_digest'],counts=dict(counts),decisions=decisions,database={k:db[k] for k in ('counts','limitations','digest','withheld')},runtime_verified=False)
    ns['@v2-project:'+pid]['fact']['database_lineage_revision']={**detail,'parent_digest':before}
    out['nodes']=sorted(ns.values(),key=lambda n:n['id']);out['relationships']=sorted(es.values(),key=lambda e:e['id'])
    if digest(parent)!=before or snapshot(root)[0]!=snap:raise ValueError('parent/source changed')
    return out,{**detail,'parent_digest':before,'candidate_digest':digest(out),'source_snapshot':snap}
