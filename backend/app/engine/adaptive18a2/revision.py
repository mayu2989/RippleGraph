"""Additive shared-context revision; old predictions and graph identities stay intact."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
from app.engine.inventory import snapshot
from app.engine.semantic.audit import digest,Coordinates
from app.graph import project_graph_v2 as graph
from .context import build
from .framework import extract
VERSION='18A2-v1'
LAYERS={'fastapi_architecture','python_database'}

def prepare(root,parent):
    root=Path(root).resolve();pid=parent['project_id'];before=digest(parent);snap,_=snapshot(root)
    meta=next(n['fact'] for n in parent['nodes'] if n['id']=='@v2-project:'+pid)
    if meta['source_snapshot']!=snap or not meta.get('root_revision') or meta.get('shared_context_revision') or any(n['status']=='AI_INFERRED' or n['layer']=='hybrid' for n in parent['nodes']+parent['relationships']):raise ValueError('18A1 deterministic parent required')
    report,worker,context=build(root,pid,meta['root_revision']['roots'])
    arch,db=extract(report,worker,worker.aliases);report['fastapi_architecture']=arch;report['python_database']=db
    observed=graph.assemble(report);out=deepcopy(parent);ns={n['id']:n for n in out['nodes']};es={e['id']:e for e in out['relationships']};counts=Counter();decisions=[];coords={};files={f['path']:f for f in report['files']}
    def valid(ev):
        path=ev.get('file');f=files.get(path)
        if not f or f['language']!='Python' or f['source_set']!='PRODUCTION':return False
        if path not in coords:coords[path]=Coordinates((root/path).read_bytes(),'Python')
        return coords[path].valid(ev)
    def decision(state,row,reason=None):
        counts[state]+=1;decisions.append({'id':row['id'],'state':state,'layer':row['layer'],'kind':row.get('relationship',row.get('kind')),'reason':reason})
    # A semantic ID must map to the exact original declaration, never a name-only match.
    for n in observed['nodes']:
        if n['layer']!='semantic' or n['kind']=='reference':continue
        old=ns.get(n['id'])
        if not old or any(old[k]!=n[k] for k in ('kind','name','evidence')):raise ValueError('semantic declaration identity conflict '+n['id'])
    rejected=set()
    for n in observed['nodes']:
        if n['layer'] not in LAYERS or n['kind']=='analysis_observation':continue
        old=ns.get(n['id'])
        if old:
            if any(old[k]!=n[k] for k in ('kind','name','evidence','status')):
                rejected.add(n['id']);decision('NODE_CONFLICT_WITHHELD',n)
            else:decision('EXISTING_NODE',n)
            continue
        if n['status']=='AMBIGUOUS' or not valid(n['evidence']):rejected.add(n['id']);decision('NODE_WITHHELD',n,'ambiguous_or_nonproduction');continue
        n=deepcopy(n);n['status']='CANDIDATE';n['fact'].update(status='CANDIDATE',shared_context_digest=context['context_digest'],runtime_verified=False)
        ns[n['id']]=n;decision('ADDED_NODE',n)
    for e in observed['relationships']:
        if e['layer'] not in LAYERS:continue
        old=es.get(e['id'])
        if old:
            if any(old[k]!=e[k] for k in ('source','target','relationship','evidence','status')):decision('EDGE_CONFLICT_WITHHELD',e)
            else:decision('EXISTING_EDGE',e)
            continue
        a,b=e['source'],e['target']
        if a in rejected or b in rejected or a not in ns or b not in ns or e['status']=='AMBIGUOUS' or not valid(e['evidence']):decision('EDGE_WITHHELD',e,'unmapped_or_ambiguous');continue
        if any(ns[x]['layer']=='semantic' and not valid(ns[x]['evidence']) for x in (a,b)):decision('EDGE_WITHHELD',e,'nonproduction_symbol');continue
        e=deepcopy(e);e['status']='CANDIDATE';e['fact'].update(status='CANDIDATE',shared_context_digest=context['context_digest'],runtime_verified=False);es[e['id']]=e;decision('ADDED_EDGE',e)
    if len(ns)>graph.MAX_NODES or len(es)>graph.MAX_EDGES:raise ValueError('graph budget')
    detail={'version':VERSION,'context':context,'counts':dict(counts),'decisions':decisions,'fastapi':{k:v for k,v in arch.items() if k in {'counts','withheld','limitations','digest'}},'database':{k:v for k,v in db.items() if k in {'counts','withheld','limitations','digest'}},'runtime_verified':False}
    ns['@v2-project:'+pid]['fact']['shared_context_revision']={**detail,'parent_digest':before}
    out['nodes']=sorted(ns.values(),key=lambda n:n['id']);out['relationships']=sorted(es.values(),key=lambda e:e['id'])
    if digest(parent)!=before or snapshot(root)[0]!=snap:raise ValueError('parent/source changed')
    return out,{**detail,'parent_digest':before,'candidate_digest':digest(out),'source_snapshot':snap}
