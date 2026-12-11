"""Bounded dispatch-aware traversal adapter over a readback-verified candidate graph.
Only validated candidate edges are projected to the existing CALLS traversal policy.
Projection never changes or persists the source graph; results restore real edge identities.
"""
from app.graph import change_impact_v2 as change,failure_impact_v2 as failure
from app.engine.semantic.audit import digest
from .revision import LAYER,TIER,VERSION

def project(g):
    byid={e['id']:e for e in g['relationships']};nodes={n['id']:n for n in g['nodes']};edges=[];mapped={}
    for e in g['relationships']:
        if e['layer']!=LAYER or e['relationship']!='POTENTIAL_DISPATCH':edges.append(e);continue
        f=e['fact'];call=byid.get(f.get('call_edge_id'));support=f.get('support_fact_ids',[])
        if not call or call['layer']!='semantic' or call['relationship']!='CALLS' or call['status'] not in {'STATIC_RESOLVED','CANDIDATE'} or call['source']!=e['source'] or call['target']!=f.get('declaration_id') or e['status']!='CANDIDATE' or f.get('tier')!=TIER or f.get('runtime_verified') is not False or e['verified_impact_allowed'] is not False or not all(x in byid or x in nodes for x in support) or not any(nodes.get(x,{}).get('layer')==LAYER and nodes[x]['kind']=='analysis_observation' for x in support):raise ValueError('invalid dispatch edge')
        proofs=[nodes[x]['fact'] for x in support if x in nodes and nodes[x]['layer']==LAYER and nodes[x]['kind']=='analysis_observation']
        if len(proofs)!=1 or proofs[0].get('call_edge_id')!=call['id'] or proofs[0].get('declaration_id')!=call['target'] or proofs[0].get('caller_id')!=call['source'] or e['target'] not in proofs[0].get('known_implementation_ids',[]) or proofs[0].get('state')!='CANDIDATES_EMITTED':raise ValueError('dispatch premise mismatch')
        mapped[e['id']]=e;edges.append({**e,'layer':'semantic','relationship':'CALLS'})
    return {**g,'relationships':edges},mapped

def restore(g,r,mapped,key):
    reached={r['root']['id']};counts={}
    for x in r[key]:
        reached.add(x['node']['id'])
        for p in x['path']:
            reached.update((p['from_node']['id'],p['to_node']['id']))
            if p['edge_id'] in mapped:
                e=mapped[p['edge_id']];p.update(layer=LAYER,relationship='POTENTIAL_DISPATCH',dispatch_assumptions=e['fact']['assumptions'],declaration_id=e['fact']['declaration_id'],call_edge_id=e['fact']['call_edge_id'])
                if key=='impacts':p['rationale']='caller_may_dispatch_to_implementation_at_this_site'
                else:p['assumption']='The receiver selects this implementation at this call site, the call is reached and error is not contained or recovered.';p['effect']='POSSIBLE_DISPATCH_ERROR'
        if key=='exposures':
            x['effect']=x['path'][-1]['effect'];counts[x['effect']]=counts.get(x['effect'],0)+1
    if key=='exposures':r['counts']['by_returned_effect']=counts
    covered={n['fact'].get('call_edge_id') for n in g['nodes'] if n['layer']==LAYER and n['kind']=='analysis_observation' and n['fact'].get('state') in {'CANDIDATES_EMITTED','NO_DISPATCH_CANDIDATE'} and n['fact'].get('dispatch_class') in {'NON_VIRTUAL','EXACT_RECEIVER'}}
    frontier=[dict(call_edge_id=e['id'],caller_id=e['source'],declaration_id=e['target'],reason='RUNTIME_DISPATCH_OR_COVERAGE_NOT_ESTABLISHED') for e in g['relationships'] if e['layer']=='semantic' and e['relationship']=='CALLS' and e['source'] in reached and e['id'] not in covered]
    r.update(version=VERSION+'-traversal',graph_digest=digest(g),dispatch_frontier=frontier[:500],dispatch_frontier_truncated=len(frontier)>500,limitations=[*r['limitations'],'Dispatch candidates are site-specific, not verified runtime selection; frontier is restricted to returned/reached path nodes. Existing static declaration paths are not runtime claims.'])
    return r

def change_analyze(g,node,mode='possible',depth=5,limit=100):
    p,m=project(g);return restore(g,change.analyze(p,node,mode,depth,limit),m,'impacts')
def failure_analyze(g,node,scenario='component_error',depth=6,limit=100):
    p,m=project(g)
    if scenario not in {'component_error','database_unavailable'}:p=g
    return restore(g,failure.analyze(p,node,scenario,depth,limit),m,'exposures')
