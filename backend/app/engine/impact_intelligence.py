"""16C: read-only impact review with source-set classification and route context.
The frozen scenario traversal remains authoritative. Route context is not an
additional impact result; neither it nor AI prose establishes runtime behavior.
"""
from collections import Counter
from copy import deepcopy
from . import ai_runtime as ai, hybrid, explanation_guardrails as guard
from .architecture_intelligence import build_view, source_location, NONPROD

PURPOSE = 'impact-review-16C-v1'
SCOPES = {'PRODUCTION','TEST','EXAMPLE','BUILD','UNKNOWN'}


def prepare(snapshot, node_id, analysis='change', scenario='component_error', depth=4, limit=12, question=''):
    # Work on one immutable-by-contract persisted snapshot, not different reads.
    p = ai.explanation_packet(snapshot,node_id,analysis,scenario,depth,limit,question)
    tech = guard.technical(p)
    v = build_view(snapshot, depth=6, route_limit=100, path_limit=30)
    if v['graph_digest'] != p['graph_digest']:
        raise hybrid.HybridError('Impact and architecture snapshot mismatch')
    nodes = {n['id']:n for n in snapshot['nodes']}
    files = {n['fact']['path']:n['fact'] for n in snapshot['nodes'] if n['kind']=='file' and n['layer']=='inventory'}
    def scope(ev):
        ev = source_location(ev)
        s = files.get(ev['file'],{}).get('source_set','UNKNOWN') if ev else 'UNKNOWN'
        return s if s in SCOPES else 'UNKNOWN'
    def node_scope(n):
        return scope(nodes[n]['evidence'])
    def summary(path):
        target = path['target']['id']
        steps = path['steps']
        visited = [p['root']['id']]+[s['impact_to']['id'] for s in steps]
        source_sets = sorted({node_scope(n) for n in visited}|{scope(s['evidence']) for s in steps})
        # Never call an unknown or mixed/test-mediated path production.
        if node_scope(target) in NONPROD:
            category = node_scope(target)+'_REVIEW'
        elif set(source_sets)&NONPROD:
            category = 'NONPRODUCTION_MEDIATED_REVIEW'
        elif source_sets == ['PRODUCTION']:
            category = 'PRODUCTION_SOURCE_REVIEW'
        else:
            category = 'UNKNOWN_SCOPE_REVIEW'
        return dict(path_id=path['id'],target_id=target,target_source_set=node_scope(target),
                    path_source_sets=source_sets,category=category,
                    effect=path.get('effect','CHANGE_REVIEW'),confidence=path['confidence'],
                    candidate_evidence=(path.get('evidence_basis')=='INCLUDES_CANDIDATE' or path['confidence']=='POSSIBLE_PATH' or any(s['status']=='CANDIDATE' or s.get('candidate_evidence') or s.get('conditional') for s in steps)),
                    review_action=('Review the cited test or nonproduction dependency; do not count it as a production outage.' if category in {'TEST_REVIEW','EXAMPLE_REVIEW','BUILD_REVIEW','NONPRODUCTION_MEDIATED_REVIEW'} else
                                   'Inspect the cited dependency and compatibility assumptions before changing this identity.' if analysis=='change' else
                                   'Verify error containment, recovery and reachability under the selected hypothetical scenario.'),
                    runtime_verified=False)
    reviews = [summary(path) for path in p['paths']]
    # Include exact forward architecture prefixes ending at the selected root.
    # These are contextual witnesses, not inferred impacts or additional exposure counts.
    contexts=[]
    for endpoint in v['endpoints']:
        if endpoint['id']==node_id:
            continue
        matches=[]
        for witness in endpoint['paths']:
            steps=[]
            for s in witness['steps']:
                steps.append(s)
                if s['target_id']==node_id:
                    matches.append(steps);break
        if matches:
            steps=min(matches,key=lambda s:(len(s),[e['edge_id'] for e in s]))
            conditional=endpoint['status']=='CANDIDATE' or any(e['status']=='CANDIDATE' or nodes[e['target_id']]['status']=='CANDIDATE' for e in steps)
            contexts.append(dict(endpoint_id=endpoint['id'],http_method=endpoint['http_method'],path=endpoint['path'],
                 source_set=endpoint['source_set'],root_id=node_id,steps=steps,
                 confidence='CANDIDATE_PATH' if conditional else 'STATIC_OR_DECLARED_PATH',
                 status='ARCHITECTURE_CONTEXT_ONLY',runtime_verified=False))
    contexts.sort(key=lambda c:(len(c['steps']),c['endpoint_id']))
    endpoint_impacts=[r['path_id'] for r in reviews if nodes[r['target_id']]['kind']=='endpoint']
    context=dict(root_source_set=node_scope(node_id),path_reviews=reviews,
                 returned_path_categories=dict(sorted(Counter(r['category'] for r in reviews).items())),
                 endpoint_impact_path_ids=endpoint_impacts,endpoint_context=contexts[:20],
                 endpoint_context_discovered=len(contexts),endpoint_context_returned=min(len(contexts),20),
                 architecture_inventory_truncated=v['inventory_truncated']['endpoints'],
                 architecture_partial_endpoints=sum(bool(e['truncation_reasons']) for e in v['endpoints']),
                 architecture_bounds=v['bounds'],
                 limitations=['Source-set classification comes from persisted file inventory; it does not verify deployment.',
                 'Categories count returned witnesses, not the entire affected set. Test dependencies are not production outages.',
                 'Endpoint context links are bounded forward dependency witnesses to the selected root; they are not extra impact results, execution traces or confirmed outages.',
                 'Missing or omitted witnesses do not establish safety. Business consequences and mitigation effectiveness are unknown.'])
    return {'technical':tech,'packet':p,'context':context}


def outbound(prepared):
    # Reuse the frozen explanation transport/schema. Route context stays local;
    # only classification of already selected impact paths is sent.
    p=deepcopy(prepared['packet'])
    p['review_context']={'purpose':PURPOSE,'domain_context':'NOT_SUPPLIED',
                         'path_reviews':deepcopy(prepared['context']['path_reviews']),
                         'notice':'Only engineering review actions requested; no business hypotheses, runtime or mitigation conclusions.'}
    ai.checked_packet(p)
    return p


def preview(prepared):
    if not prepared['packet']['paths']:raise hybrid.HybridError('No supported impact witnesses')
    return {**ai.review(outbound(prepared),PURPOSE),'system_message':ai.EXPLAIN_SYSTEM}


def interpret(prepared, review_digest=None):
    result={'version':PURPOSE,'technical':deepcopy(prepared['technical']),'context':deepcopy(prepared['context']),
            'status':'DETERMINISTIC_ONLY','provider_called':False,'claims':[],'rejected':[],
            'ai_semantic_quality':'NOT_EVALUATED'}
    if review_digest is None:return result
    if not prepared['packet']['paths']:raise hybrid.HybridError('No supported impact witnesses')
    p=outbound(prepared);dest=ai.approve(p,PURPOSE,review_digest)
    result.update(provider_called=True,status='PROVIDER_FAILED')
    try:
        raw=ai.explanation_provider(p,dest)
        # Keep original indexes in rejection records; reject out-of-phase business claims.
        checked=guard.validate(p,raw)
        accepted=[];rejected=list(checked['rejected']);seen=set()
        bad={r['index'] for r in rejected};valid=iter(checked['claims'])
        for i,c in enumerate(raw['claims']):
            if i in bad:continue
            claim=next(valid)
            key=(claim['kind'],tuple(claim['path_ids']),claim['edge_id'],claim['text'])
            if claim['kind']!='RECOMMENDATION':rejected.append({'index':i,'reason':'Business context not supplied; business claims withheld'})
            elif key in seen:rejected.append({'index':i,'reason':'Duplicate recommendation'})
            else:accepted.append(claim);seen.add(key)
    except hybrid.HybridError:
        result['provider_error']='Provider failed or returned invalid claims; deterministic review retained.'
        return result
    result.update(status='AI_HYPOTHESES_ONLY',claims=accepted,rejected=sorted(rejected,key=lambda r:r['index']),
                  ai_semantic_quality='HUMAN_REVIEW_REQUIRED' if accepted else 'NO_ACCEPTED_CLAIMS')
    return result
