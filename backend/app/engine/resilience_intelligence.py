"""16D: evidence-linked review tasks, never automatic remediation or risk estimates."""
from copy import deepcopy
from . import ai_runtime as ai, hybrid, explanation_guardrails as guard, impact_intelligence as impact

PURPOSE = 'resilience-review-16D-v1'


def prepare(snapshot, **options):
    p = impact.prepare(snapshot, **options)
    ctx, tech = p['context'], p['technical']
    paths = {v['path_id']: v for v in tech['technical_paths']}
    tasks = []

    def add(rule, text, checks, path_ids=(), endpoint_context=(), scope='GRAPH_SCOPE_REVIEW'):
        ids = list(dict.fromkeys(path_ids))
        edges = list(dict.fromkeys(s['edge_id'] for pid in ids for s in paths[pid]['steps']))
        routes = list(endpoint_context)
        tasks.append(dict(id=f'review-{len(tasks)+1}', rule=rule, action=text,
                          verification_steps=checks, path_ids=ids, edge_ids=edges,
                          endpoint_context_ids=[c['endpoint_id'] for c in routes],
                          endpoint_context_edge_ids=list(dict.fromkeys(s['edge_id'] for c in routes for s in c['steps'])),
                          scope=scope, status='REVIEW_REQUIRED', runtime_verified=False,
                          mitigation_verified=False, automatic_change=False))

    production = [r['path_id'] for r in ctx['path_reviews'] if r['category']=='PRODUCTION_SOURCE_REVIEW']
    nonprod = [r['path_id'] for r in ctx['path_reviews'] if r['category'] in {'TEST_REVIEW','EXAMPLE_REVIEW','BUILD_REVIEW','NONPRODUCTION_MEDIATED_REVIEW'}]
    uncertain = [r['path_id'] for r in ctx['path_reviews'] if r['category']=='UNKNOWN_SCOPE_REVIEW' or r['candidate_evidence']]
    if production:
        if tech['analysis']=='change':
            add('CALLER_COMPATIBILITY','Review the affected production-source contracts before changing the selected component.',
                ['Inspect each cited dependency and argument, result or data contract.', 'Run relevant integration tests; confirm the changed contract remains compatible.'],production,scope='PRODUCTION_SOURCE_REVIEW')
        else:
            add('FAILURE_CONTAINMENT','Check whether the selected hypothetical failure can propagate through the cited production-source paths.',
                ['Inspect the path assumptions and actual error handling.', 'Reproduce the scenario in a controlled test environment and observe caller behavior.', 'Verify recovery and consistency before choosing a mitigation.'],production,scope='PRODUCTION_SOURCE_REVIEW')
    # Endpoint context is not an additional impact result, or proof of a shared runtime dependency.
    routes = [c for c in ctx['endpoint_context'] if c['source_set']=='PRODUCTION']
    if len({c['endpoint_id'] for c in routes}) >= 2:
        add('SHARED_ENDPOINT_DEPENDENCY','Review the selected component as a shared source dependency of the listed endpoints.',
            ['Confirm each listed route actually reaches the component in its deployed configuration.', 'Exercise affected route contracts independently; verify error isolation.'],endpoint_context=routes,scope='ARCHITECTURE_CONTEXT_ONLY')
    if nonprod:
        add('EXISTING_NONPRODUCTION_REFERENCES','Inspect the existing test or nonproduction dependencies relevant to the selected component.',
            ['Check which cited tests exercise the proposed change or hypothetical failure.', 'Run relevant tests and add missing assertions if needed; a test reference is not coverage proof.'],nonprod,scope='NONPRODUCTION_REVIEW')
    if production and not any(r['category']=='TEST_REVIEW' for r in ctx['path_reviews']):
        add('TEST_DISCOVERY','Search for relevant tests before treating the change or failure scenario as covered.',
            ['Search beyond returned paths for test cases and indirect fixtures.', 'Verify actual test coverage; no returned test caller does not imply no tests exist.'],production,scope='BOUNDED_TEST_DISCOVERY')
    if uncertain or any(c['confidence']=='CANDIDATE_PATH' for c in routes):
        add('EVIDENCE_VERIFICATION','Verify candidate relationships and uncertain source classifications before selecting a mitigation.',
            ['Check cited source bindings, route registrations and deployment configuration.', 'Do not promote candidate paths to confirmed execution.'],uncertain, [c for c in routes if c['confidence']=='CANDIDATE_PATH'])
    # Scenario-specific actions only when a returned production path contains relevant evidence.
    scenario=tech['scenario']
    db=[pid for pid in production if any(s['relationship'] in {'POSSIBLY_READS_FROM','POSSIBLY_WRITES_TO','POSSIBLY_DELETES_FROM','READS_FROM','WRITES_TO','DELETES_FROM'} for s in paths[pid]['steps'])]
    if tech['analysis']=='failure' and scenario=='database_unavailable' and db:
        add('DATABASE_FAILURE_REVIEW','Check transaction behavior and data consistency under the hypothetical database failure.',
            ['Verify the actual transaction boundaries, error handling and partial-write behavior.', 'Before considering retries, verify operation idempotency and rollback behavior in a controlled test.'],db,scope='PRODUCTION_SOURCE_REVIEW')
    if tech['truncated'] or ctx['architecture_inventory_truncated'] or ctx['architecture_partial_endpoints'] or ctx['endpoint_context_discovered']>ctx['endpoint_context_returned']:
        add('BOUNDED_ANALYSIS','Review analysis limits before interpreting the returned paths as exhaustive.',
            ['Inspect the recorded truncation reasons and architecture bounds.', 'Repeat with appropriate bounds or additional source review; absence of a witness is not proof of safety.'])
    if not paths:
        add('INSUFFICIENT_EVIDENCE','No impact witness was returned; withhold component-specific mitigation advice.',
            ['Verify the selected identity and analysis scope.', 'Inspect unresolved references and configuration before drawing a resilience conclusion.'])
    review=dict(tasks=tasks,task_count=len(tasks),review_order='Rule order for inspection, not severity or failure probability',
                limitations=['All tasks are conditional engineering review actions, not proven defects or fixes.',
                'No automatic code changes, numeric risk, business losses or mitigation effectiveness are inferred.',
                'Source classifications and endpoint context are not deployment or runtime verification.'])
    return {'impact':p,'review':review}


def outbound(prepared):
    p=impact.outbound(prepared['impact'])
    # Route-only context remains local. Provider can only cite existing impact paths.
    p['review_context']['purpose']=PURPOSE
    p['review_context']['resilience_tasks']=[{k:t[k] for k in ('id','rule','action','path_ids','verification_steps')} for t in prepared['review']['tasks'] if t['path_ids']]
    p['review_context']['notice']='Only conditional engineering review actions supported by the selected impact paths. No automatic remediation, business consequences, confirmed runtime behavior or effectiveness.'
    ai.checked_packet(p)
    return p


def preview(prepared):
    if not prepared['impact']['packet']['paths']:raise hybrid.HybridError('No supported impact witnesses')
    return {**ai.review(outbound(prepared),PURPOSE),'system_message':ai.EXPLAIN_SYSTEM}


def interpret(prepared, review_digest=None):
    result=impact.interpret(prepared['impact'])
    result.update(version=PURPOSE,resilience=deepcopy(prepared['review']))
    if review_digest is None:return result
    if not prepared['impact']['packet']['paths']:raise hybrid.HybridError('No supported impact witnesses')
    p=outbound(prepared);dest=ai.approve(p,PURPOSE,review_digest)
    result.update(provider_called=True,status='PROVIDER_FAILED')
    try:
        raw=ai.explanation_provider(p,dest);checked=guard.validate(p,raw)
        accepted=[];rejected=list(checked['rejected']);bad={r['index'] for r in rejected};valid=iter(checked['claims']);seen=set()
        for i in range(len(raw['claims'])):
            if i in bad:continue
            c=next(valid);key=(tuple(c['path_ids']),c['edge_id'],c['text'])
            if c['kind']!='RECOMMENDATION':rejected.append({'index':i,'reason':'Business hypotheses withheld'})
            elif key in seen:rejected.append({'index':i,'reason':'Duplicate recommendation'})
            else:accepted.append(c);seen.add(key)
    except hybrid.HybridError:
        result['provider_error']='Provider failed or returned invalid claims; local review retained.'
        return result
    result.update(status='AI_HYPOTHESES_ONLY',claims=accepted,rejected=sorted(rejected,key=lambda r:r['index']),
                  ai_semantic_quality='HUMAN_REVIEW_REQUIRED' if accepted else 'NO_ACCEPTED_CLAIMS')
    return result
