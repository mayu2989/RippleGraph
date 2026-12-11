"""Bounded, read-only change dependency analysis over a persisted V2 snapshot.
A path is a review obligation, not a prediction that code will break.
"""
from collections import Counter, defaultdict, deque
from app.graph import project_graph_v2 as graph
from app.engine.semantic.audit import digest

VERSION = '8.0.0-change-impact'
STATIC = {'STATIC_RESOLVED', 'DECLARED'}
UNCERTAIN = {'CANDIDATE', 'AMBIGUOUS', 'UNRESOLVED', 'AI_INFERRED'}
MAX_WORK = 100000
MAX_STATES = 8000
# Only named layer/kind combinations. Reverse means source depends on target.
REVERSE = {
    'semantic': {'CALLS', 'CONSTRUCTS', 'IMPORTS', 'USES_COMPONENT', 'USES_TYPE', 'ACCESSES_FIELD', 'REFERENCES_METHOD'},
    'spring_routes': {'HANDLED_BY'},
    'spring_repositories': {'MANAGES_ENTITY', 'USES_REPOSITORY', 'REQUIRES_TYPE', 'POSSIBLE_BEAN', 'DECLARES_INJECTION'},
    'jpa_schema': {'MAPS_TO_TABLE', 'MAPS_TO_COLUMN', 'REFERENCES_ENTITY', 'POSSIBLE_FOREIGN_KEY'},
    'database_operations': {'HAS_REPOSITORY_OPERATION', 'ON_REPOSITORY', 'POSSIBLY_READS_FROM', 'POSSIBLY_WRITES_TO', 'POSSIBLY_DELETES_FROM'},
    'query_dependencies': {'POSSIBLE_QUERY_JOIN_KEY', 'POSSIBLE_QUERY_READ_COLUMN', 'POSSIBLE_QUERY_TABLE_DEPENDENCY', 'POSSIBLE_QUERY_WRITE_COLUMN'},
    'sql_migrations': {'SQL_TABLE_DEPENDS_ON', 'SQL_DECLARED_FOREIGN_KEY', 'POSSIBLE_NATIVE_SQL_TABLE', 'POSSIBLE_NATIVE_SQL_READ_COLUMN', 'POSSIBLE_NATIVE_SQL_WRITE_COLUMN'},
    'physical_schema': {'OBSERVED_DB_TABLE_DEPENDENCY', 'OBSERVED_DB_FOREIGN_KEY', 'POSSIBLE_PHYSICAL_TABLE', 'POSSIBLE_PHYSICAL_COLUMN', 'POSSIBLE_MIGRATION_PHYSICAL_TABLE', 'POSSIBLE_MIGRATION_PHYSICAL_COLUMN'},
    'http_communication': {'DECLARES_HTTP_REQUEST', 'POSSIBLE_HTTP_ROUTE'},
    'transaction_effects': {'DECLARES_TRANSACTION', 'POSSIBLE_TRANSACTION_CONTEXT', 'POSSIBLE_IMPLICIT_COLUMN_WRITE', 'POSSIBLE_LIFECYCLE_INSERT_COLUMN_WRITE', 'POSSIBLE_ENTITY_MUTATION'},
    'python_database': {'MAPS_TO_TABLE', 'MAPS_TO_COLUMN', 'POSSIBLE_FOREIGN_KEY', 'POSSIBLE_ORM_RELATIONSHIP',
                        'HAS_DATABASE_OPERATION', 'USES_QUERY', 'POSSIBLY_USES_MODEL',
                        'POSSIBLY_READS_FROM', 'POSSIBLY_WRITES_TO'},
}
# Not every relation above is a runtime causal edge. In particular, mapping and
# database intent express change-review dependencies, not actual execution.
UNSELECTABLE = {'project', 'module', 'file', 'reference', 'role_claim', 'analysis_observation', 'migration_catalog', 'catalog_snapshot'}
LIMITATIONS = [
    'Assumes a potentially incompatible change to the selected identity; no diff, signature comparison, runtime execution or failure prediction.',
    'STATIC_OR_DECLARED_PATH describes persisted static bindings or declarations, not verified breakage or runtime reachability.',
    'POSSIBLE_PATH includes at least one conditional relationship or uncertain node; AI hypotheses, ambiguous and unresolved edges are not traversed.',
    'Only the explicit layer/kind/direction policy is traversed. Containment, broad file/class expansion, arbitrary SQL/ORM effects, dynamic dispatch and missing framework coverage are not inferred.',
    'One shortest discovered witness per confidence state; static paths preferred over possible paths. Not all paths or a complete affected set.',
    'Source freshness is checked by V2 load; registered dependencies and database metadata reflect the last build.',
]


def arc(e, nodes):
    """Return (changed, dependent, conditional, rationale) or None."""
    layer, kind, status = e['layer'], e['relationship'], e['status']
    if layer == 'hybrid' or status not in STATIC | {'CANDIDATE'}:
        return None
    a, b = e['source'], e['target']
    if any(nodes[n]['status'] == 'AI_INFERRED' for n in (a, b)):
        return None
    conditional = status == 'CANDIDATE' or any(nodes[n]['status'] in UNCERTAIN for n in (a, b))
    if kind in REVERSE.get(layer, ()):
        return b, a, conditional, 'dependent_references_changed_target'
    if layer == 'python_database' and kind == 'HAS_COLUMN':
        return b, a, conditional, 'table_declares_column_schema'
    if layer == 'fastapi_dependencies' and kind == 'POSSIBLE_FASTAPI_DEPENDENCY' and status == 'CANDIDATE':
        return b, a, True, 'declared_dependency_consumer_may_require_provider'
    if layer == 'fastapi_architecture' and status == 'CANDIDATE':
        if any(nodes[node]['status'] in {'AMBIGUOUS', 'UNRESOLVED'} for node in (a, b)):
            return None
        if kind == 'POSSIBLE_FASTAPI_DEPENDENCY':
            return b, a, True, 'declared_dependency_consumer_may_require_provider'
        if kind == 'HANDLED_BY':
            return b, a, True, 'declared_endpoint_may_use_changed_handler'
        if kind == 'INCLUDES_ROUTER':
            return b, a, True, 'router_mount_may_use_changed_router'
    if layer == 'javascript_architecture' and status == 'CANDIDATE':
        if any(nodes[node]['status'] in {'AMBIGUOUS', 'UNRESOLVED'} for node in (a, b)):
            return None
        if kind == 'HANDLED_BY':
            return b, a, True, 'declared_endpoint_may_use_changed_handler'
        if kind == 'INCLUDES_ROUTER':
            return b, a, True, 'router_mount_may_use_changed_router'
        if kind == 'RENDERS_COMPONENT':
            return b, a, True, 'declared_render_entry_may_use_changed_component'
    if layer == 'message_communication':
        if kind == 'POSSIBLE_STOMP_HANDLER':
            return b, a, True, 'client_depends_on_handler_contract'
        if kind in {'POSSIBLE_STOMP_DELIVERY', 'POSSIBLE_APPLICATION_EVENT_DELIVERY'}:
            return a, b, True, 'receiver_may_depend_on_producer_contract'
        if kind == 'DECLARES_MESSAGE_SITE':
            role = nodes[b]['fact'].get('role')
            if role in {'CLIENT_SEND'}:
                return b, a, True, 'client_send_site_owner'
            if role in {'SERVER_SEND', 'SERVER_USER_SEND', 'EVENT_PUBLISH'}:
                return a, b, True, 'producer_owner_to_send_site'
    if layer == 'inventory' and kind == 'MESSAGE_SITE_OWNER':
        role = nodes[a]['fact'].get('role')
        if role == 'HANDLER':
            return b, a, True, 'changed_handler_to_declared_destination'
        if role in {'EVENT_LISTENER', 'CLIENT_SUBSCRIBE'}:
            return a, b, True, 'receiving_site_to_owner'
    return None


def brief(n):
    return {k: n[k] for k in ('id', 'kind', 'name', 'status', 'layer', 'evidence')}


def analyze(snapshot, node_id, mode='possible', depth=5, limit=100):
    if mode not in {'static', 'possible'} or type(depth) is not int or not 1 <= depth <= 8 or type(limit) is not int or not 1 <= limit <= 500:
        raise graph.GraphProblem('Invalid impact mode, depth or limit')
    nodes = {n['id']: n for n in snapshot['nodes']}
    if node_id not in nodes:
        raise graph.NodeNotFound(node_id)
    root = nodes[node_id]
    if root['kind'] in UNSELECTABLE or root['status'] == 'AI_INFERRED':
        raise graph.GraphProblem('Select a source symbol, endpoint, operation or schema identity; broad inventory and AI roots are unsupported')
    adj = defaultdict(list)
    skipped = Counter()
    for e in snapshot['relationships']:
        direction = arc(e, nodes)
        if direction is None:
            skipped['excluded_by_policy'] += 1
            continue
        a, b, cond, why = direction
        if mode == 'static' and cond:
            skipped['conditional_excluded'] += 1
            continue
        adj[a].append((b, cond, e, why))
    for items in adj.values():
        items.sort(key=lambda x: (x[0], x[1], x[2]['id']))
    initial = (node_id, root['status'] in UNCERTAIN)
    parents = {initial: None}
    distances = {initial: 0}
    queue = deque([initial] if mode == 'possible' or not initial[1] else [])
    work = 0
    reasons = set()
    while queue:
        current = queue.popleft()
        a, inherited = current
        hops = distances[current]
        for b, cond, e, why in adj[a]:
            work += 1
            if work > MAX_WORK:
                reasons.add('work_budget'); queue.clear(); break
            state = (b, inherited or cond)
            if b == node_id or state in parents:
                continue
            if hops >= depth:
                # Reconsider after search: another shorter path may reach it.
                continue
            if len(parents) >= MAX_STATES:
                reasons.add('state_budget'); queue.clear(); break
            parents[state] = (current, e, why, cond)
            distances[state] = hops + 1
            queue.append(state)
    for state, hops in distances.items():
        if hops == depth and any(b != node_id and (b, state[1] or cond) not in parents for b, cond, _, _ in adj[state[0]]):
            reasons.add('depth_limit'); break
    best = {}
    for state in parents:
        if state[0] == node_id:
            continue
        # Prefer static over conditional even when the static witness is longer.
        if state[0] not in best or not state[1]:
            best[state[0]] = state
    ordered = sorted(best.values(), key=lambda s: (s[1], distances[s], s[0]))
    if len(ordered) > limit:
        reasons.add('result_limit')
    impacts = []
    for state in ordered[:limit]:
        path = []; cursor = state
        while parents[cursor] is not None:
            previous, e, why, cond = parents[cursor]
            path.append(dict(from_node=brief(nodes[previous[0]]), to_node=brief(nodes[cursor[0]]),
                edge_id=e['id'], relationship=e['relationship'], layer=e['layer'], status=e['status'],
                stored_source=e['source'], stored_target=e['target'], direction='forward' if e['source']==previous[0] else 'reverse',
                conditional=cond, rationale=why, evidence=e['evidence'], support_fact_ids=e['fact'].get('support_fact_ids', []),
                runtime_verified=False, verified_impact_allowed=False))
            cursor=previous
        impacts.append(dict(node=brief(nodes[state[0]]), confidence='POSSIBLE_PATH' if state[1] else 'STATIC_OR_DECLARED_PATH',
                            hops=distances[state], path=list(reversed(path)), runtime_verified=False, verified_impact_allowed=False))
    meta=nodes.get('@v2-project:'+snapshot['project_id'],{}).get('fact',{})
    return dict(version=VERSION, project_id=snapshot['project_id'], graph_digest=digest(snapshot), root=brief(root),
                source_snapshot=meta.get('source_snapshot'), analysis_stages=meta.get('integration',{}).get('stages',{}),
                mode=mode, depth=depth, limit=limit, impacts=impacts,
                counts=dict(discovered=len(ordered), returned=len(impacts), static_or_declared=sum(not s[1] for s in ordered), possible=sum(s[1] for s in ordered)),
                truncated=bool(reasons), truncation_reasons=sorted(reasons), graph_wide_exclusions=dict(skipped),
                examined_arcs=work, runtime_verified=False, limitations=LIMITATIONS)


def from_relate(pid, node_id, mode='possible', depth=5, limit=100):
    # Same immutable snapshot for every path. V2 load reads Cypher rows from
    # Relate, validates identities and checks source freshness before returning.
    # Bounded directional traversal is in Python, not a recursive Cypher query.
    result = analyze(graph.load(pid), node_id, mode, depth, limit)
    return {**result, 'storage': 'Relate', 'traversal': 'bounded_policy_bfs_over_persisted_snapshot'}
