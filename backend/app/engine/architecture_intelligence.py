"""Read-only, bounded architecture view of a persisted V2 graph.
This is an evidence packet, not an execution trace or an AI conclusion.
"""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json

VERSION = '16B.1-architecture-evidence'
ALLOWED = {'DECLARED', 'STATIC_RESOLVED', 'CANDIDATE'}
REJECT_NODE = {'AI_INFERRED', 'AMBIGUOUS', 'UNRESOLVED', 'EXTERNAL'}
CALLABLE = {'method', 'function', 'constructor'}
TABLE = {'logical_table', 'physical_table', 'migration_table'}
ENDPOINT_LAYERS = {'spring_routes', 'fastapi_architecture', 'javascript_architecture'}
NONPROD = {'TEST', 'EXAMPLE', 'BUILD'}
MAX_NODES, MAX_EDGES = 45000, 70000
LIMITATIONS = [
    'Bounded source-level declarations and dependency witnesses, not runtime execution or deployed topology.',
    'Inventory source_set is a source classification, not evidence of production deployment.',
    'Test, example and build targets are excluded from route flows; unknown source sets are not asserted to be production.',
    'Only explicit handler, call and supported database-operation relationships are followed; no name-based joining.',
    'Candidate paths do not prove execution, successful queries, committed writes, business consequences or resilience.',
    'One shortest discovered witness per target and confidence state; omitted paths or absent links do not establish safety.',
    'No provider contact, no graph writes, no raw source snippets. Names and source locations can still be confidential.',
]

class ArchitectureError(ValueError):
    pass


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')).hexdigest()


def source_location(value):
    if not isinstance(value, dict) or not isinstance(value.get('file'), str):
        return None
    # Never include arbitrary fact payloads or source snippets.
    result = {k: value[k] for k in ('file', 'method') if isinstance(value.get(k), str)}
    for k in ('line', 'column', 'end_line'):
        if type(value.get(k)) is int and value[k] > 0:
            result[k] = value[k]
    return result


def allowed_edge(e, a, b):
    """Explicit layer/kind/type contract; never follow a relationship by name alone."""
    if e['status'] not in ALLOWED or e['layer'] == 'hybrid':
        return False
    if any(n['status'] in REJECT_NODE or n['layer'] == 'hybrid' for n in (a, b)):
        return False
    layer, kind = e['layer'], e['relationship']
    ak, bk = a['kind'], b['kind']
    if layer in ENDPOINT_LAYERS and kind == 'HANDLED_BY':
        return ak == 'endpoint' and bk in CALLABLE
    if layer == 'semantic' and kind == 'CALLS':
        return ak in CALLABLE and bk in CALLABLE and e['status'] == 'STATIC_RESOLVED'
    if layer in {'database_operations', 'python_database'}:
        if kind == ('HAS_REPOSITORY_OPERATION' if layer == 'database_operations' else 'HAS_DATABASE_OPERATION'):
            return ak in CALLABLE and bk == 'database_operation'
        if kind in {'POSSIBLY_READS_FROM', 'POSSIBLY_WRITES_TO', 'POSSIBLY_DELETES_FROM'}:
            return ak == 'database_operation' and bk in TABLE and e['status'] == 'CANDIDATE'
    return False


def build_view(snapshot, *, depth=6, route_limit=80, path_limit=12, state_limit=256, work_limit=100000):
    for name, v, hi in [('depth', depth, 8), ('route_limit', route_limit, 100), ('path_limit', path_limit, 30), ('state_limit', state_limit, 512), ('work_limit', work_limit, 200000)]:
        if type(v) is not int or not 1 <= v <= hi:
            raise ArchitectureError('Invalid '+name)
    pid = snapshot['project_id']
    ns, es = snapshot['nodes'], snapshot['relationships']
    if len(ns) > MAX_NODES or len(es) > MAX_EDGES:
        raise ArchitectureError('Graph exceeds supported size')
    nodes = {n['id']: n for n in ns}
    if len(nodes) != len(ns) or len({e['id'] for e in es}) != len(es):
        raise ArchitectureError('Duplicate graph identity')
    meta = nodes.get('@v2-project:'+pid)
    if not meta or meta['kind'] != 'project' or meta['fact'].get('project_id') != pid:
        raise ArchitectureError('Project identity mismatch')
    files = {}
    for n in ns:
        if n['kind'] == 'file' and n['layer'] == 'inventory':
            path = n['fact'].get('path')
            if not isinstance(path, str) or path in files:
                raise ArchitectureError('Missing or duplicate file inventory identity')
            files[path] = n['fact']

    def brief(n):
        ev = source_location(n.get('evidence'))
        f = files.get(ev['file'], {}) if ev else {}
        scope = f.get('source_set', 'UNKNOWN')
        if scope not in {'PRODUCTION', 'TEST', 'EXAMPLE', 'BUILD', 'UNKNOWN'}:
            scope = 'UNKNOWN'
        return dict(id=n['id'], name=n['name'], kind=n['kind'], status=n['status'], layer=n['layer'],
                    evidence=ev, source_set=scope, module_id=f.get('module_id'))

    # AI graph overlays are ignored, including AI-only records in inventories.
    clean = [n for n in ns if n['status'] != 'AI_INFERRED' and n['layer'] != 'hybrid']
    details = {n['id']: brief(n) for n in clean}
    outgoing = defaultdict(list)
    withheld = Counter()
    for e in es:
        a, b = nodes.get(e['source']), nodes.get(e['target'])
        if a is None or b is None:
            raise ArchitectureError('Dangling relationship')
        if not allowed_edge(e, a, b):
            continue
        ev = source_location(e.get('evidence'))
        if ev is None or ev['file'] not in files or 'line' not in ev:
            withheld['missing_source_location'] += 1
            continue
        if details[a['id']]['source_set'] in NONPROD or details[b['id']]['source_set'] in NONPROD or files[ev['file']].get('source_set') in NONPROD:
            withheld['nonproduction_classified'] += 1
            continue
        outgoing[a['id']].append((e, ev))
    for values in outgoing.values():
        values.sort(key=lambda item: item[0]['id'])

    endpoints = sorted((n for n in clean if n['kind'] == 'endpoint' and n['layer'] in ENDPOINT_LAYERS),
                       key=lambda n: (str(n['fact'].get('http_method','')), str(n['fact'].get('path','')), n['id']))
    result = []
    work = 0
    for n in endpoints[:route_limit]:
        root = n['id']
        entry = {**details[root], 'http_method': n['fact'].get('http_method'), 'path': n['fact'].get('path'),
                 'framework': n['fact'].get('framework'), 'handlers': [], 'paths': [], 'truncation_reasons': [], 'runtime_verified': False}
        result.append(entry)
        if n['status'] not in ALLOWED or details[root]['source_set'] in NONPROD:
            entry['flow_status'] = 'WITHHELD_ROOT'
            continue
        if work >= work_limit:
            entry['flow_status'] = 'NOT_EXPLORED'
            entry['truncation_reasons'] = ['global_work_limit']
            continue
        initial = n['status'] == 'CANDIDATE'
        todo = deque([(root, initial, [])]); seen = {(root, initial)}
        truncated = set()
        # Only actual outgoing HANDLED_BY can be first step; an endpoint is never treated as a caller.
        while todo:
            current, conditional, path = todo.popleft()
            if len(path) >= depth:
                if outgoing[current]: truncated.add('depth_limit')
                continue
            for e, ev in outgoing[current]:
                if work >= work_limit:
                    truncated.add('global_work_limit'); todo.clear(); break
                work += 1
                dest = e['target']
                # Never traverse back into the same path, including through a recursive call.
                if dest == root or any(s['target_id'] == dest for s in path):
                    continue
                cond = conditional or e['status'] == 'CANDIDATE' or nodes[dest]['status'] == 'CANDIDATE'
                state = (dest, cond)
                if state in seen:
                    continue
                if len(seen) >= state_limit:
                    truncated.add('state_limit'); todo.clear(); break
                seen.add(state)
                step = dict(edge_id=e['id'], relationship=e['relationship'], layer=e['layer'], status=e['status'],
                            source_id=current, target_id=dest, evidence=ev, direction='forward')
                steps = path + [step]
                target = details[dest]
                if not path and e['relationship'] == 'HANDLED_BY':
                    entry['handlers'].append(target)
                entry['paths'].append(dict(target=target, steps=steps,
                    confidence='CANDIDATE_PATH' if cond else 'STATIC_OR_DECLARED_PATH', runtime_verified=False))
                todo.append((dest, cond, steps))
        # Explore within the work/state/depth limits, then prioritize the handler and database
        # witnesses in the bounded presentation. Do not let a broad call fan-out hide all DB paths.
        paths = entry['paths']
        entry['discovered_witnesses'] = len(paths)
        if len(paths) > path_limit:
            truncated.add('path_limit')
            def priority(p):
                k = p['target']['kind']
                return (0 if len(p['steps']) == 1 else 1 if k in TABLE else 2 if k == 'database_operation' else 3,
                        len(p['steps']), p['target']['id'], p['confidence'])
            entry['paths'] = sorted(paths, key=priority)[:path_limit]
        entry['truncation_reasons'] = sorted(truncated)
        entry['flow_status'] = 'PARTIAL' if truncated else ('GRAPH_WITNESSES' if entry['paths'] else 'NO_SUPPORTED_WITNESS')

    tables = sorted((details[n['id']] for n in clean if n['kind'] in TABLE), key=lambda n: (n['kind'], n['name'], n['id']))
    modules = sorted((details[n['id']] for n in clean if n['kind'] == 'module'), key=lambda n: n['id'])
    facts = meta['fact']
    # Explicitly avoid copying full integration or dependency registrations into the packet.
    return dict(version=VERSION, project_id=pid, graph_digest=digest(snapshot),
        source_snapshot=facts.get('source_snapshot'), provider_called=False, runtime_verified=False,
        counts=dict(nodes=len(ns), relationships=len(es), file_source_sets=dict(sorted(Counter(f.get('source_set','UNKNOWN') for f in files.values()).items())),
            endpoint_declarations=len(endpoints), endpoints_by_status=dict(sorted(Counter(n['status'] for n in endpoints).items())),
            logical_tables=sum(n['kind']=='logical_table' for n in tables), tables=len(tables), modules=len(modules),
            excluded_ai_nodes=len(ns)-len(clean), analysis_observations=sum(n['kind']=='analysis_observation' for n in clean)),
        coverage={k:facts.get('coverage',{}).get(k,{}) for k in ('by_language','files','reference_statuses')},
        modules=modules[:100], tables=tables[:100], endpoints=result,
        bounds=dict(depth=depth, route_limit=route_limit, path_limit=path_limit, state_limit=state_limit, work_limit=work_limit, work_used=work),
        withheld=dict(sorted(withheld.items())), inventory_truncated=dict(endpoints=len(endpoints)>route_limit, tables=len(tables)>100, modules=len(modules)>100),
        limitations=list(LIMITATIONS))
