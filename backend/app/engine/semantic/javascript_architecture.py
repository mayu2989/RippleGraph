"""Candidate framework topology backed by the virtual TypeScript compiler."""
from collections import Counter, defaultdict, deque

from ..contracts import ContractError, Evidence, ident
from .audit import digest

VERSION = '1.5-javascript-architecture'
MAX_DEPTH = 12
MAX_PATHS = 2000
MAX_OVERLAP_CHECKS = 250000


def extract(report, observations):
    if report.get('semantic_audit', {}).get('status') != 'PASS':
        raise ContractError('JavaScript architecture requires audited semantic facts')
    project_id = report['project_id']
    symbols = {s['id']: s for s in report['symbols'] if s['language'] in {'JavaScript', 'TypeScript'}}
    files = {f['path']: f for f in report['files']}
    parsed = {f['file'] for f in report['coverage']['file_details']
              if f['language'] in {'JavaScript', 'TypeScript'} and f['status'] in {'parsed', 'partial'}}
    routers, modules, routes, mounts, entries = {}, {}, [], [], []
    endpoints, relationships, withheld = [], [], []

    def evidence(site):
        value = {key: site[key] for key in ('file', 'line', 'column', 'end_line')}
        value['method'] = 'typescript_framework_binding'
        Evidence(**value).validate(files)
        if value['file'] not in parsed:
            raise ContractError('JavaScript architecture evidence requires analyzed source')
        return value

    def withhold(row, reason):
        withheld.append({'reason': reason, 'framework': row.get('framework'), 'evidence': row['evidence'],
                         'subject_id': row.get('owner') or row.get('identity'), 'status': 'WITHHELD'})

    def edge(kind, source, target, row, **data):
        at = row['evidence']
        return {'id': ident('javascript-architecture-edge', project_id, kind, source, target, at['file'], at['line'], at['column']),
                'source': source, 'target': target, 'kind': kind, 'status': 'CANDIDATE', 'evidence': at,
                'support_fact_ids': [x for x in (source, target) if x in symbols], **data}

    for raw in observations:
        if raw['evidence']['file'] not in parsed:
            continue  # the worker output was discarded by an upstream analysis limit
        row = {**raw, 'evidence': evidence(raw['evidence']), 'support': [evidence(site) for site in raw.get('support', [])]}
        kind, identity = row['kind'], row.get('identity')
        if kind == 'withheld':
            withhold(row, row['reason'])
        elif kind in {'express_owner', 'nest_application'}:
            if identity not in symbols:
                withhold(row, 'framework_factory_declaration_unavailable')
                continue
            symbol = symbols[identity]
            framework = 'Express' if kind == 'express_owner' else 'NestJS'
            router = {'id': ident('javascript-router', project_id, identity), 'symbol_id': identity,
                      'name': symbol['qualified_name'], 'module_id': symbol['module_id'], 'framework': framework,
                      'router_type': row.get('owner_type', 'application'), 'status': 'CANDIDATE',
                      'evidence': row['evidence'], 'support_evidence': row['support']}
            routers[identity] = router, row
        elif kind == 'nest_module' and identity in symbols:
            modules[identity] = row
            if None in [*row['controllers'], *row['imports']]:
                withhold(row, 'partially_unresolved_module_registration')
        elif kind in {'express_route', 'nest_route'}:
            routes.append(row)
        elif kind == 'express_mount':
            mounts.append(row)
        elif kind == 'react_render':
            entries.append(row)

    children = defaultdict(list)
    for row in mounts:
        owner = routers.get(row['owner'])
        target = routers.get(row['target'])
        if not owner or not target:
            withhold(row, 'mount_identity_missing')
            continue
        prefix = row['prefix']
        relationships.append(edge('INCLUDES_ROUTER', owner[0]['id'], target[0]['id'], row, prefix=prefix,
                                  prefix_status='LITERAL' if prefix is not None else 'UNRESOLVED',
                                  **({'support_evidence': row['support']} if row['support'] else {})))
        if prefix is None:
            withhold(row, 'dynamic_express_mount_prefix')
        else:
            children[row['owner']].append(row)

    valid_routes = defaultdict(list)
    for row in routes:
        if (row['target'] not in symbols or symbols[row['target']]['module_id'] != row['module_id']
                or symbols[row['target']].get('has_implementation') is False):
            withhold(row, 'handler_identity_missing_or_cross_module')
        elif files[row['evidence']['file']]['source_set'] == 'PRODUCTION' and symbols[row['target']]['source_set'] == 'TEST':
            withhold(row, 'production_route_to_test_handler')
        else:
            valid_routes[row['owner']].append(row)

    mounted = set()

    def publish(router, route, prefix, chain, topology):
        suffix = route['path']
        path = (prefix if router['framework'] == 'Express' and prefix and suffix == '/' else prefix + suffix) or '/'
        if len(path) > 512 or len(endpoints) >= MAX_PATHS:
            withhold(route, 'composed_route_limit')
            return
        at = route['evidence']
        handler = route['target']
        endpoint = {'id': ident('javascript-endpoint', project_id, router['id'], handler, route['method'], path,
                                at['file'], at['line'], at['column'], chain),
                    'path': path, 'name': path, 'http_method': route['method'], 'handler_id': handler,
                    'framework': router['framework'], 'root_id': router['id'], 'module_id': router['module_id'],
                    'status': 'CANDIDATE', 'http_match_eligible': True, 'evidence': at, 'mount_evidence': chain,
                    'support_evidence': [*topology, *route['support']], 'support_fact_ids': [handler]}
        endpoints.append(endpoint)
        mounted.add(id(route))

    for identity, (router, _) in routers.items():
        if router['framework'] != 'Express' or router['router_type'] != 'application':
            continue
        queue = deque([(identity, '', (), (identity,), ())])
        visits = 0
        while queue:
            current, prefix, chain, ancestors, mount_support = queue.popleft()
            visits += 1
            if visits > MAX_PATHS:
                withhold(routers[current][1], 'express_mount_topology_limit')
                break
            for route in valid_routes[current]:
                publish(router, route, prefix, list(chain), [*router['support_evidence'], *mount_support])
            for mount in children[current]:
                child = mount['target']
                if child in ancestors or len(ancestors) == MAX_DEPTH:
                    withhold(mount, 'express_mount_cycle_or_depth_limit')
                    continue
                queue.append((child, prefix + mount['prefix'], (*chain, mount['evidence']), (*ancestors, child), (*mount_support, *mount['support'])))

    for router, application in routers.values():
        if router['framework'] != 'NestJS':
            continue
        if application['target'] not in modules or not application['registered'] or application['prefix'] is None:
            withhold(application, 'nest_bootstrap_or_prefix_unresolved')
            continue
        queue = deque([application['target']])
        visited, controllers = set(), set()
        while queue and len(visited) < MAX_PATHS:
            identity = queue.popleft()
            if identity in visited or identity not in modules:
                continue
            visited.add(identity)
            module = modules[identity]
            for controller in module['controllers']:
                if controller in controllers:
                    continue
                controllers.add(controller)
                for route in valid_routes[controller]:
                    publish(router, route, application['prefix'], [module['evidence']], router['support_evidence'])
            queue.extend(module['imports'])
        if queue:
            withhold(application, 'nest_module_topology_limit')

    for rows in valid_routes.values():
        for route in rows:
            if id(route) not in mounted:
                withhold(route, 'route_has_no_supported_application_mount')

    # A literal/literal match can overlap a parameter route in order-sensitive JS routers.
    # Keep both declaration witnesses and prevent them becoming selectable HTTP matches.
    by_method = defaultdict(list)
    for endpoint in endpoints:
        parts = endpoint['path'].lower().strip('/').split('/')
        by_method[endpoint['root_id'], endpoint['http_method'], len(parts)].append((parts, endpoint))
    comparisons = 0
    for group in by_method.values():
        for i, (parts, endpoint) in enumerate(group):
            for other, peer in group[i+1:]:
                comparisons += 1
                if comparisons > MAX_OVERLAP_CHECKS:
                    break
                if all(a == b or a.startswith('{') and b or b.startswith('{') and a for a, b in zip(parts, other)):
                    for candidate in (endpoint, peer):
                        candidate.update(status='AMBIGUOUS', http_match_eligible=False)
            if comparisons > MAX_OVERLAP_CHECKS:
                break
        if comparisons > MAX_OVERLAP_CHECKS:
            for endpoint in endpoints:
                endpoint.update(status='AMBIGUOUS', http_match_eligible=False)
            withhold(endpoints[0], 'route_overlap_check_limit')
            break
    for endpoint in endpoints:
        if endpoint['status'] == 'AMBIGUOUS':
            withhold(endpoint, 'overlapping_javascript_routes')
        relationships.append(edge('HANDLED_BY', endpoint['id'], endpoint['handler_id'], endpoint,
                                  status=endpoint['status']))

    react = []
    for row in entries:
        if row['target'] not in symbols or symbols[row['target']]['module_id'] != row['module_id']:
            withhold(row, 'root_component_identity_missing_or_cross_module')
            continue
        at = row['evidence']
        rid = ident('react-entry', project_id, at['file'], at['line'], at['column'])
        react.append({'id': rid, 'name': 'React root', 'framework': 'React', 'module_id': row['module_id'],
                      'status': 'CANDIDATE', 'evidence': at, 'support_evidence': row['support']})
        relationships.append(edge('RENDERS_COMPONENT', rid, row['target'], row))

    seen_files = sum(f['language'] in {'JavaScript', 'TypeScript'} for f in report['files'])
    result = {'version': VERSION, 'project_id': project_id, 'source_snapshot': report['source_snapshot'],
              'semantic_fact_digest': report['semantic_audit']['fact_digest'],
              'status': 'UNAVAILABLE' if not parsed else 'PARTIAL' if withheld or len(parsed) < seen_files else
                        'COMPLETED' if observations else 'NOT_APPLICABLE',
              'routers': sorted((item[0] for item in routers.values()), key=lambda item: item['id']),
              'endpoints': sorted(endpoints, key=lambda item: item['id']), 'react_entries': sorted(react, key=lambda item: item['id']),
              'relationships': sorted(relationships, key=lambda item: item['id']), 'withheld': sorted(withheld, key=digest),
              'counts': {'analyzed_files': len(parsed), 'unavailable_files': seen_files - len(parsed),
                         'routers': len(routers), 'endpoints': len(endpoints), 'react_entries': len(react),
                         'relationships': len(relationships), 'withheld': len(withheld),
                         'by_reason': dict(Counter(row['reason'] for row in withheld))},
              'limitations': ['Framework identities use lexical import evidence and declared packages with registered declaration bindings when available.',
                              'Express supports direct factories, bounded chained use/route registrations, single-use literal route tables with direct forEach mounts, unique CommonJS object exports, and narrowly source-bound Promise.resolve callback forwarding. Mounted root paths are represented without the trailing slash; strict routing and dispatch are unverified. Forwarded callback relationships are candidates, not proof of execution. Dynamic exports, barrel re-exports, computed paths, middleware behavior and other wrappers remain unsupported or unverified.',
                              'NestJS supports direct routing decorators with selected imported Swagger and Nest metadata (including class/method UseGuards), literal module graphs and bounded direct NestFactory bootstrap calls (including an async call with an inline catch handler). Dynamic modules, arbitrary decorator composition, middleware/pipe/guard behavior, versioning and deployed prefixes are unverified.',
                              'React supports compiler-bound createRoot renders to one project component, including a direct React StrictMode wrapper. Rendering, DOM routes and runtime dispatch are unverified.']}
    result['digest'] = digest(result)
    return result
