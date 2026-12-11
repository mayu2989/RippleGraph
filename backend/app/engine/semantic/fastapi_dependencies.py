"""Source-only FastAPI dependency and mounted-route candidates."""

import ast
from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath
import re

from ..contracts import ContractError, ident
from .audit import digest


VERSION = '13.2.0-fastapi-parameter-dependencies'
METHOD = 'python_ast_fastapi_parameter_dependency'
EDGE_KIND = 'POSSIBLE_FASTAPI_DEPENDENCY'
HTTP_METHODS = frozenset({'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'})
ROUTER_CONSTRUCTORS = frozenset({'fastapi.FastAPI', 'fastapi.APIRouter'})
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
MAX_OBSERVATIONS = 4000


def evidence(scope, node):
    return {
        'file': scope.file.path, 'line': node.lineno, 'column': node.col_offset + 1,
        'end_line': node.end_lineno, 'end_column': node.end_col_offset + 1, 'method': METHOD,
    }


def unique_binding(scope, name, before=None):
    entries = scope.bindings.get(name, ())
    if scope.blocked or len(entries) != 1:
        return None
    kind, node, value = entries[0]
    if before is not None and node.end_lineno >= before:
        return None
    return kind, node, value


def attribute_path(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return (node.id, *reversed(parts)) if isinstance(node, ast.Name) else ()


class Bindings:
    def __init__(self, report, worker):
        self.worker = worker
        parsed = {f['file'] for f in report['coverage']['file_details'] if f['status'] == 'parsed'}
        self.scopes = {path: scope for path, scope in getattr(worker, 'scopes', {}).items() if path in parsed}
        self.writes = {
            scope: {attribute_path(node) for node in ast.walk(scope.node)
                    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))}
            for scope in self.scopes.values()
        }
        # A project-owned name must not fall back to a framework import just
        # because its file was skipped or could not be parsed by the worker.
        roots = {module['id']: PurePosixPath(module['root']) for module in report['modules']}
        self.local_packages = set()
        for file in report['files']:
            if file['language'] != 'Python':
                continue
            parts = PurePosixPath(file['path']).with_suffix('').relative_to(roots[file['module_id']]).parts
            if len(parts) > 1 and parts[0] == 'src':
                parts = parts[1:]
            self.local_packages.add((file['module_id'], parts[0]))

    def mutated(self, scope, node):
        path = attribute_path(node)
        return any(path[:length] in self.writes[scope] for length in range(2, len(path) + 1))

    def imported_name(self, scope, node):
        if not isinstance(node, (ast.Name, ast.Attribute)) or self.mutated(scope, node):
            return None
        tag, name = self.worker.expr(scope, node, node.lineno, set())
        if tag in {'external_import', 'stdlib'} and (scope.file.module_id, name.split('.')[0]) not in self.local_packages:
            return name
        return None

    def route(self, scope, node):
        if len(node.decorator_list) != 1:
            return None
        decorator = node.decorator_list[0]
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            return None
        method = decorator.func
        if method.attr not in HTTP_METHODS or not isinstance(method.value, ast.Name) or self.mutated(scope, method):
            return None
        entry = unique_binding(scope, method.value.id, decorator.lineno)
        if (entry and entry[0] == 'assign' and isinstance(entry[2], ast.Call)
                and self.imported_name(scope, entry[2].func) in ROUTER_CONSTRUCTORS):
            return decorator
        return None

    def alias_assignment(self, scope, annotation):
        if isinstance(annotation, ast.Name):
            entry = unique_binding(scope, annotation.id, annotation.lineno)
            if entry and entry[0] == 'from':
                level, module, name = entry[2]
                if level:
                    if not scope.module:
                        return None
                    package = scope.module.split('.')
                    if not scope.file.path.endswith('/__init__.py'):
                        package = package[:-1]
                    if level > len(package):
                        return None
                    module = '.'.join(package[:len(package) - level + 1] + ([module] if module else []))
                tag, imported_scope = self.worker.module(scope, module or '')
                if tag != 'module' or imported_scope.file.path not in self.scopes:
                    return None
                scope, entry = imported_scope, unique_binding(imported_scope, name)
        elif isinstance(annotation, ast.Attribute) and not self.mutated(scope, annotation):
            tag, imported_scope = self.worker.expr(scope, annotation.value, annotation.lineno, set())
            if tag != 'module' or imported_scope.file.path not in self.scopes:
                return None
            scope, entry = imported_scope, unique_binding(imported_scope, annotation.attr)
        else:
            return None
        if entry and entry[0] == 'assign' and isinstance(entry[2], ast.Subscript):
            return scope, entry[1], entry[2]
        return None

    def depends_call(self, scope, node):
        return isinstance(node, ast.Call) and self.imported_name(scope, node.func) == 'fastapi.Depends'

    def dependency_sites(self, scope, parameter, default):
        sites = [(scope, default, None)] if self.depends_call(scope, default) else []
        default_is_depends = bool(sites)
        complex_metadata = False
        annotation = parameter.annotation
        alias = self.alias_assignment(scope, annotation)
        alias_scope, assignment, expression = alias if alias else (scope, None, annotation)
        if (isinstance(expression, ast.Subscript) and isinstance(expression.slice, ast.Tuple)
                and self.imported_name(alias_scope, expression.value) in {'typing.Annotated', 'typing_extensions.Annotated'}):
            alias_evidence = evidence(alias_scope, assignment) if assignment else None
            metadata = expression.slice.elts[1:]
            sites.extend((alias_scope, node, alias_evidence) for node in metadata if self.depends_call(alias_scope, node))
            complex_metadata = len(metadata) > 1 or default_is_depends
        return sites, complex_metadata

    def provider(self, scope, call):
        keywords = {k.arg: k.value for k in call.keywords}
        if len(call.args) > 1 or set(keywords) - {'dependency', 'use_cache'}:
            return None
        if call.args and 'dependency' in keywords:
            return None
        use_cache = keywords.get('use_cache')
        if use_cache is not None and (not isinstance(use_cache, ast.Constant) or type(use_cache.value) is not bool):
            return None
        provider = call.args[0] if call.args else keywords.get('dependency')
        if not isinstance(provider, (ast.Name, ast.Attribute)) or self.mutated(scope, provider):
            return None
        tag, symbol = self.worker.expr(scope, provider, call.lineno, set())
        return symbol if tag == 'decl' and symbol.kind == 'function' else None


def parameters(node):
    positional = node.args.posonlyargs + node.args.args
    defaults = [None] * (len(positional) - len(node.args.defaults)) + node.args.defaults
    return zip(positional + node.args.kwonlyargs, defaults + node.args.kw_defaults)


def extract(report, python_worker):
    coverage = validate_input(report, python_worker)
    bindings = Bindings(report, python_worker)
    return parameter_dependencies(report, bindings, coverage)


def validate_input(report, python_worker):
    audit = report['semantic_audit']
    coverage = report['coverage']['by_language'].get('Python', {})
    context = getattr(python_worker, 'context', None)
    if (audit['status'] != 'PASS' or (coverage.get('parsed') and context is None)
            or (context and (context.project_id != report['project_id']
                            or context.snapshot_sha256 != report['source_snapshot']['sha256']))):
        raise ContractError('FastAPI dependency extraction requires matching audited Python facts')
    return coverage


def parameter_dependencies(report, bindings, coverage):
    audit = report['semantic_audit']
    symbols = {s['id']: s for s in report['symbols'] if s['language'] == 'Python' and s['origin'] == 'HANDWRITTEN'}
    functions = {}
    routes = {}
    for scope in bindings.scopes.values():
        for node in scope.node.body:
            if not isinstance(node, FUNCTIONS):
                continue
            child = scope.children.get(id(node))
            if child is None or child.symbol.id not in symbols:
                continue
            sid = child.symbol.id
            functions[sid] = (scope, node)
            decorator = bindings.route(scope, node)
            if decorator is not None:
                routes[sid] = evidence(scope, decorator)

    relationships = []
    withheld = []
    queued = set(routes)
    queue = deque(sorted(routes))
    truncated = False
    while queue and not truncated:
        consumer = queue.popleft()
        scope, function = functions[consumer]
        for parameter, default in parameters(function):
            sites, complex_metadata = bindings.dependency_sites(scope, parameter, default)
            if not sites:
                continue
            if len(relationships) + len(withheld) >= MAX_OBSERVATIONS:
                truncated = True
                break
            depends_scope, call, alias_evidence = sites[0]
            observation = {
                'parameter': parameter.arg, 'evidence': evidence(scope, parameter),
                'depends_evidence': evidence(depends_scope, call),
                'annotation_alias_evidence': alias_evidence, 'route_evidence': routes.get(consumer),
            }
            reason = None
            if len(sites) > 1:
                reason = 'multiple_depends_declarations'
            elif complex_metadata:
                reason = 'complex_annotated_metadata'
            provider = bindings.provider(depends_scope, call) if reason is None else None
            if (provider is None or provider.id not in functions
                    or (symbols[consumer]['source_set'] == 'PRODUCTION' and provider.source_set == 'TEST')):
                withheld.append({'subject_id': consumer, 'reason': reason or 'provider_binding_not_supported', **observation})
                continue
            provider_scope, provider_node = functions[provider.id]
            relationships.append({
                'id': ident('fastapi-parameter-dependency', consumer, provider.id, parameter.lineno, parameter.col_offset),
                'source': consumer, 'target': provider.id, 'kind': EDGE_KIND, 'status': 'CANDIDATE',
                'resolution_method': METHOD, 'provider_evidence': evidence(provider_scope, provider_node),
                **observation,
            })
            if provider.id not in queued:
                queued.add(provider.id)
                queue.append(provider.id)

    parsed_files = len(bindings.scopes)
    unavailable_files = sum(count for status, count in coverage.items() if status != 'parsed')
    status = 'UNAVAILABLE' if not parsed_files else 'PARTIAL' if withheld or truncated or unavailable_files else 'COMPLETED'
    result = {
        'version': VERSION, 'project_id': report['project_id'], 'source_snapshot': report['source_snapshot'],
        'semantic_fact_digest': audit['fact_digest'], 'status': status,
        'counts': {'route_declarations': len(routes), 'reachable_functions': len(queued),
                   'relationships': len(relationships), 'withheld': len(withheld),
                   'parsed_python_files': parsed_files, 'unavailable_python_files': unavailable_files,
                   'observation_limit_reached': truncated,
                   'withheld_by_reason': dict(Counter(row['reason'] for row in withheld))},
        'relationships': sorted(relationships, key=lambda row: row['id']),
        'withheld': sorted(withheld, key=lambda row: (row['subject_id'], row['evidence']['line'], row['evidence']['column'])),
        'limitations': [
            'Candidates cover single direct HTTP-method decorators on top-level FastAPI/APIRouter instances and reachable source functions.',
            'Supported parameter syntax is explicit Depends defaults or typing.Annotated metadata, including one top-level annotation alias.',
            'Runtime mounting, overrides, application/router/decorator dependency lists, Security, callable objects and decorated providers are outside this model.',
            'Source imports establish candidate framework names. Installed framework versions, reflective mutation and runtime dependency execution are unverified.',
        ],
    }
    result['digest'] = digest(result)
    return result


ARCHITECTURE_VERSION = '14.5.0-fastapi-architecture'
ARCHITECTURE_METHOD = 'python_ast_fastapi_architecture'
ROUTER_KINDS = {'fastapi.FastAPI': 'application', 'fastapi.APIRouter': 'router'}
ROUTE_METHODS = HTTP_METHODS | {'api_route'}
SECURITY_CONSTRUCTORS = frozenset({
    'fastapi.security.APIKeyCookie', 'fastapi.security.APIKeyHeader',
    'fastapi.security.APIKeyQuery', 'fastapi.security.HTTPBasic',
    'fastapi.security.HTTPBearer', 'fastapi.security.HTTPDigest',
    'fastapi.security.OAuth2PasswordBearer', 'fastapi.security.OAuth2AuthorizationCodeBearer',
    'fastapi.security.OpenIdConnect',
})
DEPENDENCY_CONSTRUCTORS = {
    f'{module}.{name}': name
    for module in ('fastapi', 'fastapi.params', 'fastapi.param_functions')
    for name in ('Depends', 'Security')
}
MAX_MOUNT_DEPTH = 16
PATH = re.compile(r'(?:[a-zA-Z0-9_./~%-]|\{[a-zA-Z_][a-zA-Z0-9_]*(?::(?:str|int|float|uuid|path))?\})*')
PATH_PARAMETER = re.compile(r'\{[a-zA-Z_][a-zA-Z0-9_]*(?::(\w+))?\}')


def architecture_evidence(scope, node):
    return {**evidence(scope, node), 'method': ARCHITECTURE_METHOD}


def literal_path(node, *, prefix=False):
    if not isinstance(node, ast.Constant) or type(node.value) is not str:
        return None
    path = node.value
    if len(path) > 512 or (path and not path.startswith('/')) or not PATH.fullmatch(path):
        return None
    if '//' in path or any(part in {'.', '..'} for part in path.split('/')):
        return None
    if prefix and (path.endswith('/') or '{' in path):
        return None
    return path


def call_keywords(call):
    return {item.arg: item.value for item in call.keywords}


def call_argument(call, name):
    kwargs = call_keywords(call)
    if None in kwargs or len(call.args) > 1 or (call.args and name in kwargs):
        return None
    return call.args[0] if call.args else kwargs.get(name)


class ArchitectureBindings(Bindings):
    """Resolve unique lexical source bindings without evaluating expressions."""
    def mutated(self, scope, node):
        while scope not in self.writes and scope.parent is not None:
            scope = scope.parent
        return super().mutated(scope, node)

    def from_module(self, scope, level, module):
        if level:
            package = scope.module.split('.') if scope.module else []
            if PurePosixPath(scope.file.path).name != '__init__.py':
                package = package[:-1]
            if level > len(package):
                return None
            module = '.'.join(package[:len(package) - level + 1] + ([module] if module else []))
        tag, target = self.worker.module(scope, module or '')
        if tag == 'module' and target.file.path in self.scopes:
            return target
        return None

    def source_binding(self, scope, expression):
        return self.follow_expression(scope, expression, frozenset())

    def follow_expression(self, scope, expression, seen):
        if isinstance(expression, ast.Name):
            return self.follow(scope, expression.id, expression.lineno, seen)
        if isinstance(expression, ast.Attribute) and not self.mutated(scope, expression):
            tag, target = self.worker.expr(scope, expression.value, expression.lineno, set())
            if tag == 'module' and target.file.path in self.scopes:
                return self.follow(target, expression.attr, None, seen)
        return None

    def follow(self, scope, name, before, seen):
        key = (scope.file.path, name)
        if (isinstance(scope.node, ast.ClassDef) and name not in scope.bindings
                and not scope.blocked and scope.parent is not None):
            return self.follow(scope.parent, name, before, seen)
        if key in seen or len(seen) >= MAX_MOUNT_DEPTH:
            return None
        entry = unique_binding(scope, name, before)
        if entry is None:
            return None
        kind, node, value = entry
        seen = seen | {key}
        if kind == 'from':
            level, module, imported = value
            other = self.from_module(scope, level, module)
            if other is not None:
                return self.follow(other, imported, None, seen)
            return None
        if kind == 'assign' and isinstance(value, (ast.Name, ast.Attribute)):
            return self.follow_expression(scope, value, seen)
        return scope, name, kind, node, value

    def alias_assignment(self, scope, annotation):
        binding = self.source_binding(scope, annotation)
        if binding and binding[2] == 'assign' and isinstance(binding[4], ast.Subscript):
            return binding[0], binding[3], binding[4]
        return None

    def dependency_kind(self, scope, node):
        return DEPENDENCY_CONSTRUCTORS.get(self.imported_name(scope, node.func)) if isinstance(node, ast.Call) else None

    def depends_call(self, scope, node):
        return self.dependency_kind(scope, node) is not None

    def dependency_target(self, scope, call, functions, symbols):
        kwargs = call_keywords(call)
        kind = self.dependency_kind(scope, call)
        allowed = {'dependency', 'use_cache', 'scopes'} if kind == 'Security' else {'dependency', 'use_cache'}
        if kwargs.keys() - allowed or (call.args and 'dependency' in kwargs):
            return None, 'unsupported_dependency_arguments'
        cache = kwargs.get('use_cache')
        if cache is not None and (not isinstance(cache, ast.Constant) or type(cache.value) is not bool):
            return None, 'unsupported_dependency_arguments'
        scopes = kwargs.get('scopes')
        if scopes is not None and not (
            isinstance(scopes, ast.Constant) and scopes.value is None
            or isinstance(scopes, (ast.List, ast.Tuple))
            and all(isinstance(node, ast.Constant) and type(node.value) is str for node in scopes.elts)
        ):
            return None, 'dynamic_security_scopes'
        node = call_argument(call, 'dependency')
        if node is None:
            return None, 'implicit_or_unsupported_provider'
        binding = self.source_binding(scope, node)
        tag, symbol = self.worker.expr(scope, node, call.lineno, set())
        if tag == 'decl' and symbol.id in functions:
            return {'target': symbol.id, 'provider_binding': 'project_function'}, None
        if binding is None:
            return None, 'provider_binding_not_supported'
        owner, _name, tag, statement, expression = binding
        if owner not in self.writes:
            return None, 'provider_binding_not_supported'
        if tag == 'decl' and expression.id in functions:
            return {'target': expression.id, 'provider_binding': 'project_function'}, None
        if tag == 'unknown' and isinstance(statement, FUNCTIONS) and len(statement.decorator_list) == 1:
            decorator = statement.decorator_list[0]
            deco = decorator.func if isinstance(decorator, ast.Call) else decorator
            empty_factory = not isinstance(decorator, ast.Call) or not (decorator.args or decorator.keywords)
            provider = owner.children.get(id(statement))
            if (empty_factory and self.imported_name(owner, deco) in {'functools.cache', 'functools.lru_cache'}
                    and provider is not None and provider.symbol.id in functions):
                return {'target': provider.symbol.id, 'provider_binding': 'stdlib_cached_wrapper',
                        'provider_binding_evidence': architecture_evidence(owner, decorator)}, None
        if tag != 'assign' or not isinstance(expression, ast.Call):
            return None, 'provider_binding_not_supported'
        if self.imported_name(owner, expression.func) in SECURITY_CONSTRUCTORS:
            return None, 'external_security_provider'
        tag, cls = self.worker.expr(owner, expression.func, expression.lineno, set())
        if tag != 'decl' or cls.kind != 'class' or cls.id not in symbols:
            return None, 'provider_binding_not_supported'
        tag, member = self.worker.member(cls, '__call__', set(), True)
        if tag != 'decl' or member.owner_id != cls.id or member.id not in symbols:
            return None, 'provider_binding_not_supported'
        class_scope = self.worker.class_scopes[cls.id]
        definition = next((node for node in class_scope.node.body if isinstance(node, FUNCTIONS)
                           and node.name == '__call__'), None)
        if definition is None or class_scope.file.path not in self.scopes:
            return None, 'provider_binding_not_supported'
        functions[member.id] = (class_scope, definition)
        return {'target': member.id, 'provider_binding': 'direct_project_callable_instance',
                'provider_binding_evidence': architecture_evidence(owner, statement)}, None


class Architecture:
    def __init__(self, report, bindings, coverage, prefix_bindings):
        self.report = report
        self.bindings = bindings
        self.coverage = coverage
        self.symbols = {s['id']: s for s in report['symbols'] if s['language'] == 'Python'}
        self.functions = {}
        self.routers = {}
        self.router_locals = {}
        self.mounts = defaultdict(list)
        self.routes = defaultdict(list)
        self.endpoints = []
        self.handler_links = {}
        self.handler_dependencies = {}
        self.relationships = []
        self.withheld = []
        self.inherited_dependencies = []
        self.truncated = False
        self.prefix_bindings = self.validate_prefix_bindings(prefix_bindings)
        self.used_prefix_bindings = set()

    def validate_prefix_bindings(self, rows):
        if not isinstance(rows, (list, tuple)) or len(rows) > 50:
            raise ContractError('At most 50 FastAPI prefix bindings are supported')
        source_hashes = {file['path']: file['sha256'] for file in self.report['files']}
        result = {}
        for row in rows:
            if not isinstance(row, dict) or set(row) != {'file', 'line', 'column', 'sha256', 'prefix'}:
                raise ContractError('Invalid FastAPI prefix binding fields')
            file, line, column = row['file'], row['line'], row['column']
            if (not isinstance(file, str) or type(line) is not int or type(column) is not int
                    or min(line, column) < 1 or not isinstance(row['sha256'], str)
                    or row['sha256'] != source_hashes.get(file)
                    or literal_path(ast.Constant(value=row['prefix']), prefix=True) is None):
                raise ContractError('FastAPI prefix binding must match an imported source digest and use a literal path prefix')
            key = (file, line, column)
            if key in result:
                raise ContractError('Duplicate FastAPI prefix binding at a source location')
            result[key] = dict(row)
        return result

    def resolved_prefix(self, expression, location):
        prefix = literal_path(expression, prefix=True) if expression is not None else ''
        key = (location['file'], location['line'], location['column'])
        supplied = self.prefix_bindings.get(key)
        if supplied is not None:
            if expression is None or isinstance(expression, ast.Constant):
                raise ContractError('FastAPI prefix bindings apply only to dynamic prefix expressions')
            self.used_prefix_bindings.add(key)
            return supplied['prefix'], 'OPERATOR_SUPPLIED', {'configuration_evidence': supplied}
        return prefix, 'LITERAL' if prefix is not None else 'UNRESOLVED', {}

    def has_capacity(self, count=1):
        if len(self.routers) + len(self.endpoints) + len(self.relationships) + len(self.withheld) + count <= MAX_OBSERVATIONS:
            return True
        self.truncated = True
        return False

    def withhold(self, reason, evidence_location, subject_id=None, **details):
        if self.has_capacity():
            self.withheld.append({'reason': reason, 'evidence': evidence_location,
                                  'subject_id': subject_id, **details})

    def router_for(self, scope, node):
        binding = self.bindings.source_binding(scope, node)
        if binding:
            owner, name, _kind, definition, _expression = binding
            return self.router_locals.get((owner.file.path, name, definition.lineno))
        return None

    def declarations(self):
        for scope in self.bindings.scopes.values():
            for node in scope.node.body:
                if isinstance(node, FUNCTIONS):
                    child = scope.children.get(id(node))
                    if child is not None and child.symbol.id in self.symbols:
                        self.functions[child.symbol.id] = (scope, node)
                    continue
                if isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target = node.targets[0]
                elif isinstance(node, ast.AnnAssign):
                    target = node.target
                else:
                    continue
                if not isinstance(target, ast.Name) or not isinstance(node.value, ast.Call):
                    continue
                kind = ROUTER_KINDS.get(self.bindings.imported_name(scope, node.value.func))
                if kind is None:
                    continue
                loc = architecture_evidence(scope, node)
                if unique_binding(scope, target.id) is None:
                    self.withhold('router_binding_ambiguous', loc)
                    continue
                kwargs = call_keywords(node.value)
                if node.value.args or None in kwargs:
                    self.withhold('router_constructor_arguments_unsupported', loc)
                    continue
                prefix, prefix_status, config = self.resolved_prefix(kwargs.get('prefix') if kind == 'router' else None, loc)
                if not self.has_capacity():
                    continue
                router_id = ident('fastapi-router', self.report['project_id'], loc['file'],
                                  loc['line'], loc['column'], target.id)
                self.router_locals[(scope.file.path, target.id, node.lineno)] = router_id
                record = {
                    'id': router_id, 'name': f'{scope.module}.{target.id}'.strip('.'),
                    'router_type': kind, 'module_id': scope.file.module_id,
                    'status': 'CANDIDATE', 'prefix': prefix,
                    'prefix_status': prefix_status,
                    'source_set': scope.file.source_set, 'evidence': loc, **config,
                }
                self.routers[router_id] = (record, scope, kwargs.get('dependencies'))
                if prefix is None:
                    self.withhold('router_prefix_unresolved', architecture_evidence(scope, kwargs['prefix']), router_id)

    def register_mount(self, owner, scope, call):
        location = architecture_evidence(scope, call)
        child = self.router_for(scope, call_argument(call, 'router'))
        if (child is None or self.routers[child][0]['router_type'] != 'router'
                or (scope.file.source_set == 'PRODUCTION' and self.routers[child][0]['source_set'] == 'TEST')):
            self.withhold('included_router_binding_unresolved', location, owner)
            return
        kwargs = call_keywords(call)
        prefix, prefix_status, config = self.resolved_prefix(kwargs.get('prefix'), location)
        if not self.has_capacity():
            return
        edge = {
            'id': ident('fastapi-include', owner, child, location['file'], location['line'], location['column']),
            'source': owner, 'target': child, 'kind': 'INCLUDES_ROUTER', 'status': 'CANDIDATE',
            'prefix': prefix, 'prefix_status': prefix_status,
            'evidence': location, **config,
        }
        self.relationships.append(edge)
        self.mounts[owner].append((edge, scope, kwargs.get('dependencies')))
        if prefix is None:
            self.withhold('include_prefix_unresolved', architecture_evidence(scope, kwargs['prefix']), owner)

    def discover_mounts(self):
        for scope in self.bindings.scopes.values():
            direct = {id(node.value) for node in scope.node.body if isinstance(node, ast.Expr)}
            for call in ast.walk(scope.node):
                if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
                    continue
                if call.func.attr not in {'include_router', 'mount', 'add_api_route'}:
                    continue
                owner = self.router_for(scope, call.func.value)
                if owner is None:
                    continue
                if id(call) not in direct or self.bindings.mutated(scope, call.func):
                    self.withhold('include_or_registration_not_direct', architecture_evidence(scope, call), owner)
                elif scope is not self.routers[owner][1]:
                    self.withhold('cross_file_router_mutation_unsupported', architecture_evidence(scope, call), owner)
                elif call.func.attr != 'include_router':
                    self.withhold('imperative_route_or_asgi_mount_unsupported', architecture_evidence(scope, call), owner)
                else:
                    self.register_mount(owner, scope, call)

    def supported_route_stack(self, scope, node):
        # Only direct, locally bound route registrations may compose. An arbitrary
        # wrapper may replace the callable; do not infer its behavior.
        if not 2 <= len(node.decorator_list) <= 16:
            return False
        owners = set()
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                return False
            if decorator.func.attr not in HTTP_METHODS or self.bindings.mutated(scope, decorator.func):
                return False
            owner = self.router_for(scope, decorator.func.value)
            if owner is None or scope is not self.routers[owner][1]:
                return False
            owners.add(owner)
            kwargs = call_keywords(decorator)
            if (None in kwargs or len(kwargs) != len(decorator.keywords)
                    or 'methods' in kwargs or literal_path(call_argument(decorator, 'path')) is None):
                return False
        return len(owners) == 1

    def discover_routes(self):
        handlers = {}
        for handler, (scope, node) in self.functions.items():
            stacked = self.supported_route_stack(scope, node)
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                if decorator.func.attr not in ROUTE_METHODS:
                    continue
                router = self.router_for(scope, decorator.func.value)
                if router is None:
                    continue
                location = architecture_evidence(scope, decorator)
                if ((len(node.decorator_list) != 1 and not stacked) or self.bindings.mutated(scope, decorator.func)
                        or len(scope.bindings[node.name]) != 1 or scope is not self.routers[router][1]):
                    self.withhold('route_decorator_binding_unsupported', location, handler)
                    continue
                handlers[handler] = location
                kwargs = call_keywords(decorator)
                if not stacked:
                    self.handler_dependencies[handler] = (scope, kwargs.get('dependencies'))
                path = literal_path(call_argument(decorator, 'path'))
                method = decorator.func.attr
                methods = [method.upper()]
                if method == 'api_route':
                    value = kwargs.get('methods')
                    if value is None:
                        methods = ['GET']
                    elif isinstance(value, (ast.List, ast.Tuple)) and all(
                            isinstance(m, ast.Constant) and type(m.value) is str and m.value.lower() in HTTP_METHODS
                            for m in value.elts):
                        methods = sorted({m.value.upper() for m in value.elts})
                    else:
                        methods = []
                if path is None or not methods or (method != 'api_route' and 'methods' in kwargs):
                    self.withhold('route_path_or_method_unresolved', location, handler)
                    continue
                self.routes[router].append((handler, path, methods, kwargs.get('dependencies'), scope, node, location))
        return handlers

    def publish_endpoint(self, app, router, path, method, route, chain, declarations, dependencies):
        handler, _path, _methods, _dep, scope, _node, location = route
        if not self.has_capacity(2):
            return
        endpoint_id = ident('fastapi-endpoint', app, router, handler, method, path, location['line'],
                            location['column'], tuple(edge['id'] for edge in chain))
        record = {
            'id': endpoint_id, 'name': path, 'path': path, 'http_method': method,
            'handler_id': handler, 'app_id': app, 'router_id': router, 'status': 'CANDIDATE',
            'module_id': scope.file.module_id, 'evidence': location,
            'mount_evidence': [edge['evidence'] for edge in chain],
            'router_evidence': declarations,
        }
        configuration = [edge['configuration_evidence'] for edge in chain if 'configuration_evidence' in edge]
        # Include router constructor assumptions as well as include-call assumptions.
        participants = {app, router, *(step['source'] for step in chain)}
        configuration.extend(self.routers[rid][0]['configuration_evidence'] for rid in sorted(participants)
                             if 'configuration_evidence' in self.routers[rid][0])
        if configuration:
            record['configuration_evidence'] = configuration
        self.endpoints.append(record)
        edge = {
            'id': ident('fastapi-handler', endpoint_id, handler), 'source': endpoint_id,
            'target': handler, 'kind': 'HANDLED_BY', 'status': 'CANDIDATE',
            'http_method': method, 'evidence': location,
        }
        self.relationships.append(edge)
        self.handler_links[endpoint_id] = edge
        # A stacked registration can have a different dependency list for each
        # route; attach it to the individual endpoint, not the shared handler.
        if len(_node.decorator_list) > 1:
            dependencies = (*dependencies, ('decorator', scope, _dep))
        self.inherited_dependencies.append((record, dependencies))
        return endpoint_id

    def compose(self):
        roots = [rid for rid, (record, _scope, _deps) in self.routers.items()
                 if record['router_type'] == 'application']
        queue = deque((app, app, '', None, (), (), (), ()) for app in roots)
        published = set()
        visits = 0
        while queue and not self.truncated:
            app, owner, prefix, cutoff, chain, ancestors, declarations, inherited = queue.popleft()
            visits += 1
            if visits > MAX_OBSERVATIONS:
                self.truncated = True
                break
            record, scope, dependencies = self.routers[owner]
            if record['prefix'] is None:
                continue
            prefix += record['prefix']
            declarations = (*declarations, record['evidence'])
            inherited = (*inherited, ('application' if owner == app else 'router', scope, dependencies))
            for route in self.routes[owner]:
                handler, path, methods, _dep, _scope, node, location = route
                if cutoff is not None and node.end_lineno >= cutoff:
                    self.withhold('route_declared_after_router_include', location, handler)
                    continue
                if not prefix + path or len(prefix + path) > 512:
                    self.withhold('composed_path_unsupported', location, handler)
                    continue
                for method in methods:
                    if self.publish_endpoint(app, owner, prefix + path, method, route, chain, declarations, inherited):
                        published.add(handler)
            for mount, mount_scope, include_deps in self.mounts[owner]:
                if cutoff is not None and mount['evidence']['line'] >= cutoff:
                    self.withhold('nested_include_after_router_include', mount['evidence'], owner)
                    continue
                target = mount['target']
                if target == owner or target in ancestors or len(chain) >= MAX_MOUNT_DEPTH:
                    self.withhold('router_include_cycle_or_depth_limit', mount['evidence'], owner)
                    continue
                if mount['prefix'] is None:
                    continue
                next_cutoff = mount['evidence']['line'] if self.routers[target][1] is mount_scope else None
                queue.append((app, target, prefix + mount['prefix'], next_cutoff, (*chain, mount),
                              (*ancestors, owner), declarations, (*inherited, ('include', mount_scope, include_deps))))
            if len(queue) > MAX_OBSERVATIONS:
                self.truncated = True
        for routes in self.routes.values():
            for handler, _path, _methods, _dep, _scope, _node, location in routes:
                if handler not in published:
                    self.withhold('no_supported_application_mount', location, handler)

    def link_endpoints(self):
        by_location = defaultdict(list)
        for route in self.endpoints:
            shape = PATH_PARAMETER.sub(lambda match: '{' + (match[1] or 'str') + '}', route['path'])
            key = (route['app_id'], route['http_method'], shape)
            by_location[key].append(route)
        collisions = 0
        for routes in by_location.values():
            if len(routes) > 1:
                collisions += 1
                for route in routes:
                    route['status'] = 'AMBIGUOUS'
                    self.handler_links[route['id']]['status'] = 'AMBIGUOUS'
                    self.withhold('ambiguous_path_and_method', route['evidence'], route['id'])
        return collisions

    def dependency(self, consumer, consumer_symbol, scope, call, origin, loc, **fields):
        call_loc = architecture_evidence(scope, call)
        target, reason = self.bindings.dependency_target(scope, call, self.functions, self.symbols)
        if (target is not None and consumer_symbol['source_set'] == 'PRODUCTION'
                and self.symbols[target['target']]['source_set'] == 'TEST'):
            target, reason = None, 'non_production_provider'
        facts = {'dependency_kind': self.bindings.dependency_kind(scope, call), 'dependency_origin': origin,
                 'depends_evidence': call_loc, **fields}
        if target is None:
            self.withhold(reason, loc, consumer, **facts)
            return None
        provider = target['target']
        provider_scope, definition = self.functions[provider]
        if not self.has_capacity():
            return None
        self.relationships.append({
            'id': ident('fastapi-architecture-provider', consumer, provider, origin,
                        loc['file'], loc['line'], loc['column'], call_loc['file'], call_loc['line'], call_loc['column']),
            'source': consumer, 'target': provider, 'kind': EDGE_KIND, 'status': 'CANDIDATE',
            'evidence': loc, 'provider_evidence': architecture_evidence(provider_scope, definition),
            **{key: value for key, value in target.items() if key != 'target'}, **facts,
        })
        return provider

    def dependencies(self, handlers):
        discovered = set(handlers)
        queue = deque(sorted(handlers))
        for handler, (scope, expression) in self.handler_dependencies.items():
            self.dependency_list(handler, handler, 'decorator', scope, expression, discovered, queue)
        for endpoint, dependencies in self.inherited_dependencies:
            if endpoint['status'] != 'CANDIDATE':
                continue
            for origin, scope, expression in dependencies:
                self.dependency_list(endpoint['id'], endpoint['handler_id'], origin, scope, expression, discovered, queue)
        while queue and not self.truncated:
            consumer = queue.popleft()
            scope, function = self.functions[consumer]
            for parameter, default in parameters(function):
                sites, complex_metadata = self.bindings.dependency_sites(scope, parameter, default)
                if not sites:
                    continue
                owner, call, alias_evidence = sites[0]
                loc = architecture_evidence(scope, parameter)
                if len(sites) != 1 or complex_metadata:
                    self.withhold('parameter_dependency_metadata_ambiguous', loc, consumer,
                                  depends_evidence=architecture_evidence(owner, call), parameter=parameter.arg)
                    continue
                provider = self.dependency(consumer, self.symbols[consumer], owner, call, 'parameter', loc,
                                           parameter=parameter.arg, annotation_alias_evidence=alias_evidence,
                                           route_evidence=handlers.get(consumer))
                if provider is not None and provider not in discovered:
                    discovered.add(provider)
                    queue.append(provider)

    def dependency_list(self, consumer, handler, origin, scope, expression, discovered, queue):
        if expression is None or (isinstance(expression, ast.Constant) and expression.value is None):
            return
        if not isinstance(expression, (ast.List, ast.Tuple)) or not all(
                self.bindings.depends_call(scope, node) for node in expression.elts):
            self.withhold('dependency_list_unresolved', architecture_evidence(scope, expression), consumer,
                          dependency_origin=origin)
            return
        for call in expression.elts:
            provider = self.dependency(consumer, self.symbols[handler], scope, call, origin,
                                       architecture_evidence(scope, call))
            if provider is not None and provider not in discovered:
                queue.append(provider)
                discovered.add(provider)

    def extract(self):
        self.declarations()
        self.discover_mounts()
        if self.used_prefix_bindings != self.prefix_bindings.keys():
            raise ContractError('FastAPI prefix binding did not match a supported router declaration or include call')
        handlers = self.discover_routes()
        self.compose()
        collisions = self.link_endpoints()
        self.dependencies(handlers)
        available = len(self.bindings.scopes)
        unavailable = sum(count for status, count in self.coverage.items() if status != 'parsed')
        status = ('UNAVAILABLE' if not available else 'PARTIAL'
                  if self.withheld or self.truncated or unavailable else 'COMPLETED')
        result = {
            'version': ARCHITECTURE_VERSION, 'project_id': self.report['project_id'],
            'source_snapshot': self.report['source_snapshot'],
            'semantic_fact_digest': self.report['semantic_audit']['fact_digest'], 'status': status,
            'routers': sorted((row for row, _scope, _deps in self.routers.values()), key=lambda row: row['id']),
            'endpoints': sorted(self.endpoints, key=lambda row: row['id']),
            'relationships': sorted(self.relationships, key=lambda row: row['id']),
            'withheld': sorted(self.withheld, key=digest),
            'counts': {
                'routers': len(self.routers),
                'applications': sum(row['router_type'] == 'application' for row, _scope, _deps in self.routers.values()),
                'endpoints': len(self.endpoints), 'ambiguous_route_groups': collisions,
                'route_handlers': len(handlers), 'relationships': len(self.relationships),
                'by_relationship': dict(Counter(row['kind'] for row in self.relationships)),
                'withheld': len(self.withheld), 'withheld_by_reason': dict(Counter(row['reason'] for row in self.withheld)),
                'parsed_python_files': available, 'unavailable_python_files': unavailable,
                'observation_limit_reached': self.truncated,
            },
            'limitations': [
                'Only unique source-level router bindings and direct top-level includes are modeled. Literal prefixes compose within each application. Dynamic prefixes retain the include relation and withhold composed paths.',
                'Bounded stacks of direct literal HTTP decorators on the same local router preserve individual route and decorator dependency evidence. Other decorator compositions are withheld.',
                'Known route shapes are checked for same-app, same-method collisions. Dispatch ordering, broader converter and wildcard overlaps, ASGI mounts and runtime configuration remain outside this model.',
                'Dependencies cover direct Depends and Security defaults, selected Annotated aliases, and explicit literal dependency lists on supported mounted routes and router registrations.',
                'Providers are source functions, certain stdlib cache wrappers or direct callable instances with a source __call__ declaration. External security providers, overrides, cache-hit behavior and request execution remain unverified.',
            ],
        }
        if self.prefix_bindings:
            result['counts']['operator_prefix_bindings'] = len(self.prefix_bindings)
            result['limitations'].append('Operator-supplied prefixes model a source-bound configuration scenario. Actual settings and deployment remain unresolved.')
        result['digest'] = digest(result)
        return result


def extract_architecture(report, python_worker, prefix_bindings=()):
    coverage = validate_input(report, python_worker)
    return Architecture(report, ArchitectureBindings(report, python_worker), coverage, prefix_bindings).extract()
