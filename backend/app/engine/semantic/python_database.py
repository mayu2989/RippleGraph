"""Evidence-backed, source-only SQLModel and SQLAlchemy declarations and operations."""

import ast
from collections import Counter, defaultdict
from dataclasses import dataclass
import re

from ..contracts import ContractError, ident
from .audit import digest
from .fastapi_dependencies import Bindings, FUNCTIONS, attribute_path, unique_binding


VERSION = '14.5.0-python-database'
METHOD = 'python_ast_orm_source'
SQLMODEL_BASES = {'sqlmodel.SQLModel', 'sqlmodel.main.SQLModel'}
SQLMODEL_FIELDS = {'sqlmodel.Field', 'sqlmodel.main.Field'}
RELATIONSHIPS = {'sqlmodel.Relationship', 'sqlmodel.main.Relationship',
                 'sqlalchemy.orm.relationship'}
BASES = {'sqlalchemy.orm.DeclarativeBase', 'sqlalchemy.orm.DeclarativeBaseNoMeta'}
BASE_FACTORIES = {'sqlalchemy.orm.declarative_base', 'sqlalchemy.ext.declarative.declarative_base'}
COLUMNS = {'sqlalchemy.Column', 'sqlalchemy.schema.Column', 'sqlalchemy.orm.mapped_column'}
FOREIGN_KEYS = {'sqlalchemy.ForeignKey', 'sqlalchemy.schema.ForeignKey'}
MAPPED = {'sqlalchemy.orm.Mapped', 'sqlalchemy.orm.base.Mapped'}
ANNOTATED = {'typing.Annotated', 'typing_extensions.Annotated'}
OPTIONAL = {'typing.Optional', 'typing.Union'}
SCALARS = {'datetime.date', 'datetime.datetime', 'datetime.time', 'datetime.timedelta',
           'uuid.UUID', 'decimal.Decimal', 'pydantic.EmailStr', 'pydantic.SecretStr'}
SESSION_TYPES = {
    'sqlmodel.Session', 'sqlmodel.orm.session.Session', 'sqlmodel.ext.asyncio.session.AsyncSession',
    'sqlalchemy.orm.Session', 'sqlalchemy.orm.session.Session',
    'sqlalchemy.ext.asyncio.AsyncSession', 'sqlalchemy.ext.asyncio.session.AsyncSession',
}
QUERY_BUILDERS = {f'{package}.{kind}': operation
                  for package in ('sqlalchemy', 'sqlmodel', 'sqlmodel.sql.expression')
                  for kind, operation in (('select', 'READ'), ('insert', 'SAVE'),
                                          ('update', 'UPDATE'), ('delete', 'DELETE'))}
QUERY_BUILDERS['sqlalchemy.future.select'] = 'READ'
QUERY_METHODS = {
    'where', 'filter', 'filter_by', 'join', 'outerjoin', 'select_from', 'order_by', 'limit', 'offset',
    'group_by', 'having', 'distinct', 'values', 'returning', 'scalar_subquery', 'subquery',
}
COLUMN_METHODS = {'in_', 'not_in', 'notin_', 'like', 'ilike', 'is_', 'is_not',
                  'asc', 'desc', 'label', 'between', 'contains', 'startswith', 'endswith'}
SESSION_QUERIES = {'exec', 'execute', 'scalar', 'scalars'}
SESSION_OBJECTS = {'add': 'SAVE', 'merge': 'SAVE', 'delete': 'DELETE', 'refresh': 'READ'}
SESSION_BOUNDARIES = {'commit', 'flush', 'rollback', 'begin', 'begin_nested'}
SESSION_METHODS = SESSION_QUERIES | SESSION_OBJECTS.keys() | SESSION_BOUNDARIES | {'get', 'add_all'}
RECORD_FAMILIES = ('tables', 'columns', 'associations', 'queries', 'operations', 'withheld')
IDENTIFIER = re.compile(r'[A-Za-z_]\w{0,127}\Z', re.ASCII)
MAX_DEPTH = 16
MAX_QUERY_MODELS = 24
MAX_WITHHELD = 3000
MAX_TABLES = 300
MAX_COLUMNS = 3000
MAX_OPERATIONS = 3000


def evidence(scope, node):
    return {
        'file': scope.file.path, 'line': node.lineno, 'column': node.col_offset + 1,
        'end_line': node.end_lineno, 'end_column': node.end_col_offset + 1, 'method': METHOD,
    }


def literal(node, kind):
    return node.value if isinstance(node, ast.Constant) and type(node.value) is kind else None


def identifier(node):
    value = literal(node, str)
    return value if value and IDENTIFIER.fullmatch(value) else None


def kwargs(node):
    return {kw.arg: kw.value for kw in node.keywords}


def parts(node):
    return node.elts if isinstance(node, (ast.Tuple, ast.List)) else (node,)


def body_nodes(function):
    pending = [(node, None) for node in reversed(function.body)]
    while pending:
        node, parent = pending.pop()
        if isinstance(node, (*FUNCTIONS, ast.ClassDef, ast.Lambda,
                             ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            continue
        yield node, parent
        pending.extend((child, node) for child in reversed(list(ast.iter_child_nodes(node))))


def adjacent_branch_assignment(expression, call, parents):
    """Return the direct preceding assignment within one branch of an if suite."""
    if not isinstance(expression, ast.Name):
        return None
    statement = call
    while statement is not None and not isinstance(statement, ast.stmt):
        statement = parents.get(statement)
    branch = parents.get(statement)
    if not isinstance(branch, ast.If) or not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
        return None
    suite = branch.body if statement in branch.body else branch.orelse
    if statement not in suite:
        return None
    index = suite.index(statement)
    previous = suite[index - 1] if index else None
    if (not isinstance(previous, ast.Assign) or len(previous.targets) != 1
            or not isinstance(previous.targets[0], ast.Name) or previous.targets[0].id != expression.id):
        return None
    if any(isinstance(node, ast.Name) and node.id == expression.id and node is not expression
           for node in ast.walk(statement)):
        return None
    return previous.value


def adjacent_context_constructor(expression, call, parents):
    """Only a direct, immediately adjacent assignment within a with suite."""
    if not isinstance(expression, ast.Name):
        return None
    statement = parents.get(call)
    if not isinstance(statement, ast.Expr):
        return None
    context = parents.get(statement)
    if not isinstance(context, (ast.With, ast.AsyncWith)) or statement not in context.body:
        return None
    index = context.body.index(statement)
    previous = context.body[index - 1] if index else None
    if (not isinstance(previous, ast.Assign) or len(previous.targets) != 1
            or not isinstance(previous.targets[0], ast.Name) or previous.targets[0].id != expression.id
            or not isinstance(previous.value, ast.Call)):
        return None
    if any(isinstance(n, ast.Name) and n.id == expression.id and n is not expression for n in ast.walk(statement)):
        return None
    return previous.value


class SourceBindings(Bindings):
    def mutated(self, scope, node):
        return super().mutated(self.scopes[scope.file.path], node)

    def entry(self, scope, node, depth=0):
        """Find one source binding without evaluating the value."""
        if node is None or depth >= MAX_DEPTH or scope.blocked or self.mutated(scope, node):
            return None
        if isinstance(node, ast.Attribute):
            tag, module = self.worker.expr(scope, node.value, node.lineno, set())
            if tag == 'module' and module.file.path in self.scopes:
                return self.named_entry(module, node.attr, None, depth)
            return None
        if isinstance(node, ast.Name):
            return self.named_entry(scope, node.id, node.lineno, depth)
        return None

    def named_entry(self, scope, name, before, depth):
        if depth >= MAX_DEPTH or scope.blocked:
            return None
        if name not in scope.bindings:
            parent = scope.parent
            while parent and isinstance(parent.node, ast.ClassDef):
                parent = parent.parent
            return self.named_entry(parent, name, None, depth + 1) if parent else None
        entry = unique_binding(scope, name, before)
        if entry is None:
            return None
        kind, node, value = entry
        if kind != 'from':
            return scope, kind, node, value
        level, module, member = value
        if level:
            package = scope.module.split('.') if scope.module else []
            if scope.file.path.rsplit('/', 1)[-1] != '__init__.py':
                package = package[:-1]
            if level > len(package):
                return None
            module = '.'.join(package[:len(package)-level+1] + ([module] if module else []))
        tag, imported = self.worker.module(scope, module or '')
        if tag == 'module' and imported.file.path in self.scopes:
            return self.named_entry(imported, member, None, depth + 1)
        return None

    def assignment(self, scope, node):
        entry = self.entry(scope, node)
        if entry and entry[1] == 'assign':
            return entry[0], entry[3]
        return None

    def declaration(self, scope, node, forward=False):
        if not isinstance(node, (ast.Name, ast.Attribute)) or self.mutated(scope, node):
            return None
        tag, symbol = self.worker.expr(scope, node, None if forward else node.lineno, set())
        return symbol.id if tag == 'decl' and symbol.kind == 'class' else None

    def annotation(self, scope, node, depth=0):
        if node is None or depth >= MAX_DEPTH:
            return scope, node
        if isinstance(node, ast.Subscript) and self.imported_name(scope, node.value) in ANNOTATED:
            values = parts(node.slice)
            if len(values) >= 2:
                return self.annotation(scope, values[0], depth + 1)
        if assigned := self.assignment(scope, node):
            return self.annotation(*assigned, depth + 1)
        return scope, node

    def session_type(self, scope, node, depth=0):
        if not isinstance(node, ast.Name) or depth >= MAX_DEPTH:
            return None
        entry = self.entry(scope, node)
        if not entry:
            return None
        owner, kind, binding, value = entry
        if isinstance(binding, ast.arg):
            annotation_owner, annotation = self.annotation(owner.parent, binding.annotation)
            target = self.imported_name(annotation_owner, annotation)
        elif kind == 'assign' and isinstance(value, ast.Call):
            target = self.imported_name(owner, value.func)
        elif kind == 'assign' and isinstance(value, ast.Name):
            return self.session_type(owner, value, depth + 1)
        else:
            return None
        return target if target in SESSION_TYPES else None


@dataclass(frozen=True)
class ModelShape:
    framework: str
    namespace: str
    members: tuple
    mapped: bool = False


class DatabaseAnalysis:
    def __init__(self, report, worker):
        self.report = report
        self.project_id = report['project_id']
        self.bindings = SourceBindings(report, worker)
        self.symbols = {s['id']: s for s in report['symbols'] if s['language'] == 'Python'}
        self.fields = {(s['owner_id'], s['name'], s['evidence']['line']): s['id']
                       for s in self.symbols.values() if s['kind'] == 'field'}
        self.classes = {}
        self.shapes = {}
        self.relationships = {}
        self.tables = {}
        self.columns = defaultdict(dict)
        self.associations = []
        self.queries = {}
        self.operations = []
        self.withheld = []
        self.truncated = False
        for scope in self.bindings.scopes.values():
            for node in scope.node.body:
                if not isinstance(node, ast.ClassDef):
                    continue
                child = scope.children.get(id(node))
                if child and child.symbol.id in self.symbols:
                    self.classes[child.symbol.id] = (scope, child)

    def edge(self, source, target, kind, status, ev, **fields):
        edge_id = ident('python-orm-edge', self.project_id, source, target, kind, fields.get('attribute'))
        self.relationships[edge_id] = {
            'id': edge_id, 'kind': kind, 'status': status, 'source': source, 'target': target,
            'evidence': ev, 'resolution_method': METHOD, **fields,
        }

    def withhold(self, subject, scope, node, reason):
        if len(self.withheld) == MAX_WITHHELD:
            self.truncated = True
            return
        self.withheld.append({'subject_id': subject, 'reason': reason, 'evidence': evidence(scope, node)})

    def model_shape(self, sid, ancestors=()):
        if sid in self.shapes:
            return self.shapes[sid]
        if sid in ancestors or len(ancestors) >= MAX_DEPTH:
            return None
        parent, scope = self.classes[sid]
        node = scope.node
        binding = unique_binding(parent, node.name)
        if (not binding or binding[0] != 'decl' or binding[1] is not node or scope.blocked
                or len(node.bases) != 1 or node.decorator_list):
            return None
        base = node.bases[0]
        origin = self.bindings.imported_name(parent, base)
        module_id = scope.file.module_id
        if origin in SQLMODEL_BASES:
            inherited = ModelShape('SQLMODEL', module_id, ())
        elif origin in BASES:
            inherited = ModelShape('SQLALCHEMY', sid, ())
        elif (base_id := self.bindings.declaration(parent, base)) in self.classes:
            inherited = self.model_shape(base_id, (*ancestors, sid))
        else:
            value = self.bindings.assignment(parent, base)
            if not value or not isinstance(value[1], ast.Call):
                return None
            owner, factory = value
            if self.bindings.imported_name(owner, factory.func) not in BASE_FACTORIES:
                return None
            inherited = ModelShape('SQLALCHEMY', ident('python-metadata', module_id, owner.file.path,
                                                       factory.lineno, factory.col_offset), ())
        if not inherited:
            return None
        if inherited.mapped:
            self.withhold(sid, scope, node, 'mapped_inheritance_unsupported')
            return None
        options = kwargs(node)
        if inherited.framework == 'SQLMODEL':
            if set(options) - {'table'} or ('table' in options and literal(options['table'], bool) is None):
                self.withhold(sid, scope, node, 'dynamic_sqlmodel_table_declaration')
                return None
            mapped = literal(options.get('table'), bool) is True
        else:
            if options or '__table__' in scope.bindings:
                self.withhold(sid, scope, node, 'unsupported_declarative_table_shape')
                return None
            mapped = '__tablename__' in scope.bindings
            abstract = unique_binding(scope, '__abstract__')
            if abstract:
                mapped = mapped and literal(abstract[2], bool) is False
        shape = ModelShape(inherited.framework, inherited.namespace, (*inherited.members, sid), mapped)
        self.shapes[sid] = shape
        return shape

    def table_attributes(self, sid, scope, shape):
        binding = unique_binding(scope, '__tablename__')
        name = identifier(binding[2]) if binding else None
        if not name and '__tablename__' in scope.bindings:
            self.withhold(sid, scope, scope.node, 'dynamic_table_name')
            return None
        schema = None
        table_args = unique_binding(scope, '__table_args__')
        if '__table_args__' in scope.bindings:
            value = table_args[2] if table_args else None
            items = [] if isinstance(value, ast.Dict) else list(value.elts) if isinstance(value, ast.Tuple) else None
            if items is None:
                self.withhold(sid, scope, scope.node, 'dynamic_table_arguments')
                return None
            settings = value if isinstance(value, ast.Dict) else items.pop() if items and isinstance(items[-1], ast.Dict) else None
            if settings:
                keys = [literal(k, str) for k in settings.keys]
                if None in keys or len(keys) != len(set(keys)):
                    self.withhold(sid, scope, scope.node, 'dynamic_table_arguments')
                    return None
                if 'schema' in keys:
                    schema = identifier(settings.values[keys.index('schema')])
                    if schema is None:
                        self.withhold(sid, scope, scope.node, 'dynamic_schema_name')
                        return None
            if items:
                self.withhold(sid, scope, scope.node, 'table_level_constraints_unsupported')
        logical_name = name or scope.node.name.lower()
        if not IDENTIFIER.fullmatch(logical_name):
            self.withhold(sid, scope, scope.node, 'unsupported_table_identifier')
            return None
        ev = evidence(scope, scope.node)
        return {
            'id': ident('python-orm-table', self.project_id, sid, schema, logical_name),
            'entity_id': sid, 'entity': self.symbols[sid]['qualified_name'], 'logical_name': logical_name,
            'schema': schema, 'physical_name': None, 'framework': shape.framework,
            'metadata_namespace': shape.namespace, 'name_basis': 'EXPLICIT' if name else 'SQLMODEL_NAME_CONVENTION',
            'status': 'DECLARED' if name else 'CANDIDATE', 'evidence': ev,
            'name_evidence': evidence(scope, binding[2]) if name else ev,
            'primary_key_column_ids': [], 'complete': False,
        }

    def declarations(self):
        candidates = {}
        for sid in self.classes:
            shape = self.model_shape(sid)
            if not shape or not shape.mapped:
                continue
            if len(candidates) >= MAX_TABLES:
                self.truncated = True
                break
            _, scope = self.classes[sid]
            if table := self.table_attributes(sid, scope, shape):
                candidates[sid] = table
        duplicates = Counter((table['metadata_namespace'], table['schema'], table['logical_name'])
                             for table in candidates.values())
        for sid, table in candidates.items():
            if duplicates[table['metadata_namespace'], table['schema'], table['logical_name']] > 1:
                _, scope = self.classes[sid]
                self.withhold(sid, scope, scope.node, 'duplicate_logical_table_name')
                continue
            self.tables[sid] = table
            self.edge(sid, table['id'], 'MAPS_TO_TABLE', table['status'], table['evidence'])
        for sid, table in self.tables.items():
            self.model_members(sid, table, self.shapes[sid])
        self.constraints()

    def model_members(self, sid, table, shape):
        members = {}
        pending = []
        column_count = sum(len(fields) for fields in self.columns.values())
        for owner in shape.members:
            parent, scope = self.classes[owner]
            for name, entries in scope.bindings.items():
                if name.startswith('_'):
                    continue
                entries_with_field = [entry for entry in entries if isinstance(entry[1], ast.AnnAssign)]
                if len(entries) == 1 and isinstance(entries[0][1], (ast.AnnAssign, ast.Assign)):
                    members[name] = (owner, parent, scope, entries[0][1])
                else:
                    members.pop(name, None)
                    if entries_with_field:
                        self.withhold(sid, scope, entries_with_field[0][1], 'ambiguous_field_binding')
        for attr, (owner, parent, scope, node) in members.items():
            value = node.value
            origin = self.bindings.imported_name(parent, value.func) if isinstance(value, ast.Call) else None
            if origin in RELATIONSHIPS:
                self.association(sid, parent, scope, attr, node)
                continue
            if shape.framework == 'SQLMODEL' and not isinstance(node, ast.AnnAssign):
                continue
            if shape.framework == 'SQLALCHEMY' and origin not in COLUMNS:
                annotation = node.annotation if isinstance(node, ast.AnnAssign) else None
                if not isinstance(annotation, ast.Subscript) or self.bindings.imported_name(parent, annotation.value) not in MAPPED:
                    continue
                if value is not None:
                    self.withhold(sid, scope, node, 'unsupported_mapped_column_value')
                    continue
            if column_count + len(pending) >= MAX_COLUMNS:
                self.truncated = True
                break
            if record := self.column(sid, table, owner, parent, scope, attr, node, origin):
                pending.append((record, scope, node))
        duplicates = Counter(record['logical_name'] for record, _, _ in pending)
        for record, scope, node in pending:
            if duplicates[record['logical_name']] > 1:
                self.withhold(sid, scope, node, 'duplicate_logical_column_name')
                continue
            self.columns[sid][record['attribute']] = record
            if record['primary_key']:
                table['primary_key_column_ids'].append(record['id'])
            self.edge(table['id'], record['id'], 'HAS_COLUMN', record['status'], record['evidence'])
            if record['field_id']:
                self.edge(record['field_id'], record['id'], 'MAPS_TO_COLUMN', record['status'], record['evidence'])

    def scalar_annotation(self, scope, node):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.scalar_annotation(scope, node.left) and self.scalar_annotation(scope, node.right)
        if isinstance(node, ast.Constant) and node.value is None:
            return True
        if isinstance(node, ast.Subscript) and self.bindings.imported_name(scope, node.value) in OPTIONAL:
            return all(self.scalar_annotation(scope, value) for value in parts(node.slice))
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return False
        kind, name = self.bindings.worker.expr(scope, node, node.lineno, set())
        return ((kind == 'builtin' and name in {'int', 'float', 'str', 'bool', 'bytes'})
                or self.bindings.imported_name(scope, node) in SCALARS)

    def column(self, sid, table, owner, parent, scope, attr, node, origin):
        value = node.value
        options = kwargs(value) if isinstance(value, ast.Call) else {}
        field_expression = origin in SQLMODEL_FIELDS
        sa_column = value if origin in COLUMNS else options.get('sa_column') if field_expression else None
        if table['framework'] == 'SQLMODEL' and (
            (isinstance(value, ast.Call) and not field_expression)
            or (not self.scalar_annotation(parent, node.annotation) and sa_column is None)
        ):
            self.withhold(sid, scope, node, 'unsupported_sqlmodel_field_shape')
            return None
        if None in options:
            self.withhold(sid, scope, node, 'dynamic_column_keyword_expansion')
            return None
        if sa_column is not None and (
            not isinstance(sa_column, ast.Call) or self.bindings.imported_name(parent, sa_column.func) not in COLUMNS
        ):
            self.withhold(sid, scope, node, 'unverified_sqlalchemy_column')
            return None
        name_node = None
        foreign_key = None
        on_delete = None
        if sa_column is not None:
            options = kwargs(sa_column)
            if None in options:
                self.withhold(sid, scope, node, 'dynamic_column_keyword_expansion')
                return None
            positional_name = sa_column.args[0] if sa_column.args and literal(sa_column.args[0], str) is not None else None
            name_node = options.get('name', positional_name)
            fks = [arg for arg in sa_column.args if isinstance(arg, ast.Call)
                   and self.bindings.imported_name(parent, arg.func) in FOREIGN_KEYS]
            if len(fks) == 1 and len(fks[0].args) == 1:
                foreign_key = fks[0].args[0]
                on_delete = kwargs(fks[0]).get('ondelete')
            elif fks:
                self.withhold(sid, scope, node, 'ambiguous_column_foreign_key')
        elif field_expression:
            foreign_key, on_delete = options.get('foreign_key'), options.get('ondelete')
        name = identifier(name_node) if name_node is not None else attr
        if not name or not IDENTIFIER.fullmatch(name):
            self.withhold(sid, scope, node, 'unsupported_column_identifier')
            return None
        flags = {k: literal(options.get(k), bool) for k in ('primary_key', 'nullable', 'unique', 'index')}
        for key, value in flags.items():
            if key in options and value is None:
                self.withhold(sid, scope, node, 'dynamic_column_' + key)
        target = literal(foreign_key, str)
        fk_parts = target.split('.') if target and len(target) <= 386 else []
        valid_fk = len(fk_parts) in (2, 3) and all(IDENTIFIER.fullmatch(p) for p in fk_parts)
        if foreign_key is not None and not valid_fk:
            self.withhold(sid, scope, foreign_key, 'unresolved_foreign_key_target')
        action = literal(on_delete, str)
        if action not in {'CASCADE', 'RESTRICT', 'SET NULL', 'SET DEFAULT', 'NO ACTION'}:
            action = None
        ev = evidence(scope, node)
        return {
            'id': ident('python-orm-column', table['id'], attr, name),
            'table_id': table['id'], 'entity_id': sid, 'attribute': attr, 'logical_name': name,
            'field_id': self.fields.get((owner, attr, node.lineno)),
            'inherited': owner != sid, 'declaring_entity_id': owner,
            'foreign_key': '.'.join(fk_parts) if valid_fk else None,
            'foreign_key_evidence': evidence(scope, foreign_key) if valid_fk else None,
            'on_delete': action, **flags, 'name_basis': 'EXPLICIT' if name_node else 'ATTRIBUTE_NAME',
            'physical_name': None, 'status': 'DECLARED' if name_node else 'CANDIDATE', 'evidence': ev,
        }

    def annotation_model(self, scope, node):
        scope, node = self.bindings.annotation(scope, node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            values = [item for item in (node.left, node.right)
                      if not isinstance(item, ast.Constant) or item.value is not None]
            return self.annotation_model(scope, values[0]) if len(values) == 1 else None
        if isinstance(node, ast.Subscript):
            tag, name = self.bindings.worker.expr(scope, node.value, node.lineno, set())
            origin = self.bindings.imported_name(scope, node.value)
            if (tag, name) in {('builtin', 'list'), ('builtin', 'set'), ('builtin', 'tuple')} or origin in MAPPED | OPTIONAL | {'typing.List', 'typing.Set', 'typing.Sequence'}:
                values = parts(node.slice)
                return self.annotation_model(scope, values[0]) if len(values) == 1 else None
        if identifier(node):
            tag, symbol = self.bindings.worker.lookup(scope, node.value, None, set())
            return symbol.id if tag == 'decl' and symbol.id in self.tables else None
        sid = self.bindings.declaration(scope, node, forward=True)
        return sid if sid in self.tables else None

    def association(self, sid, parent, scope, attr, node):
        value = node.value
        options = kwargs(value)
        annotation = node.annotation if isinstance(node, ast.AnnAssign) else None
        if value.args or 'argument' in options:
            target = value.args[0] if len(value.args) == 1 and 'argument' not in options else options.get('argument')
        else:
            target = annotation
        if None in options or len(value.args) > 1 or (value.args and 'argument' in options):
            self.withhold(sid, scope, node, 'dynamic_relationship_arguments')
            return
        target_id = self.annotation_model(parent, target)
        if (target_id is None
                or self.tables[target_id]['metadata_namespace'] != self.tables[sid]['metadata_namespace']):
            self.withhold(sid, scope, node, 'relationship_target_unresolved')
            return
        ev = evidence(scope, node)
        self.associations.append({
            'id': ident('python-orm-association', self.project_id, sid, attr, target_id),
            'name': attr, 'source_id': sid, 'target_id': target_id,
            'back_populates': identifier(options.get('back_populates')),
            'cascade_delete': literal(options.get('cascade_delete'), bool),
            'status': 'CANDIDATE', 'evidence': ev,
        })
        self.edge(sid, target_id, 'POSSIBLE_ORM_RELATIONSHIP', 'CANDIDATE', ev, attribute=attr)

    def constraints(self):
        index = defaultdict(list)
        for sid, table in self.tables.items():
            index[table['metadata_namespace'], table['schema'], table['logical_name']].append(sid)
        for sid, columns in self.columns.items():
            for column in columns.values():
                if not column['foreign_key']:
                    continue
                *schema, table_name, column_name = column['foreign_key'].split('.')
                model = self.tables[sid]
                targets = index[model['metadata_namespace'], schema[0] if schema else None, table_name]
                matches = ([c for c in self.columns[targets[0]].values() if c['logical_name'] == column_name]
                           if len(targets) == 1 else [])
                if len(matches) == 1:
                    self.edge(column['id'], matches[0]['id'], 'POSSIBLE_FOREIGN_KEY', 'CANDIDATE',
                              column['foreign_key_evidence'], on_delete=column['on_delete'])

    def model_reference(self, scope, node):
        sid = self.bindings.declaration(scope, node)
        return sid if sid in self.tables else None

    def model_attribute(self, scope, node):
        if not isinstance(node, ast.Attribute) or self.bindings.mutated(scope, node):
            return None
        sid = self.model_reference(scope, node.value)
        if sid and (node.attr in self.columns[sid] or node.attr == '__table__'):
            return sid
        return None

    def query_models(self, scope, node, found, depth):
        """Only approved SQL expression shapes contribute proven model mentions."""
        if node is None or depth >= MAX_DEPTH or len(found) >= MAX_QUERY_MODELS:
            return
        sid = self.model_reference(scope, node) or self.model_attribute(scope, node)
        if sid:
            found.setdefault(sid, evidence(scope, node))
            return
        if isinstance(node, (ast.Compare, ast.BoolOp, ast.BinOp, ast.UnaryOp, ast.Tuple, ast.List)):
            for operand in ast.iter_child_nodes(node):
                self.query_models(scope, operand, found, depth + 1)
        elif isinstance(node, ast.Call):
            if (nested := self.query(scope, node, depth + 1)) is not None:
                for sid, ev in nested[4].items():
                    if len(found) >= MAX_QUERY_MODELS:
                        break
                    found.setdefault(sid, ev)
            else:
                origin = self.bindings.imported_name(scope, node.func)
                function = isinstance(origin, str) and origin.startswith(('sqlalchemy.func.', 'sqlmodel.func.'))
                column_method = (isinstance(node.func, ast.Attribute) and node.func.attr in COLUMN_METHODS
                                 and self.model_attribute(scope, node.func.value))
                if function or column_method:
                    if column_method:
                        self.query_models(scope, node.func.value, found, depth + 1)
                    for argument in node.args:
                        self.query_models(scope, argument, found, depth + 1)

    def query(self, scope, node, depth=0):
        if depth >= MAX_DEPTH:
            return None
        if isinstance(node, ast.Name):
            assigned = self.bindings.assignment(scope, node)
            return self.query(*assigned, depth + 1) if assigned else None
        expressions = []
        expression = node
        while isinstance(node, ast.Call):
            kind = self.bindings.imported_name(scope, node.func)
            if kind in QUERY_BUILDERS:
                break
            if (not isinstance(node.func, ast.Attribute) or node.func.attr not in QUERY_METHODS
                    or not isinstance(node.func.value, ast.Call) or len(expressions) >= MAX_DEPTH):
                return None
            expressions.append(node)
            node = node.func.value
        if not isinstance(node, ast.Call) or kind not in QUERY_BUILDERS:
            return None
        operation = QUERY_BUILDERS[kind]
        arguments = node.args
        primary = self.model_reference(scope, arguments[0]) if arguments else None
        if primary is None and arguments:
            primary = self.model_attribute(scope, arguments[0]) if (
                isinstance(arguments[0], ast.Attribute) and arguments[0].attr == '__table__') else None
        if operation != 'READ' and (len(arguments) != 1 or primary is None):
            return None
        found = {}
        for query_part in (node, *reversed(expressions)):
            for argument in query_part.args:
                self.query_models(scope, argument, found, depth + 1)
        return scope, node, expression, operation, found, primary

    def query_record(self, shape):
        scope, root, expr, operation, models, _ = shape
        qid = ident('python-orm-query', self.project_id, scope.file.path, root.lineno, root.col_offset)
        if qid not in self.queries:
            ev = evidence(scope, root)
            self.queries[qid] = {'id': qid, 'name': operation, 'operation': operation, 'status': 'CANDIDATE',
                                 'evidence': ev, 'expression_evidence': evidence(scope, expr),
                                 'model_ids': sorted(models), 'complete': False}
            for sid, source in models.items():
                self.edge(qid, sid, 'POSSIBLY_USES_MODEL', 'CANDIDATE', source)
        return self.queries[qid]

    def object_model(self, scope, node, depth=0):
        if depth >= MAX_DEPTH or node is None:
            return None
        if isinstance(node, ast.Await):
            return self.object_model(scope, node.value, depth + 1)
        if isinstance(node, ast.Name):
            entry = self.bindings.entry(scope, node)
            if not entry:
                return None
            owner, kind, binding, value = entry
            if isinstance(binding, ast.arg):
                return self.annotation_model(owner.parent, binding.annotation)
            if kind == 'assign':
                return self.object_model(owner, value, depth + 1)
        if isinstance(node, ast.Call):
            sid = self.model_reference(scope, node.func)
            if sid:
                return sid
            if not isinstance(node.func, ast.Attribute):
                return None
            method = node.func.attr
            receiver = node.func.value
            if method == 'model_validate':
                sid = self.model_reference(scope, receiver)
                if (sid and self.tables[sid]['framework'] == 'SQLMODEL'
                        and all('model_validate' not in self.classes[owner][1].bindings
                                for owner in self.shapes[sid].members)):
                    return sid
            if method == 'get' and self.bindings.session_type(scope, receiver):
                model = node.args[0] if node.args else kwargs(node).get('entity')
                return self.model_reference(scope, model)
        return None

    def context_session(self, scope, receiver, enclosing):
        if not isinstance(receiver, ast.Name):
            return None
        entries = scope.bindings.get(receiver.id)
        if not entries or len(entries) != 1:
            return None
        for item in enclosing:
            if item.optional_vars is not entries[0][1] or not isinstance(item.context_expr, ast.Call):
                continue
            origin = self.bindings.imported_name(scope, item.context_expr.func)
            if origin in SESSION_TYPES:
                return origin
        return None

    def operations_for_function(self, scope, function):
        if scope.blocked:
            return
        contexts = {}
        parents = {}
        for node, parent in body_nodes(function):
            parents[node] = parent
            enclosing = contexts.get(parent, ())
            if isinstance(parent, (ast.With, ast.AsyncWith)) and node not in parent.items:
                enclosing = (*enclosing, *parent.items)
            contexts[node] = enclosing
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            method = node.func.attr
            receiver = node.func.value
            if method not in SESSION_METHODS or self.bindings.mutated(scope, node.func):
                continue
            session = self.bindings.session_type(scope, receiver) or self.context_session(scope, receiver, enclosing)
            if session:
                self.session_operation(scope, node, session, parents, observed_await=isinstance(parent, ast.Await))

    def session_operation(self, scope, node, session, parents, observed_await):
        sid = scope.symbol.id
        method = node.func.attr
        keywords = kwargs(node)
        if any(isinstance(arg, ast.Starred) for arg in node.args) or None in keywords:
            self.withhold(sid, scope, node, 'dynamic_session_argument_expansion')
            return
        if method in SESSION_BOUNDARIES:
            self.withhold(sid, scope, node, 'transaction_boundary_without_table_lineage')
            return
        if method == 'exec' and not session.startswith('sqlmodel.'):
            self.withhold(sid, scope, node, 'method_not_supported_for_session_type')
            return
        if len(self.operations) >= MAX_OPERATIONS:
            self.truncated = True
            return
        tables = {}
        query = None
        if method in SESSION_QUERIES:
            expression = node.args[0] if node.args else keywords.get('statement')
            shape = self.query(scope, expression)
            if shape is None and (branch_value := adjacent_branch_assignment(expression, node, parents)) is not None:
                shape = self.query(scope, branch_value)
            if shape is None:
                self.withhold(sid, scope, node, 'unsupported_or_unbound_query')
                return
            query = self.query_record(shape)
            _, root, _, kind, models, primary = shape
            if kind == 'READ':
                tables = models
                literal_projection = bool(root.args) and all(isinstance(arg, ast.Constant) for arg in root.args)
                if not tables and not literal_projection:
                    self.withhold(sid, scope, node, 'query_model_target_unresolved')
            else:
                tables = {primary: models.get(primary, query['evidence'])}
        elif method == 'get':
            kind = 'READ'
            subject = node.args[0] if node.args else keywords.get('entity')
            model = self.model_reference(scope, subject)
            if model:
                tables = {model: evidence(scope, subject)}
        elif method == 'add_all':
            kind = 'SAVE'
            targets = node.args[0] if node.args else keywords.get('instances')
            if isinstance(targets, (ast.List, ast.Tuple)) and len(targets.elts) <= MAX_QUERY_MODELS:
                for subject in targets.elts:
                    if model := self.object_model(scope, subject):
                        tables.setdefault(model, evidence(scope, subject))
        else:
            kind = SESSION_OBJECTS[method]
            subject = node.args[0] if node.args else keywords.get('instance')
            model = self.object_model(scope, subject)
            constructor = None
            if (model is None and method == 'add'
                    and ((len(node.args) == 1 and not keywords)
                         or (not node.args and set(keywords) == {'instance'}))):
                constructor = adjacent_context_constructor(subject, node, parents)
                if constructor is not None:
                    model = self.model_reference(scope, constructor.func)
            if model:
                tables = {model: evidence(scope, constructor if constructor is not None else subject)}
        if not tables and query is None:
            self.withhold(sid, scope, node, 'session_model_target_unresolved')
        ev = evidence(scope, node)
        opid = ident('python-orm-operation', self.project_id, sid, node.lineno, node.col_offset)
        operation = {
            'id': opid, 'operation': kind, 'status': 'CANDIDATE', 'subject_id': sid,
            'method': method, 'session_type': session, 'observed_await': observed_await,
            'table_ids': sorted(self.tables[model]['id'] for model in tables),
            'query_id': query['id'] if query else None, 'complete': False, 'runtime_verified': False,
            'evidence': ev,
        }
        self.operations.append(operation)
        self.edge(sid, opid, 'HAS_DATABASE_OPERATION', 'CANDIDATE', ev)
        if query:
            self.edge(opid, query['id'], 'USES_QUERY', 'CANDIDATE', ev)
        relationship = 'POSSIBLY_READS_FROM' if kind == 'READ' else 'POSSIBLY_WRITES_TO'
        for model, site in tables.items():
            self.edge(opid, self.tables[model]['id'], relationship, 'CANDIDATE', ev, model_evidence=site)

    def run(self):
        self.declarations()
        for root in self.bindings.scopes.values():
            pending = list(root.children.values())
            while pending:
                scope = pending.pop()
                pending.extend(scope.children.values())
                if isinstance(scope.node, FUNCTIONS) and scope.symbol.id in self.symbols:
                    self.operations_for_function(scope, scope.node)
        records = {
            'tables': self.tables.values(), 'columns': [c for fields in self.columns.values() for c in fields.values()],
            'associations': self.associations, 'queries': self.queries.values(), 'operations': self.operations,
        }
        data = {key: sorted(rows, key=lambda row: row['id']) for key, rows in records.items()}
        data['relationships'] = sorted(self.relationships.values(), key=lambda row: row['id'])
        data['withheld'] = sorted(self.withheld, key=lambda row: (row['subject_id'], row['evidence']['line'],
                                                                 row['evidence']['column'], row['reason']))
        parsed = len(self.bindings.scopes)
        coverage = self.report['coverage']['by_language'].get('Python', {})
        unavailable = sum(count for status, count in coverage.items() if status != 'parsed')
        result = {
            'version': VERSION, 'project_id': self.project_id, 'source_snapshot': self.report['source_snapshot'],
            'semantic_fact_digest': self.report['semantic_audit']['fact_digest'],
            'status': 'UNAVAILABLE' if not parsed else 'PARTIAL' if unavailable or self.withheld or self.truncated else 'COMPLETED',
            'counts': {**{key: len(data[key]) for key in (*RECORD_FAMILIES, 'relationships')},
                       'parsed_python_files': parsed, 'unavailable_python_files': unavailable,
                       'observation_limit_reached': self.truncated,
                       'withheld_by_reason': dict(Counter(row['reason'] for row in self.withheld))},
            'limitations': [
                'Logical ORM declarations only. SQLModel conventions and SQLAlchemy attribute-name mappings are candidates.',
                'Supported declarations use audited, simple SQLModel or declarative SQLAlchemy base chains and bounded local fields.',
                'Column-level keys and explicit relationship targets are modeled within one unambiguous metadata namespace.',
                'Typed/direct session receivers, simple query builders, supported model mentions and direct instance mutations produce operation candidates.',
                'A query local assigned in the immediately preceding statement of the same if branch can be bound without joining branch states. A direct ORM constructor immediately preceding a standalone session.add in the same with suite provides candidate model lineage. sqlalchemy.future.select is supported.',
                'Unknown query branches, raw SQL, transaction-to-table attribution, runtime binds, connection state and cascades have no inferred execution effect.',
                'No complete column access set, physical database inventory, deployed constraints or committed changes are established.',
            ],
            **data,
        }
        result['digest'] = digest(result)
        return result


def extract(report, python_worker):
    """Derive a separately versioned overlay from an audited Python worker."""
    coverage = report['coverage']['by_language'].get('Python', {})
    context = getattr(python_worker, 'context', None)
    if (report['semantic_audit']['status'] != 'PASS'
            or (coverage.get('parsed') and context is None)
            or (context and (context.project_id != report['project_id']
                             or context.snapshot_sha256 != report['source_snapshot']['sha256']))):
        raise ContractError('Python database extraction requires matching audited Python facts')
    return DatabaseAnalysis(report, python_worker).run()
