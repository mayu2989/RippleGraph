"""Conservative Python source bindings; never import or execute analyzed modules."""
import ast
import builtins
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from ..contracts import Batch, Evidence, Symbol, Reference, Relationship, ident
from ..structural import safe_spelling
from app.analyzers.source_analysis import MAX_FACTS

METHOD='python_ast_scope_binding'
UNKNOWN=('unknown',None)
# Narrow allowlist of known standard-library declarations, not a guessed module attribute.
STDLIB_CALLS=frozenset('json.loads json.dumps hashlib.sha256 hashlib.sha512 pathlib.Path pathlib.PurePath pathlib.PurePosixPath collections.Counter collections.defaultdict dataclasses.dataclass dataclasses.asdict dataclasses.field re.compile re.match re.search re.fullmatch re.sub io.BytesIO zipfile.ZipFile tempfile.TemporaryDirectory shutil.which shutil.copyfile os.getenv os.environ.get itertools.chain functools.partial typing.cast'.split())
BUILTIN_CALLS=frozenset(n for n in dir(builtins) if callable(getattr(builtins,n)) and not n.startswith('_'))

@dataclass(frozen=True)
class PythonReference(Reference):
    target_qualified_name:str|None=None
    resolution_reason:str|None=None
    end_column:int|None=None # one-based UTF-8 byte column, exclusive

@dataclass(eq=False)
class Scope:
    file:object
    module:str
    node:ast.AST
    parent:object=None
    symbol:object=None
    bindings:dict=field(default_factory=lambda:defaultdict(list))
    children:dict=field(default_factory=dict)
    blocked:bool=False
    bases:list=field(default_factory=list)
    attribute_overrides:set=field(default_factory=set)
    def add(self,name,kind,node,value=None):self.bindings[name].append((kind,node,value))

class PythonSemanticAdapter:
    name='python-ast-scope-semantic';level='L3_SEMANTIC';languages=frozenset({'Python'})
    def analyze_project(self,context,files,read_source):
        if len(files)>500 or sum(f.bytes for f in files)>12*1024*1024:
            return {f.path:Batch('limit_skipped',reason='Python input budget') for f in files}
        self.context=context;self.batches={};self.modules=defaultdict(list);self.scopes={};self.class_scopes={};self.node_count=0
        self.attribute_writes=[]
        roots={m['id']:m['root'] for m in context.modules}
        try:
            for f in files:
                try:
                    tree=ast.parse(read_source(f),filename=f.path)
                    # Compile only to validate syntax/scope; never evaluate or import the code object.
                    compile(tree,f.path,'exec',dont_inherit=True)
                except (SyntaxError,UnicodeError,ValueError,RecursionError):
                    self.batches[f.path]=Batch('parse_error',reason='Python syntax/scope validation failed');continue
                self.node_count+=sum(1 for _ in ast.walk(tree))
                if self.node_count>300000:raise OverflowError
                rel=PurePosixPath(f.path) if roots[f.module_id]=='.' else PurePosixPath(f.path).relative_to(roots[f.module_id]);parts=list(rel.with_suffix('').parts)
                if len(parts)>1 and parts[0]=='src':parts.pop(0)
                if parts[-1]=='__init__':parts.pop()
                mod='.'.join(parts);scope=Scope(f,mod,tree);self.scopes[f.path]=scope;self.modules[(f.module_id,mod)].append(scope);self.batches[f.path]=Batch('parsed');self.collect(scope,tree.body)
            self.mark_attribute_overrides()
            for scope in self.scopes.values():self.visit(scope,scope.node)
            if sum(len(b.symbols)+len(b.references)+len(b.relationships) for b in self.batches.values())>MAX_FACTS:raise OverflowError
        except (OverflowError,RecursionError):return {f.path:Batch('limit_skipped',reason='Python AST or fact budget') for f in files}
        return self.batches
    def mark_attribute_overrides(self):
        # Resolve receivers against the complete declaration inventory before
        # applying any writes. Conditional or external initialization order is
        # unknown, so all reads of the exact mutated binding are withheld.
        overrides={}
        for scope,node in self.attribute_writes:
            kind,value=self.expr(scope,node.value,node.lineno,set())
            if kind=='import_path':
                kind,value=self.module(scope,value[0])
            if kind=='module':
                owner=value
            elif kind=='decl' and value.kind=='class':
                owner=self.class_scopes[value.id]
            else:
                continue
            overrides.setdefault((owner,node.attr),node)
        for (owner,name),node in overrides.items():
            owner.attribute_overrides.add(name)
            owner.add(name,'unknown',node)

    def evidence(self,s,n):return Evidence(s.file.path,n.lineno,n.col_offset+1,n.end_lineno,METHOD)
    def declaration(self,s,n):
        kind='class' if isinstance(n,ast.ClassDef) else 'method' if isinstance(s.node,ast.ClassDef) else 'function'
        q=(s.symbol.qualified_name if s.symbol else s.module)+'.'+n.name;q=q.strip('.')
        ev=self.evidence(s,n);sid=ident('symbol',self.context.project_id,s.file.module_id,s.file.path,ev.line,ev.column,kind,n.name)
        sym=Symbol(sid,s.file.module_id,'Python',kind,n.name,ev,s.symbol.id if s.symbol else None,q,origin='HANDWRITTEN',source_set=s.file.source_set)
        self.batches[s.file.path].symbols.append(sym);return sym
    def collect(self,s,body):
        # All local writes are collected before resolving any read, including conditional writes.
        # Only a unique unconditional declaration/import/assignment may bind a name.
        adapter=self
        class Collector(ast.NodeVisitor):
            conditional=0
            def bind(self,name,kind,n,val=None):s.add(name,kind if not self.conditional else 'unknown',n,val)
            def decl(self,n):
                sym=adapter.declaration(s,n);child=Scope(s.file,s.module,n,s,sym);s.children[id(n)]=child
                self.bind(n.name,'decl' if not n.decorator_list else 'unknown',n,sym)
                if isinstance(n,ast.ClassDef):child.bases=n.bases;adapter.class_scopes[sym.id]=child
                else:
                    args=n.args;params=args.posonlyargs+args.args+args.kwonlyargs+([args.vararg] if args.vararg else [])+([args.kwarg] if args.kwarg else [])
                    for a in params:child.add(a.arg,'unknown',a)
                    if isinstance(s.node,ast.ClassDef) and (args.posonlyargs or args.args) and not n.decorator_list:child.bindings[params[0].arg]=[('self',params[0],s.symbol)]
                adapter.collect(child,n.body)
                # Header expressions execute in enclosing scope; walrus bindings may occur there.
                for d in n.decorator_list:self.visit(d)
                if isinstance(n,ast.ClassDef):
                    for x in n.bases+n.keywords:self.visit(x)
                else:
                    for x in n.args.defaults+n.args.kw_defaults:
                        if x:self.visit(x)
            visit_FunctionDef=decl;visit_AsyncFunctionDef=decl;visit_ClassDef=decl
            def visit_Import(self,n):
                for a in n.names:self.bind(a.asname or a.name.split('.')[0],'import_path' if not a.asname and '.' in a.name else 'import',n,a.name)
            def visit_ImportFrom(self,n):
                for a in n.names:
                    if a.name=='*':s.blocked=True
                    else:self.bind(a.asname or a.name,'from',n,(n.level,n.module,a.name))
            def visit_Assign(self,n):
                for t in n.targets:
                    if isinstance(t,ast.Name):self.bind(t.id,'assign',n,n.value)
                    else:self.visit(t)
                self.visit(n.value)
            def visit_AnnAssign(self,n):
                if isinstance(n.target,ast.Name):
                    self.bind(n.target.id,'assign' if n.value else 'unknown',n,n.value)
                    if isinstance(s.node,ast.ClassDef):
                        e=adapter.evidence(s,n);sid=ident('symbol',adapter.context.project_id,s.file.module_id,s.file.path,e.line,e.column,'field',n.target.id)
                        adapter.batches[s.file.path].symbols.append(Symbol(sid,s.file.module_id,'Python','field',n.target.id,e,s.symbol.id,s.symbol.qualified_name+'.'+n.target.id,origin='HANDWRITTEN',source_set=s.file.source_set))
                else:self.visit(n.target)
                if n.value:self.visit(n.value)
            def visit_Name(self,n):
                if isinstance(n.ctx,(ast.Store,ast.Del)):self.bind(n.id,'unknown',n)
            def visit_Attribute(self,n):
                if isinstance(n.ctx,(ast.Store,ast.Del)):adapter.attribute_writes.append((s,n))
                self.visit(n.value)
            def visit_Global(self,n):
                s.blocked=True
                root=s
                while root.parent:root=root.parent
                for name in n.names:root.add(name,'unknown',n)
            def visit_Nonlocal(self,n):
                s.blocked=True;ancestor=s.parent
                while ancestor:
                    for name in n.names:ancestor.add(name,'unknown',n)
                    ancestor=ancestor.parent
            def visit_ExceptHandler(self,n):
                if n.name:self.bind(n.name,'unknown',n)
                self.generic_visit(n)
            def visit_MatchAs(self,n):
                if n.name:self.bind(n.name,'unknown',n)
                self.generic_visit(n)
            def visit_MatchStar(self,n):
                if n.name:self.bind(n.name,'unknown',n)
            def visit_MatchMapping(self,n):
                if n.rest:self.bind(n.rest,'unknown',n)
                self.generic_visit(n)
            def control(self,n):
                self.conditional+=1;self.generic_visit(n);self.conditional-=1
            visit_If=control;visit_For=control;visit_AsyncFor=control;visit_While=control;visit_Try=control;visit_TryStar=control;visit_With=control;visit_AsyncWith=control;visit_Match=control
            def visit_Lambda(self,n):pass
            def comprehension(self,n):
                # Comprehension targets have their own scope. Walrus expressions can escape it.
                for x in ast.walk(n):
                    if isinstance(x,ast.NamedExpr):self.visit(x.target)
            visit_ListComp=comprehension;visit_SetComp=comprehension;visit_DictComp=comprehension;visit_GeneratorExp=comprehension
        c=Collector()
        for n in body:c.visit(n)
    def module(self,s,name):
        hits=self.modules.get((s.file.module_id,name),[])
        if len(hits)==1:return ('module',hits[0])
        if hits:return UNKNOWN
        if any(mid==s.file.module_id and (mod==name or mod.startswith(name+'.')) for mid,mod in self.modules):return ('namespace',name)
        # A local top-level package shadows stdlib even when a submodule is missing.
        if any(mid==s.file.module_id and mod.split('.')[0]==name.split('.')[0] for mid,mod in self.modules):return UNKNOWN
        if name.split('.')[0] in sys.stdlib_module_names:return ('stdlib',name)
        return ('external_import',name)
    def imported(self,s,value,seen=None):
        level,mod,name=value
        if level:
            package=s.module.split('.') if s.file.path.endswith('/__init__.py') or s.file.path=='__init__.py' else s.module.split('.')[:-1]
            if level>len(package):return UNKNOWN
            mod='.'.join(package[:len(package)-level+1]+([mod] if mod else []))
        base=self.module(s,mod or '')
        if base[0] in {'external_import','stdlib'} and level:return UNKNOWN
        if base[0] in {'module','namespace'}:
            if base[0]=='module' and name in base[1].bindings:return self.lookup(base[1],name,None,seen or set())
            return self.module(s,(mod+'.' if mod else '')+name)
        return self.attr(s,base,name,seen or set())
    def lookup(self,s,name,at,seen):
        key=(id(s),name)
        if key in seen or s.blocked:return UNKNOWN
        seen=seen|{key};entries=s.bindings.get(name,[])
        if entries:
            if len(entries)!=1:return UNKNOWN
            kind,n,val=entries[0]
            if at is not None and kind!='self' and getattr(n,'end_lineno',0)>=at:return UNKNOWN
            if kind=='decl':return ('decl',val)
            if kind=='self':return ('instance',val)
            if kind=='import':return self.module(s,val)
            if kind=='import_path':return ('import_path',(val.split('.')[0],val))
            if kind=='from':return self.imported(s,val,seen)
            if kind=='assign' and isinstance(s.node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                if isinstance(val,ast.Call):
                    target=self.expr(s,val.func,n.lineno,seen)
                    if target[0]=='decl' and target[1].kind=='class':return ('instance',target[1])
                elif isinstance(val,(ast.Name,ast.Attribute)):return self.expr(s,val,n.lineno,seen)
            return UNKNOWN
        parent=s.parent
        # Class attributes are not lexical locals of method bodies.
        while parent and isinstance(parent.node,ast.ClassDef):parent=parent.parent
        if parent:return self.lookup(parent,name,None,seen)
        return ('builtin',name) if name in BUILTIN_CALLS else UNKNOWN
    def attr(self,s,base,name,seen):
        kind,v=base
        if kind=='module':
            if name in v.bindings:return self.lookup(v,name,None,seen)
            return UNKNOWN
        if kind=='import_path':
            prefix,full=v;next_path=prefix+'.'+name
            owners=self.modules.get((s.file.module_id,prefix),())
            if len(owners)==1 and name in owners[0].attribute_overrides:return UNKNOWN
            if next_path==full:return self.module(s,full)
            if full.startswith(next_path+'.'):return ('import_path',(next_path,full))
            return self.attr(s,self.module(s,prefix),name,seen)
        if kind=='namespace':return UNKNOWN
        if kind in {'stdlib','external_import'}:return (kind,v+'.'+name)
        if kind in {'decl','instance'} and v.kind=='class':return self.member(v,name,seen,kind=='instance')
        return UNKNOWN
    def member(self,cls,name,seen,instance):
        s=self.class_scopes.get(cls.id)
        if not s or cls.id in seen or s.node.decorator_list or s.node.keywords or s.blocked:return UNKNOWN
        if instance and any(n in s.bindings for n in ('__getattr__','__getattribute__','__setattr__','__new__')):return UNKNOWN
        # Any explicit instance attribute write can shadow a method. Do not infer field types.
        if instance and any(isinstance(x,ast.Attribute) and x.attr==name and isinstance(x.ctx,(ast.Store,ast.Del)) for x in ast.walk(s.node)):return UNKNOWN
        if name in s.bindings:
            entries=s.bindings[name]
            if len(entries)==1 and entries[0][0]=='decl':return ('decl',entries[0][2])
            return UNKNOWN
        if len(s.bases)==1:
            base=self.expr(s.parent,s.bases[0],s.node.lineno,seen|{cls.id})
            if base[0]=='decl' and base[1].kind=='class':return self.member(base[1],name,seen|{cls.id},instance)
        return UNKNOWN
    def expr(self,s,n,at,seen):
        if isinstance(n,ast.Name):return self.lookup(s,n.id,at,seen)
        if isinstance(n,ast.Attribute):return self.attr(s,self.expr(s,n.value,at,seen),n.attr,seen)
        if isinstance(n,ast.Call):
            v=self.expr(s,n.func,at,seen)
            if v[0]=='decl' and v[1].kind=='class':return ('instance',v[1])
        return UNKNOWN
    def observe(self,s,n,kind,spelling,binding):
        target=None;q=None;status='UNRESOLVED';ownership='UNKNOWN';reason='dynamic_or_unproven_binding';tag,val=binding
        if tag=='decl':target=val;status='STATIC_RESOLVED';ownership='PROJECT';q=val.qualified_name;reason=None
        elif tag=='builtin' or (tag=='stdlib' and (kind=='IMPORT' or val in STDLIB_CALLS)):
            status='EXTERNAL';ownership='STANDARD_LIBRARY';q=('builtins.'+val if tag=='builtin' else val);reason=None
        elif tag=='external_import':reason='external_declaration_unverified'
        elif tag=='stdlib':reason='stdlib_member_unverified'
        elif tag in {'module','namespace'}:reason='module_binding_not_callable' if kind=='CALL' else 'project_module_import';ownership='PROJECT'
        e=self.evidence(s,n);rid=ident('reference',self.context.project_id,s.file.module_id,s.file.path,n.lineno,n.col_offset,n.end_lineno,n.end_col_offset,kind,spelling)
        caller=s.symbol.id if s.symbol else None;b=self.batches[s.file.path]
        b.references.append(PythonReference(rid,s.file.module_id,'Python',kind,safe_spelling(spelling),e,caller,(target.id,) if target else (),status,METHOD,ownership,q,reason,n.end_col_offset+1))
        if caller and target:b.relationships.append(Relationship(ident('relationship',rid,caller,target.id),caller,target.id,'IMPORTS' if kind=='IMPORT' else 'CONSTRUCTS' if target.kind=='class' else 'CALLS',e,status,METHOD))
    def visit(self,s,n,dynamic=False):
        if id(n) in s.children:
            child=s.children[id(n)]
            for d in n.decorator_list:self.visit(s,d,dynamic)
            if isinstance(n,ast.ClassDef):
                for d in n.bases+n.keywords:self.visit(s,d,dynamic)
            else:
                for d in n.args.defaults+n.args.kw_defaults:
                    if d:self.visit(s,d,dynamic)
            for x in n.body:self.visit(child,x,dynamic)
            return
        if isinstance(n,ast.Call):
            name=n.func.id if isinstance(n.func,ast.Name) else n.func.attr if isinstance(n.func,ast.Attribute) else '[dynamic]'
            binding=UNKNOWN if dynamic else self.expr(s,n.func,n.lineno,set());self.observe(s,n,'CALL',name,binding)
        elif isinstance(n,(ast.Import,ast.ImportFrom)):
            for a in n.names:
                value=self.module(s,a.name) if isinstance(n,ast.Import) else self.imported(s,(n.level,n.module,a.name));spelling=a.name if isinstance(n,ast.Import) else '.'*n.level+(n.module or '')+':'+a.name
                self.observe(s,a,'IMPORT',spelling,value)
        for x in ast.iter_child_nodes(n):self.visit(s,x,dynamic or isinstance(n,(ast.Lambda,ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp)))
