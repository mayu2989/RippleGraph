"""Opt-in Python refinement: narrow static contracts, not runtime type inference.
Never execute or import analyzed modules. Keep the Phase 2E adapter unchanged.
"""
import ast
from .python import PythonSemanticAdapter, Scope, UNKNOWN

# Only documented concrete builtin operations and known return types. None means
# no claim about the returned object. Method names alone never establish a target.
METHODS={
 'builtins.str':dict.fromkeys('capitalize casefold center expandtabs format format_map join ljust lower lstrip removeprefix removesuffix replace rjust rstrip strip swapcase title translate upper zfill'.split(),'builtins.str') | dict.fromkeys('split rsplit splitlines'.split(),'builtins.list') | {'encode':'builtins.bytes'} | dict.fromkeys('count endswith find index isalnum isalpha isascii isdecimal isdigit isidentifier islower isnumeric isprintable isspace istitle isupper rfind rindex startswith'.split()),
 'builtins.bytes':dict.fromkeys('decode'.split(),'builtins.str') | dict.fromkeys('strip lstrip rstrip lower upper replace'.split(),'builtins.bytes') | dict.fromkeys('count startswith endswith find index'.split()),
 'builtins.list':dict.fromkeys('append extend insert remove clear reverse sort pop count index'.split()) | {'copy':'builtins.list'},
 'builtins.dict':dict.fromkeys('get items keys values update pop popitem setdefault clear'.split()) | {'copy':'builtins.dict'},
 'builtins.set':dict.fromkeys('add clear discard remove update pop difference_update intersection_update symmetric_difference_update isdisjoint issubset issuperset'.split()) | dict.fromkeys('copy difference intersection union symmetric_difference'.split(),'builtins.set'),
 'builtins.tuple':dict.fromkeys('count index'.split()),
 'pathlib.Path':dict.fromkeys('resolve absolute expanduser joinpath with_name with_suffix with_stem relative_to'.split(),'pathlib.Path') | {'read_text':'builtins.str','read_bytes':'builtins.bytes','as_posix':'builtins.str'} | dict.fromkeys('exists is_file is_dir is_symlink is_absolute is_relative_to mkdir unlink rmdir write_text write_bytes stat lstat chmod touch open glob rglob iterdir'.split()),
 'pathlib.PurePosixPath':dict.fromkeys('joinpath with_name with_suffix with_stem relative_to'.split(),'pathlib.PurePosixPath') | {'as_posix':'builtins.str'} | dict.fromkeys('is_absolute is_relative_to match'.split()),
 'pathlib.PurePath':dict.fromkeys('joinpath with_name with_suffix with_stem relative_to'.split(),'pathlib.PurePath') | {'as_posix':'builtins.str'} | dict.fromkeys('is_absolute is_relative_to match'.split()),
 'zipfile.ZipFile':{'namelist':'builtins.list','infolist':'builtins.list','read':'builtins.bytes',**dict.fromkeys('open close getinfo write writestr extract extractall testzip'.split())},
}
RETURNS={'builtins.'+x:'builtins.'+x for x in ('str','bytes','list','dict','set','tuple')}
RETURNS.update({x:x for x in ('pathlib.Path','pathlib.PurePath','pathlib.PurePosixPath','zipfile.ZipFile')})
RETURNS.update({'json.dumps':'builtins.str','os.getenv':None,'re.sub':None})
STDLIB_EXTRA=frozenset('time.monotonic time.perf_counter uuid.uuid4 urllib.parse.urlsplit urllib.parse.unquote urllib.parse.quote json.load json.dump shutil.rmtree shutil.copy2 tempfile.NamedTemporaryFile tempfile.TemporaryFile ast.parse dataclasses.replace os.replace os.path.join os.path.basename stat.S_ISLNK xml.etree.ElementTree.fromstring xml.etree.ElementTree.parse re.finditer re.findall re.split'.split())
LITERAL={str:'builtins.str',bytes:'builtins.bytes'}
CONTAINERS={ast.List:'builtins.list',ast.Dict:'builtins.dict',ast.Set:'builtins.set',ast.Tuple:'builtins.tuple',ast.ListComp:'builtins.list',ast.DictComp:'builtins.dict',ast.SetComp:'builtins.set'}

class RefinedPythonAdapter(PythonSemanticAdapter):
    name='python-ast-scope-refinement'
    def analyze_project(self,context,files,read_source):
        self.comp_outer={}
        return super().analyze_project(context,files,read_source)
    def lookup(self,s,name,at,seen):
        if s in self.comp_outer:
            if name in s.bindings:return UNKNOWN
            return self.lookup(self.comp_outer[s],name,at,seen)
        result=super().lookup(s,name,at,seen)
        if result!=UNKNOWN:return result
        entries=s.bindings.get(name,[]);key=(id(s),name)
        if s.blocked or key in seen:return UNKNOWN
        if len(entries)==1:
            kind,n,val=entries[0]
            if at is not None and getattr(n,'end_lineno',0)>=at:return UNKNOWN
            if kind=='assign' and isinstance(s.node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                inferred=self.expr(s,val,n.lineno,seen|{key})
                if inferred[0] in {'known_instance','known_method'}:return inferred
            # A narrowly recognized stdlib dataclass decorator does not replace
            # the class when slots=False (default). This is a class binding,
            # not an invented generated __init__ signature.
            if kind=='unknown' and isinstance(n,ast.ClassDef) and id(n) in s.children and not n.bases and not n.keywords and len(n.decorator_list)==1:
                d=n.decorator_list[0];f=d.func if isinstance(d,ast.Call) else d
                # Conditional class declarations have kind unknown too. Require
                # the declaration to be a direct statement of the lexical scope.
                if n not in getattr(s.node,'body',[]):return UNKNOWN
                if isinstance(d,ast.Call) and (d.args or any(k.arg not in {'init','repr','eq','order','unsafe_hash','frozen','match_args','kw_only'} or not isinstance(k.value,ast.Constant) or type(k.value.value) is not bool for k in d.keywords)):return UNKNOWN
                if self.expr(s,f,d.lineno,seen|{key})==('stdlib','dataclasses.dataclass'):
                    return ('decl',s.children[id(n)].symbol)
        # The original lookup handles lexical parents, including module globals.
        # Do not independently guess a binding where the original found none.
        return UNKNOWN
    def attr(self,s,base,name,seen):
        if base[0]=='known_instance':
            typ=base[1]
            if name in METHODS.get(typ,{}):return ('known_method',typ+'.'+name)
            # Pure path operations are structural contracts, but these properties
            # only exist on recognized concrete path types.
            if typ.startswith('pathlib.'):
                if name=='parent':return base
                if name in {'name','suffix','stem','anchor','drive','root'}:return ('known_instance','builtins.str')
                if name in {'parts','suffixes'}:return ('known_instance','builtins.tuple' if name=='parts' else 'builtins.list')
            return UNKNOWN
        return super().attr(s,base,name,seen)
    def expr(self,s,n,at,seen):
        if isinstance(n,ast.Constant) and type(n.value) in LITERAL:return ('known_instance',LITERAL[type(n.value)])
        if type(n) in CONTAINERS:return ('known_instance',CONTAINERS[type(n)])
        if isinstance(n,ast.JoinedStr):return ('known_instance','builtins.str')
        if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Div):
            l=self.expr(s,n.left,at,seen)
            if l[0]=='known_instance' and l[1].startswith('pathlib.') and (isinstance(n.right,ast.JoinedStr) or isinstance(n.right,ast.Constant) and type(n.right.value) is str):return l
        if isinstance(n,ast.Call):
            b=self.expr(s,n.func,at,seen);tag,val=b
            if tag=='decl' and val.kind=='class':return ('instance',val)
            q='builtins.'+val if tag=='builtin' else val if tag=='stdlib' else None
            typ=RETURNS.get(q)
            if tag=='known_method':
                owner,method=val.rsplit('.',1);typ=METHODS[owner][method]
            if typ:return ('known_instance',typ)
            return UNKNOWN
        return super().expr(s,n,at,seen)
    def observe(self,s,n,kind,spelling,binding):
        tag,val=binding
        if kind=='CALL' and (tag=='known_method' or (tag=='stdlib' and val in STDLIB_EXTRA)):
            # Base observer only accepts its deliberately narrow Phase 2E list.
            # Publish the same schema using a distinct, explicit resolution method.
            from dataclasses import replace
            super().observe(s,n,kind,spelling,UNKNOWN)
            b=self.batches[s.file.path];r=b.references[-1]
            b.references[-1]=replace(r,status='EXTERNAL',ownership='STANDARD_LIBRARY',target_qualified_name=val,resolution_reason=None,resolution_method='python_known_stdlib_contract')
            return
        return super().observe(s,n,kind,spelling,binding)
    def visit(self,s,n,dynamic=False):
        if not dynamic and isinstance(n,(ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp)) and not isinstance(s.node,ast.ClassDef):
            # First iterable runs in outer scope. All comprehension target names
            # are conservatively blocked for other expressions, including later
            # iterables; free names retain their original lexical scope.
            inner=Scope(s.file,s.module,n,s,s.symbol)
            for g in n.generators:
                for x in ast.walk(g.target):
                    if isinstance(x,ast.Name) and isinstance(x.ctx,ast.Store):inner.add(x.id,'unknown',x)
            self.comp_outer[inner]=s
            try:
                for i,g in enumerate(n.generators):
                    self.visit(s if i==0 else inner,g.iter)
                    self.visit(inner,g.target,True)
                    for cond in g.ifs:self.visit(inner,cond)
                if isinstance(n,ast.DictComp):self.visit(inner,n.key);self.visit(inner,n.value)
                else:self.visit(inner,n.elt)
            finally:del self.comp_outer[inner]
            return
        super().visit(s,n,dynamic)
