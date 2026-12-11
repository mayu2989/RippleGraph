"""Bounded Python override observations: single inheritance and typed receiver intent."""
import ast,hashlib
from collections import defaultdict
from dataclasses import asdict
from app.engine.contracts import ProjectContext
from app.engine.semantic.python import PythonSemanticAdapter

def site(f,n):return dict(file=f,line=n.lineno,column=n.col_offset+1,end_line=n.end_lineno,end_column=n.end_col_offset+1)
def anchor(s):return dict(site(s.file.path,s.node),name=s.node.name,module_id=s.file.module_id)
def shape(n):
    a=n.args
    # No inference across different calling conventions, defaults, varargs or wrappers.
    if a.posonlyargs or a.vararg or a.kwarg or a.defaults or any(x is not None for x in a.kw_defaults):return None
    return (len(a.posonlyargs),tuple(x.arg for x in a.args[1:]),tuple(x.arg for x in a.kwonlyargs),isinstance(n,ast.AsyncFunctionDef))
def collect(root,files,mods,pid,snap):
    fs=[f for f in files if f.language=='Python' and f.source_set=='PRODUCTION'];coverage=[];out=[]
    if not fs:return out,coverage
    report=dict(language='Python',files=len(fs),scope='production',family='python-ast',status='PARTIAL');coverage.append(report)
    adapter=PythonSemanticAdapter();ctx=ProjectContext(pid,snap['sha256'],tuple(fs),tuple(mods))
    def read(f):
        b=(root/f.path).read_bytes()
        if hashlib.sha256(b).hexdigest()!=f.sha256:raise ValueError('stale source')
        return b
    batches=adapter.analyze_project(ctx,tuple(fs),read);report['file_status']={k:v.status for k,v in sorted(batches.items())}
    if not hasattr(adapter,'class_scopes') or any(b.status not in {'parsed','partial'} for b in batches.values()):return out,coverage
    classes={k:s for k,s in adapter.class_scopes.items() if isinstance(s.parent.node,ast.Module) and not s.blocked and not s.node.decorator_list and not s.node.keywords and len(s.bases)<=1 and s.node in s.parent.node.body and len(s.parent.bindings.get(s.node.name,[]))==1 and s.parent.bindings[s.node.name][0][0]=='decl' and not any(n in s.bindings for n in ('__getattr__','__getattribute__','__setattr__','__new__','__init_subclass__'))}
    def resolved(s,n):
        if n is None:return None
        tag,v=adapter.expr(s,n,n.lineno,set());return v.id if tag=='decl' and v.kind=='class' and v.id in classes else None
    def decorator(s,d):
        tag,v=adapter.expr(s,d,d.lineno,set());return v if tag=='stdlib' and isinstance(v,str) else None
    parents={}
    for k,s in classes.items():
        if not s.bases:parents[k]=None;continue
        b=s.bases[0];p=resolved(s.parent,b)
        if p and p!=k:parents[k]=p
        elif decorator(s.parent,b)=='abc.ABC' or (isinstance(b,ast.Name) and b.id=='object' and not s.parent.bindings.get('object')):parents[k]=None
    def chain(k):
        seen=[]
        while k is not None:
            if k in seen or k not in parents or len(seen)>=32:return None
            seen.append(k);k=parents[k]
        return seen
    methods={};abstract=set()
    for k,s in classes.items():
        if chain(k) is None:continue
        for m in s.children.values():
            n=m.node
            if not isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) or n not in s.node.body or len(s.bindings.get(n.name,[]))!=1 or not n.args.args or n.args.args[0].arg!='self' or shape(n) is None:continue
            ds=[decorator(s,d) for d in n.decorator_list]
            if ds and ds!=['abc.abstractmethod']:continue
            methods[(k,n.name)]=m
            if ds:abstract.add(m.symbol.id)
    def method(k,name):
        for c in chain(k) or []:
            if name in classes[c].bindings:return methods.get((c,name))
        return None
    def concrete(k):
        # All known abstract declarations must have a concrete effective override.
        for c in chain(k) or []:
            for (owner,name),m in methods.items():
                if owner==c and m.symbol.id in abstract:
                    eff=method(k,name)
                    if eff is None or eff.symbol.id in abstract:return False
        return True
    def receiver(s,x):
        # Explicit typed parameter with no reassignment. Type hint is intent, not runtime enforcement.
        if isinstance(x,ast.Name):
            if isinstance(s.parent.node,ast.ClassDef) and x.id=='self' and s.parent.symbol.id in classes and len(s.bindings.get('self',[]))==1:return s.parent.symbol.id,'SELF_RECEIVER'
            args=s.node.args.posonlyargs+s.node.args.args+s.node.args.kwonlyargs
            a=[a for a in args if a.arg==x.id]
            if len(a)==1 and len(s.bindings.get(x.id,[]))==1:return resolved(s.parent if not isinstance(s.parent.node,ast.ClassDef) else s.parent.parent,a[0].annotation),'TYPED_PARAMETER'
        if isinstance(x,ast.Attribute) and isinstance(x.value,ast.Name) and x.value.id=='self' and isinstance(s.parent.node,ast.ClassDef):
            cls=s.parent
            if cls.symbol.id not in classes or chain(cls.symbol.id) is None:return None,None
            init=next((m for m in cls.children.values() if isinstance(m.node,ast.FunctionDef) and m.node.name=='__init__'),None)
            if not init or init.node.decorator_list or init.node not in cls.node.body or any(x.attr in classes[c].bindings for c in chain(cls.symbol.id) or [] ) or len(s.bindings.get('self',[]))!=1:return None,None
            writes=[n for n in ast.walk(cls.node) if isinstance(n,ast.Attribute) and n.attr==x.attr and isinstance(n.ctx,(ast.Store,ast.Del))]
            if len(writes)!=1:return None,None
            for st in init.node.body:
                if isinstance(st,ast.AnnAssign) and st.target is writes[0] and isinstance(st.target.value,ast.Name) and st.target.value.id=='self':return resolved(cls.parent,st.annotation),'TYPED_FIELD'
                if isinstance(st,ast.Assign) and len(st.targets)==1 and st.targets[0] is writes[0] and isinstance(st.targets[0].value,ast.Name) and st.targets[0].value.id=='self' and isinstance(st.value,ast.Name):
                    a=[a for a in init.node.args.args+init.node.args.kwonlyargs if a.arg==st.value.id]
                    if len(a)==1 and len(init.bindings.get(a[0].arg,[]))==1:return resolved(cls.parent,a[0].annotation),'TYPED_CONSTRUCTOR_FIELD'
        return None,None
    if len(classes)>500 or len(methods)>3000:
        report['reason']='CLASS_OR_METHOD_BUDGET';return out,coverage
    work=0
    for scope in adapter.scopes.values():
        # Visit only callable bodies, excluding nested lexical scopes and comprehensions.
        def walk(s):
            for child in s.children.values():
                if isinstance(child.node,(ast.FunctionDef,ast.AsyncFunctionDef)) and not child.blocked:
                    class Visitor(ast.NodeVisitor):
                        def visit_FunctionDef(self,n):pass
                        visit_AsyncFunctionDef=visit_FunctionDef
                        def visit_ClassDef(self,n):pass
                        def visit_Lambda(self,n):pass
                        def visit_ListComp(self,n):pass
                        visit_SetComp=visit_ListComp;visit_DictComp=visit_ListComp;visit_GeneratorExp=visit_ListComp
                        def visit_Call(self,n):
                            nonlocal work
                            work+=len(classes)+1
                            if work>1000000:raise OverflowError('dispatch work budget')
                            if isinstance(n.func,ast.Attribute):
                                k,basis=receiver(child,n.func.value)
                                target=method(k,n.func.attr) if k else None
                                if target:
                                    candidates={}
                                    for c in classes:
                                        if k not in (chain(c) or []) or not concrete(c):continue
                                        m=method(c,n.func.attr)
                                        if m and m.symbol.id!=target.symbol.id and m.symbol.id not in abstract and shape(m.node)==shape(target.node):candidates[m.symbol.id]=dict(anchor(m),implementation_hierarchy=[anchor(classes[x]) for x in chain(c)])
                                    out.append(dict(site=site(child.file.path,n),caller=anchor(child),declaration=anchor(target),implementations=list(candidates.values()),classification='VIRTUAL',family='python-ast',provider='python-bounded-inheritance',language='Python',receiver_basis=basis,receiver=anchor(classes[k]),hierarchy=[anchor(classes[c]) for c in chain(k)]))
                            self.generic_visit(n)
                    for n in child.node.body:Visitor().visit(n)
                walk(child)
        try:walk(scope)
        except (OverflowError,RecursionError):
            report['reason']='WORK_BUDGET';return [],coverage
    report.update(status='ANALYZED_BOUNDED',observed_calls=len(out),limitations=['single inheritance; explicit parameter or direct constructor field annotation; plain instance methods or abc.abstractmethod; no DI binding selection or runtime enforcement'])
    return out,coverage
