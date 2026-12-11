"""Registration declarations independent of composed route paths. No execution."""
import ast
from collections import defaultdict, deque
from dataclasses import asdict
from app.engine.inventory import inventory
from app.engine.contracts import ProjectContext, ident
from app.engine.semantic.python_refined import RefinedPythonAdapter
from app.engine.semantic.fastapi_dependencies import (Architecture,ArchitectureBindings,unique_binding,literal_path,call_keywords,call_argument,HTTP_METHODS)
from .provider import observation,span,digest

# Declarative framework operation contracts; unsupported operations stay unknown.
MODEL={'framework':'FastAPI','registration_methods':sorted(HTTP_METHODS),'mount_method':'include_router','settings_bases':['pydantic.BaseSettings','pydantic_settings.BaseSettings'],'default_getters':['os.getenv']}
PROVIDER={'name':'source-registration','version':'17A-v1','config_sha256':digest(MODEL)}

def body(n):
    return [x for i,x in enumerate(n.body) if not (i==0 and isinstance(x,ast.Expr) and isinstance(x.value,ast.Constant) and isinstance(x.value.value,str))]

def partial(value=None, status='UNRESOLVED', anchors=()):
    return {'value':value,'status':status,'overridable':status=='DEFAULT_PROFILE','provenance':list(anchors)}

def combine(parts):
    if any(p['value'] is None for p in parts):return partial(anchors=[a for p in parts for a in p['provenance']])
    value=''.join(p['value'] for p in parts)
    if len(value)>512:return partial()
    return partial(value,'DEFAULT_PROFILE' if any(p['overridable'] for p in parts) else 'SOURCE_LITERAL_OR_CONSTANT',[a for p in parts for a in p['provenance']])

class Paths:
    def __init__(self,b):self.b=b
    def resolve(self,s,n,seen=frozenset()):
        if n is None:return partial('','SOURCE_LITERAL_OR_CONSTANT')
        k=(s.file.path,id(n))
        if k in seen or len(seen)>=12:return partial()
        seen=seen|{k}; ev=span(s.file.path,n)
        if isinstance(n,ast.Constant) and isinstance(n.value,str) and len(n.value)<=512:return partial(n.value,'SOURCE_LITERAL_OR_CONSTANT',[ev])
        if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Add):return combine([self.resolve(s,n.left,seen),self.resolve(s,n.right,seen)])
        if isinstance(n,ast.JoinedStr):
            parts=[]
            for x in n.values:
                if isinstance(x,ast.FormattedValue):
                    if x.conversion!=-1 or x.format_spec:return partial(anchors=[ev])
                    x=x.value
                parts.append(self.resolve(s,x,seen))
            return combine(parts)
        if isinstance(n,ast.Call) and self.b.imported_name(s,n.func) in MODEL['default_getters'] and len(n.args)==2 and not n.keywords and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str):
            p=self.resolve(s,n.args[1],seen)
            return partial(p['value'],'DEFAULT_PROFILE',[ev,*p['provenance']]) if p['value'] is not None else partial(anchors=[ev])
        if isinstance(n,ast.Attribute) and not self.b.mutated(s,n):
            binding=self.b.source_binding(s,n.value)
            if binding and binding[2]=='assign' and isinstance(binding[4],ast.Call):
                own,_,_,stmt,expr=binding
                target=self.settings_class(own,expr)
                if target:
                    cls_scope,decl=target
                    entry=unique_binding(cls_scope,n.attr)
                    if entry and entry[0]=='assign' and isinstance(entry[1],(ast.AnnAssign,ast.Assign)):
                        p=self.resolve(cls_scope,entry[2],seen)
                        if p['value'] is not None:return partial(p['value'],'DEFAULT_PROFILE',[ev,span(own.file.path,stmt),span(cls_scope.file.path,decl),*p['provenance']])
        binding=self.b.source_binding(s,n)
        if binding and binding[2]=='assign' and isinstance(binding[4],ast.AST):return self.resolve(binding[0],binding[4],seen)
        return partial(anchors=[ev])
    def settings_class(self,s,call):
        if call.args or call.keywords:return None
        b=self.b.source_binding(s,call.func)
        if not b:return None
        owner,_,tag,n,_=b
        if isinstance(n,ast.FunctionDef) and n in owner.node.body and len(body(n))==1 and isinstance(body(n)[0],ast.Return) and isinstance(body(n)[0].value,ast.Call):
            args=n.args
            if args.args or args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg:return None
            if any(self.b.imported_name(owner,d.func if isinstance(d,ast.Call) else d) not in {'functools.cache','functools.lru_cache'} for d in n.decorator_list):return None
            call=body(n)[0].value
            if call.args or call.keywords:return None
            b=self.b.source_binding(owner,call.func)
            # Class is often defined before the factory; the source binding is exact.
            if not b:return None
            owner,_,tag,n,_=b
        if tag!='decl' or not isinstance(n,ast.ClassDef) or n.decorator_list or n.keywords or len(n.bases)!=1 or self.b.imported_name(owner,n.bases[0]) not in MODEL['settings_bases']:return None
        cls=owner.children.get(id(n))
        if cls is None or cls.blocked or any(k in cls.bindings for k in ('__init__','__getattribute__','__getattr__','settings_customise_sources','customise_sources')):return None
        return cls,n
    def path(self,s,n,prefix=False):
        p=self.resolve(s,n)
        if p['value'] is not None and literal_path(ast.Constant(value=p['value']),prefix=prefix) is not None:return p
        return partial(anchors=p['provenance'])

def collect(root,baseline,snap,rows):
    pid=baseline['project_id'];files,modules=inventory(pid,rows);py=tuple(f for f in files if f.language=='Python')
    if not py:return {'observations':[],'counts':{},'withheld':[]}
    worker=RefinedPythonAdapter();batches=worker.analyze_project(ProjectContext(pid,snap['sha256'],tuple(files),tuple(modules)),py,lambda f:(root/f.path).read_bytes())
    symbols=[asdict(s) for batch in batches.values() for s in batch.symbols]
    report={'project_id':pid,'files':[asdict(f) for f in files],'modules':modules,'symbols':symbols,'coverage':{'file_details':[{'file':p,'status':b.status} for p,b in batches.items()]}}
    b=ArchitectureBindings(report,worker);a=Architecture(report,b,{},());a.declarations();paths=Paths(b)
    hashes={f:h for f,_,h in rows};base={n['id']:n for n in baseline['nodes']};observations=[];mounts=defaultdict(list);withheld=[];routes=[]
    def add(kind,s,n,**kw):
        if len(observations)>=4000:raise ValueError('route observation budget')
        o=observation(PROVIDER,snap['sha256'],hashes,kind,span(s.file.path,n),runtime_verified=False,**kw);observations.append(o);return o
    # Resolve router constructor prefix independently of handler and mount identity.
    router_profiles={}
    for rid,(record,s,_) in a.routers.items():
        candidates=[n for n in s.node.body if getattr(n,'lineno',None)==record['evidence']['line'] and isinstance(n,(ast.Assign,ast.AnnAssign))]
        if len(candidates)!=1:continue
        n=candidates[0];p=paths.path(s,call_keywords(n.value).get('prefix'),prefix=True) if record['router_type']=='router' else partial('','SOURCE_LITERAL_OR_CONSTANT')
        router_profiles[rid]=p;add('ROUTER_DECLARATION',s,n,router_id=rid,router_type=record['router_type'],prefix=p)
    # Direct mounts plus one-level literal-list forwarding; generic parameter substitution.
    def mount(parent,child,s,n,p,**kw):
        if parent not in router_profiles or child not in router_profiles or a.routers[child][0]['router_type']!='router':return
        if a.routers[parent][0]['source_set']=='PRODUCTION' and a.routers[child][0]['source_set']=='TEST':return
        o=add('MOUNT_DECLARATION',s,n,parent_id=parent,child_id=child,prefix=p,**kw);mounts[parent].append(o)
    for s in b.scopes.values():
        for stmt in s.node.body:
            if not isinstance(stmt,ast.Expr) or not isinstance(stmt.value,ast.Call):continue
            call=stmt.value;f=call.func;kwargs=call_keywords(call)
            if isinstance(f,ast.Attribute) and f.attr==MODEL['mount_method'] and not b.mutated(s,f) and None not in kwargs:
                parent=a.router_for(s,f.value);child=a.router_for(s,call_argument(call,'router'))
                if parent and child and s is a.routers[parent][1]:mount(parent,child,s,call,paths.path(s,kwargs.get('prefix'),prefix=True))
                continue
            bind=b.source_binding(s,f)
            if not bind or bind[2]!='decl' or not isinstance(bind[3],ast.FunctionDef):continue
            owner,_,_,fn,_=bind;args=fn.args;stmts=body(fn)
            if fn.decorator_list or args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg or args.defaults or len(stmts)!=1 or not isinstance(stmts[0],ast.For):continue
            loop=stmts[0]
            if loop.orelse or not isinstance(loop.target,ast.Name) or not isinstance(loop.iter,ast.Name) or len(loop.body)!=1 or not isinstance(loop.body[0],ast.Expr):continue
            nested=loop.body[0].value
            if not isinstance(nested,ast.Call) or not isinstance(nested.func,ast.Attribute) or nested.func.attr!=MODEL['mount_method'] or not isinstance(nested.func.value,ast.Name) or len(nested.args)!=1 or nested.keywords or not isinstance(nested.args[0],ast.Name) or nested.args[0].id!=loop.target.id:continue
            names=[x.arg for x in args.args]
            if len(names)!=2 or loop.iter.id not in names or nested.func.value.id not in names or loop.iter.id==nested.func.value.id or loop.target.id in names:continue
            if len(call.args)!=2 or call.keywords:continue
            actual=dict(zip(names,call.args));lst=actual[loop.iter.id];parent=a.router_for(s,actual[nested.func.value.id])
            if not isinstance(lst,(ast.List,ast.Tuple)) or len(lst.elts)>32 or not parent or s is not a.routers[parent][1]:continue
            children=[a.router_for(s,x) for x in lst.elts]
            if any(c is None for c in children) or len(set(children))!=len(children):continue
            for child in children:mount(parent,child,s,call,partial('','SOURCE_LITERAL_OR_CONSTANT'),forwarded_by=span(owner.file.path,nested))
    for handler,(s,n) in a.functions.items():
        if handler not in base or len(s.bindings[n.name])!=1:continue
        for d in n.decorator_list:
            if not isinstance(d,ast.Call) or not isinstance(d.func,ast.Attribute) or d.func.attr not in MODEL['registration_methods'] or b.mutated(s,d.func):continue
            router=a.router_for(s,d.func.value)
            if router not in router_profiles:continue
            if a.routers[router][0]['source_set']=='TEST' and s.file.source_set=='PRODUCTION':continue
            if 'methods' in call_keywords(d) or None in call_keywords(d) or len(call_keywords(d))!=len(d.keywords):continue
            expr=call_argument(d,'path');p=paths.path(s,expr) if expr is not None else partial()
            qualifiers=['registration_not_dispatch']+(['decorator_wrapped'] if len(n.decorator_list)>1 else [])
            route_id=ident('route-declaration',pid,router,handler,d.func.attr.upper(),s.file.path,d.lineno,d.col_offset)
            # Cross-file registration can depend on import order. Keep candidate even if path is known.
            o=add('REGISTRATION',s,d,route_id=route_id,router_id=router,handler_id=handler,method=d.func.attr.upper(),local_path=p,qualifiers=qualifiers,handler_span=span(s.file.path,n));routes.append(o)
    # Preserve all declarations; composition is a separate profile, with bounded cycle handling.
    profiles=defaultdict(list);queue=deque((r,r,(),(),partial('','SOURCE_LITERAL_OR_CONSTANT')) for r,(rec,_,_) in a.routers.items() if r in router_profiles and rec['router_type']=='application');work=0
    while queue:
        app,r,chain,anc,p=queue.popleft();work+=1
        if work>4000:raise ValueError('route composition budget')
        p=combine([p,router_profiles[r]])
        for o in routes:
            if o['router_id']!=r:continue
            # A route in the same module must precede its mount; cross-file ordering stays conditional.
            if chain and o['site']['file']==chain[-1]['site']['file'] and o['handler_span']['end_line']>=chain[-1]['site']['line']:continue
            full=combine([p,o['local_path']]);v=full['value']
            if not v or literal_path(ast.Constant(value=v)) is None:full=partial(anchors=full['provenance'])
            profiles[o['route_id']].append(dict(app_id=app,mount_observation_ids=[x['obs_id'] for x in chain],full_path=full))
        for m in mounts[r]:
            child=m['child_id']
            if child==r or child in anc or len(chain)>=8:continue
            if chain and m['site']['file']==chain[-1]['site']['file'] and m['site']['line']>=chain[-1]['site']['line']:continue
            queue.append((app,child,(*chain,m),(*anc,r),combine([p,m['prefix']])))
    return {'observations':observations,'profiles':dict(profiles),'counts':{'routers':len(router_profiles),'route_declarations':len(routes),'mounts':sum(map(len,mounts.values())),'withheld_baseline_binding_observations':len(a.withheld)},'withheld':a.withheld,'runtime_verified':False}
