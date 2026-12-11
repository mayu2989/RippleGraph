"""Root-aware FastAPI bindings and bounded literal subapplication composition.
Reuses frozen router/DI contracts. Mount evidence describes source, not deployment.
"""
import ast
from collections import deque
from app.engine.contracts import ident
from app.engine.semantic import fastapi_dependencies as fa
from app.engine.semantic.python_database import DatabaseAnalysis, SourceBindings
from app.engine.semantic.audit import digest

class SharedBindings(fa.ArchitectureBindings):
    def __init__(self,report,worker,aliases):
        super().__init__(report,worker)
        self.local_packages.update((mid,name.split('.')[0]) for mid,rows in aliases.items() for name in rows)
        self.scopes={p:s for p,s in self.scopes.items() if s.file.source_set=='PRODUCTION'}

class SharedDBBindings(SourceBindings):
    def __init__(self,report,worker,aliases):
        super().__init__(report,worker)
        self.local_packages.update((mid,name.split('.')[0]) for mid,rows in aliases.items() for name in rows)
        self.scopes={p:s for p,s in self.scopes.items() if s.file.source_set=='PRODUCTION'}

class SharedArchitecture(fa.Architecture):
    def __init__(self,report,bindings,coverage):
        super().__init__(report,bindings,coverage,())
        self.mounted=set();self.unsafe=set()

    def discover_mounts(self):
        # Preserve the frozen include-router implementation; separately handle
        # literal, direct same-module application mounts. Unknown mounts are withheld.
        for scope in self.bindings.scopes.values():
            direct={id(n.value) for n in scope.node.body if isinstance(n,ast.Expr)}
            for call in ast.walk(scope.node):
                if not isinstance(call,ast.Call) or not isinstance(call.func,ast.Attribute) or call.func.attr not in {'include_router','mount','add_api_route'}:continue
                owner=self.router_for(scope,call.func.value)
                if owner is None:continue
                loc=fa.architecture_evidence(scope,call)
                if call.func.attr=='mount':
                    kw=fa.call_keywords(call); args=call.args
                    path=args[0] if args else kw.get('path');child_expr=args[1] if len(args)>1 else kw.get('app')
                    child=self.router_for(scope,child_expr) if child_expr is not None else None
                    if child and self.routers[child][0]['router_type']=='application':self.mounted.add(child)
                    prefix=fa.literal_path(path,prefix=True)
                    valid=(id(call) in direct and scope is self.routers[owner][1] and not self.bindings.mutated(scope,call.func)
                           and self.routers[owner][0]['router_type']=='application' and child is not None
                           and self.routers[child][0]['router_type']=='application' and self.routers[child][0]['module_id']==self.routers[owner][0]['module_id']
                           and self.routers[child][1] is scope and prefix not in {None,''} and len(args)<=2
                           and set(kw)<= {'path','app','name'} and not (args and 'path' in kw) and not (len(args)>1 and 'app' in kw)
                           and self.routers[child][0]['evidence']['line']<loc['line'])
                    if not valid or not self.has_capacity():
                        if child:self.unsafe.add(child)
                        self.withhold('subapplication_mount_unresolved',loc,owner);continue
                    edge=dict(id=ident('fastapi-subapp-mount',owner,child,loc['file'],loc['line'],loc['column']),source=owner,target=child,kind='MOUNTS_APPLICATION',status='CANDIDATE',prefix=prefix,prefix_status='LITERAL',evidence=loc)
                    self.relationships.append(edge);self.mounts[owner].append((edge,scope,None));continue
                if id(call) not in direct or self.bindings.mutated(scope,call.func):self.withhold('include_or_registration_not_direct',loc,owner)
                elif scope is not self.routers[owner][1]:self.withhold('cross_file_router_mutation_unsupported',loc,owner)
                elif call.func.attr=='include_router':self.register_mount(owner,scope,call)
                else:self.withhold('imperative_route_unsupported',loc,owner)

    def compose(self):
        roots=[rid for rid,(r,_,__) in self.routers.items() if r['router_type']=='application' and rid not in self.mounted and rid not in self.unsafe]
        queue=deque((app,app,'',None,(),(),(),()) for app in roots);published=set();visits=0
        while queue and not self.truncated:
            app,owner,prefix,cutoff,chain,ancestors,declarations,inherited=queue.popleft();visits+=1
            if visits>fa.MAX_OBSERVATIONS:self.truncated=True;break
            if owner in self.unsafe:continue
            record,scope,deps=self.routers[owner]
            if record['prefix'] is None:continue
            prefix+=record['prefix'];declarations=(*declarations,record['evidence'])
            inherited=(*inherited,('application' if record['router_type']=='application' else 'router',scope,deps))
            for route in self.routes[owner]:
                handler,path,methods,_dep,_scope,node,loc=route
                if cutoff is not None and node.end_lineno>=cutoff:self.withhold('route_declared_after_router_include',loc,handler);continue
                if not prefix+path or len(prefix+path)>512:self.withhold('composed_path_unsupported',loc,handler);continue
                for method in methods:
                    if self.publish_endpoint(app,owner,prefix+path,method,route,chain,declarations,inherited):published.add(handler)
            for mount,mount_scope,include_deps in self.mounts[owner]:
                target=mount['target']
                if cutoff is not None and mount['evidence']['line']>=cutoff:self.withhold('nested_include_after_router_include',mount['evidence'],owner);continue
                if target==owner or target in ancestors or len(chain)>=fa.MAX_MOUNT_DEPTH:self.withhold('router_include_cycle_or_depth_limit',mount['evidence'],owner);continue
                if mount['prefix'] is None:continue
                sub=mount['kind']=='MOUNTS_APPLICATION'
                # ASGI mount delegates to a live application rather than copying
                # its routes; parent application DI does not apply to child.
                next_cutoff=None if sub else mount['evidence']['line'] if self.routers[target][1] is mount_scope else None
                next_inherited=() if sub else (*inherited,('include',mount_scope,include_deps))
                queue.append((app,target,prefix+mount['prefix'],next_cutoff,(*chain,mount),(*ancestors,owner),declarations,next_inherited))
            if len(queue)>fa.MAX_OBSERVATIONS:self.truncated=True
        for routes in self.routes.values():
            for handler,_path,_methods,_dep,_scope,_node,loc in routes:
                if handler not in published:self.withhold('no_supported_application_mount',loc,handler)


def extract(report,worker,aliases):
    coverage=fa.validate_input(report,worker)
    arch=SharedArchitecture(report,SharedBindings(report,worker,aliases),coverage).extract()
    arch['limitations'].append('18A2: literal direct same-file FastAPI subapplication mounts are composed as candidates; arbitrary ASGI apps, runtime registration, mount shadowing and deployment remain unverified.')
    arch['version']='18A2-fastapi-shared';arch['digest']=digest({k:v for k,v in arch.items() if k!='digest'})
    db=DatabaseAnalysis(report,worker);db.bindings=SharedDBBindings(report,worker,aliases)
    # DB model inventory constructed by frozen adapter may include tests; keep
    # only production classes, and withhold cross-source relationships later.
    db.classes={k:v for k,v in db.classes.items() if v[0].file.source_set=='PRODUCTION'}
    return arch,db.run()
