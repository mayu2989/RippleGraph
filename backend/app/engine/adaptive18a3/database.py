"""Bounded sessionmaker and legacy ORM Query lineage; no target code execution."""
import ast
from app.engine.semantic import python_database as db
from app.engine.adaptive18a2.framework import SharedDBBindings
from app.engine.contracts import ident
from app.engine.semantic.audit import digest

FACTORIES={'sqlalchemy.orm.sessionmaker','sqlalchemy.orm.session.sessionmaker'}
SESSION='sqlalchemy.orm.Session'
TERMINALS={'all':'READ','first':'READ','one':'READ','one_or_none':'READ','count':'READ','scalar':'READ','update':'UPDATE','delete':'DELETE'}
MODIFIERS={'filter','filter_by','where','limit','offset','order_by','distinct'}

class FactoryAnalysis(db.DatabaseAnalysis):
    def __init__(self,report,worker):
        super().__init__(report,worker)
        self.bindings=SharedDBBindings(report,worker,worker.aliases)
        self.classes={k:v for k,v in self.classes.items() if v[0].file.source_set=='PRODUCTION'}

    def factory_context(self,scope,receiver,enclosing):
        if not isinstance(receiver,ast.Name):return None
        entries=scope.bindings.get(receiver.id,[])
        if len(entries)!=1:return None
        for item in enclosing:
            c=item.context_expr
            if item.optional_vars is not entries[0][1] or not isinstance(c,ast.Call):continue
            if c.args or c.keywords:continue
            expr=c.func
            if isinstance(expr,ast.Attribute) and expr.attr=='begin':expr=expr.value
            if not isinstance(expr,(ast.Name,ast.Attribute)) or self.bindings.mutated(scope,c.func):continue
            entry=self.bindings.entry(scope,expr)
            if not entry:continue
            owner,kind,binding,value=entry
            if owner.file.module_id!=scope.file.module_id or owner.file.source_set!='PRODUCTION' or not isinstance(owner.node,ast.Module) or kind!='assign' or not isinstance(value,ast.Call):continue
            if binding not in owner.node.body and not any(isinstance(n,(ast.Assign,ast.AnnAssign)) and n.value is value for n in owner.node.body):continue
            if self.bindings.imported_name(owner,value.func) not in FACTORIES:continue
            if any(isinstance(a,ast.Starred) for a in value.args) or any(k.arg in {None,'class_'} for k in value.keywords):continue
            # No assumed custom Session subclass, factory argument expansion or known factory mutation.
            if len(value.args)>1:continue
            name=next((n for n,rows in owner.bindings.items() if len(rows)==1 and rows[0][2] is value),None)
            if not name:continue
            if any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='configure' and isinstance(n.func.value,ast.Name) and n.func.value.id==name for n in ast.walk(owner.node)):continue
            return {'factory':db.evidence(owner,value),'context':db.evidence(scope,c),'factory_import':self.bindings.imported_name(owner,value.func),'binding':'SOURCE_SUPPORTED_SESSIONMAKER'}
        return None

    def query_chain(self,scope,node,enclosing):
        if not isinstance(node.func,ast.Attribute) or node.func.attr not in TERMINALS:return None
        terminal=node.func.attr;chain=node.func.value;steps=[]
        # Restrict to one known mapped model. Never guess a join or dynamic query target.
        if any(isinstance(a,ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):return None
        for _ in range(db.MAX_DEPTH):
            if not isinstance(chain,ast.Call) or not isinstance(chain.func,ast.Attribute):return None
            if any(isinstance(a,ast.Starred) for a in chain.args) or any(k.arg is None for k in chain.keywords):return None
            method=chain.func.attr
            if method=='query':
                if len(chain.args)!=1 or chain.keywords:return None
                receiver=chain.func.value
                if not isinstance(receiver,ast.Name):return None
                proof=self.factory_context(scope,receiver,enclosing)
                session=self.bindings.session_type(scope,receiver) or self.context_session(scope,receiver,enclosing) or (SESSION if proof else None)
                if session not in {'sqlalchemy.orm.Session','sqlalchemy.orm.session.Session'} or self.bindings.mutated(scope,chain.func):return None
                model=self.model_reference(scope,chain.args[0])
                if not model:return None
                # Other model mentions in filters are not treated as proven joins.
                mentions={}
                for step in [node,*steps]:
                    for arg in [*step.args,*(kw.value for kw in step.keywords)]:self.query_models(scope,arg,mentions,0)
                if set(mentions)-{model}:return None
                return model,session,proof,chain,steps
            if method not in MODIFIERS:return None
            steps.append(chain);chain=chain.func.value
        return None

    def operations_for_function(self,scope,function):
        if scope.blocked:return
        contexts={};parents={}
        for node,parent in db.body_nodes(function):
            parents[node]=parent;enclosing=contexts.get(parent,())
            if isinstance(parent,(ast.With,ast.AsyncWith)) and node not in parent.items:enclosing=(*enclosing,*parent.items) if isinstance(parent,ast.With) else enclosing
            contexts[node]=enclosing
            if not isinstance(node,ast.Call) or not isinstance(node.func,ast.Attribute):continue
            method=node.func.attr;receiver=node.func.value
            if len(self.operations)>=db.MAX_OPERATIONS:self.truncated=True;return
            if method in db.SESSION_METHODS and not self.bindings.mutated(scope,node.func):
                proof=self.factory_context(scope,receiver,enclosing)
                session=self.bindings.session_type(scope,receiver) or self.context_session(scope,receiver,enclosing) or (SESSION if proof else None)
                if session:
                    before=len(self.operations);self.session_operation(scope,node,session,parents,isinstance(parent,ast.Await))
                    if proof:
                        for op in self.operations[before:]:op['session_lineage']=proof
            result=self.query_chain(scope,node,enclosing)
            if result is None:continue
            model,session,proof,query,steps=result;sid=scope.symbol.id;ev=db.evidence(scope,node)
            opid=ident('python-orm-operation',self.project_id,sid,node.lineno,node.col_offset)
            kind=TERMINALS[method]
            self.operations.append(dict(id=opid,operation=kind,status='CANDIDATE',subject_id=sid,method='query.'+method,session_type=session,observed_await=False,table_ids=[self.tables[model]['id']],query_id=None,complete=False,runtime_verified=False,evidence=ev,session_lineage=proof,query_evidence=db.evidence(scope,query),query_steps=[x.func.attr for x in reversed(steps)]))
            self.edge(sid,opid,'HAS_DATABASE_OPERATION','CANDIDATE',ev)
            self.edge(opid,self.tables[model]['id'],'POSSIBLY_READS_FROM' if kind=='READ' else 'POSSIBLY_WRITES_TO','CANDIDATE',ev,model_evidence=db.evidence(scope,query.args[0]))

    def run(self):
        r=super().run();r['version']='18A3-session-lineage';r['limitations'].append('18A3: simple module-bound SQLAlchemy sessionmaker contexts and single-model terminal Query chains; no runtime session binding, arbitrary joins, custom session classes, transaction completion or complete table access claims.');r['digest']=digest({k:v for k,v in r.items() if k!='digest'});return r
