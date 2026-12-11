"""4E.2: bounded PostgreSQL-style source SQL, never execute migrations or queries.
Catalogs describe a hypothetical empty-schema replay, not deployed database identities.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
from pathlib import PurePosixPath
import re
from ..contracts import ContractError, ident
from ..inventory import snapshot
from .audit import digest
from .query_dependencies import Parser, Unsupported, ID

TOKEN=re.compile(r"\s+|--[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*\*/|'(?:''|[^'])*'|:[A-Za-z_]\w*|\?[1-9]\d*|\?|\d+(?:\.\d+)?|[A-Za-z_]\w*|<=|>=|<>|!=|[.,();=<>+*/-]",re.ASCII)
EXTRA=set('CREATE TABLE ALTER ADD DROP COLUMN CONSTRAINT PRIMARY KEY FOREIGN REFERENCES UNIQUE CHECK DEFAULT RESTRICT CASCADE RENAME TO INSERT INTO VALUES RETURNING LIMIT OFFSET CROSS USING NATURAL FULL RIGHT INDEX TRIGGER SCHEMA IF EXISTS MATCH DEFERRABLE INITIALLY ACTION NO SERIAL GENERATED IDENTITY COLLATE WITH UNION EXCEPT INTERSECT'.split())
from .query_dependencies import RESERVED
RESERVED_SQL=RESERVED|EXTRA

def lex(text):
    if not isinstance(text,str) or len(text)>262144:raise Unsupported('sql_size_limit')
    if '\\' in text:raise Unsupported('unsupported_sql_backslash')
    out=[];p=0
    while p<len(text):
        if text.startswith(('/*','--'),p):
            if text.startswith('/*',p):
                end=text.find('*/',p+2)
                if end<0 or '/*' in text[p+2:end]:raise Unsupported('unsupported_sql_comment')
                p=end+2
            else:
                end=text.find('\n',p);p=len(text) if end<0 else end
            continue
        m=TOKEN.match(text,p)
        if not m:raise Unsupported('unsupported_sql_token')
        t=m[0];start=p;p=m.end()
        if not t.isspace():out.append((t,start,p))
        if len(out)>20000:raise Unsupported('sql_token_limit')
    return out

class SQL(Parser):
    def __init__(self,ts):self.ts=ts;self.i=0;self.depth=0
    def identifier(self):
        t=self.peek()
        if not ID.fullmatch(t) or t.upper() in RESERVED_SQL:raise Unsupported('expected_sql_identifier')
        self.i+=1;return t.lower()
    def name(self):
        p=self.path()
        if len(p)>2:raise Unsupported('unsupported_qualified_name')
        return '.'.join(p)
    def alias(self,required=False):
        if self.accept('AS'):return self.identifier()
        if ID.fullmatch(self.peek()) and self.peek().upper() not in RESERVED_SQL:return self.identifier()
        if required:raise Unsupported('missing_alias')
    def names(self):
        self.need('(');out=[self.identifier()]
        while self.accept(','):out.append(self.identifier())
        self.need(')')
        if len(set(out))!=len(out):raise Unsupported('duplicate_columns')
        return out
    def atom(self):
        if self.peek()=='?':self.i+=1;return []
        if self.peek().upper()=='COUNT' and self.ts[self.i:self.i+4][1:]==['(','*',')']:
            self.i+=4;return []
        return super().atom()
    def literal(self):
        self.accept('-')
        t=self.peek()
        if not t or not (t.startswith("'") or t[0].isdigit() or t.upper() in {'NULL','TRUE','FALSE'}):raise Unsupported('unsupported_default')
        self.i+=1
    def dtype(self):
        t=self.peek().upper();allowed={'BIGINT','INTEGER','INT','SMALLINT','BOOLEAN','TEXT','UUID','VARCHAR','CHAR','NUMERIC','DECIMAL','DATE','TIMESTAMP','TIMESTAMPTZ','REAL','BIGSERIAL','SERIAL','BYTEA'}
        if t not in allowed:raise Unsupported('unsupported_column_type')
        self.i+=1;params=[]
        if self.accept('('):
            while True:
                if not self.peek().isdigit():raise Unsupported('unsupported_type_modifier')
                params.append(int(self.peek()));self.i+=1
                if not self.accept(','):break
            self.need(')')
            if t not in {'VARCHAR','CHAR','NUMERIC','DECIMAL','TIMESTAMP','TIMESTAMPTZ'} or len(params)>2:raise Unsupported('unsupported_type_modifier')
        return t+('('+','.join(map(str,params))+')' if params else '')
    def fk(self,cols,name=None):
        self.need('REFERENCES');target=self.name();remote=self.names();actions={}
        while self.accept('ON'):
            event=self.peek().upper()
            if event not in {'DELETE','UPDATE'} or event in actions:raise Unsupported('unsupported_fk_action')
            self.i+=1
            if self.accept('SET'):self.need('NULL');a='SET NULL'
            elif self.accept('NO'):self.need('ACTION');a='NO ACTION'
            elif self.accept('CASCADE'):a='CASCADE'
            elif self.accept('RESTRICT'):a='RESTRICT'
            else:raise Unsupported('unsupported_fk_action')
            actions[event]=a
        return dict(kind='FOREIGN_KEY',name=name,columns=cols,target=target,target_columns=remote,actions=actions)
    def constraint(self):
        n=self.identifier() if self.accept('CONSTRAINT') else None
        if self.accept('PRIMARY'):self.need('KEY');return dict(kind='PRIMARY_KEY',name=n,columns=self.names())
        if self.accept('UNIQUE'):return dict(kind='UNIQUE',name=n,columns=self.names())
        self.need('FOREIGN');self.need('KEY');return self.fk(self.names(),n)
    def col(self):
        name=self.identifier();c=dict(name=name,type=self.dtype(),nullable=True,has_default=False);cs=[];seen=set()
        while self.peek() and self.peek() not in {',',')'}:
            k=self.peek().upper()
            if k in seen or (k in {'NOT','NULL'} and seen & {'NOT','NULL'}):raise Unsupported('duplicate_column_attribute')
            seen.add(k)
            if self.accept('NOT'):self.need('NULL');c['nullable']=False
            elif self.accept('NULL'):c['nullable']=True
            elif self.accept('DEFAULT'):self.literal();c['has_default']=True
            elif self.accept('PRIMARY'):self.need('KEY');cs.append(dict(kind='PRIMARY_KEY',name=None,columns=[name]))
            elif self.accept('UNIQUE'):cs.append(dict(kind='UNIQUE',name=None,columns=[name]))
            elif k=='REFERENCES':cs.append(self.fk([name]))
            else:raise Unsupported('unsupported_column_attribute')
        return c,cs
    def ddl(self):
        if self.accept('CREATE'):
            self.need('TABLE');name=self.name();self.need('(');cols=[];cons=[]
            while True:
                if self.peek().upper() in {'CONSTRAINT','PRIMARY','FOREIGN','UNIQUE'}:cons.append(self.constraint())
                else:c,cs=self.col();cols.append(c);cons.extend(cs)
                if not self.accept(','):break
            self.need(')');out=('CREATE_TABLE',name,cols,cons)
        elif self.accept('ALTER'):
            self.need('TABLE');name=self.name()
            if self.accept('ADD'):
                if self.peek().upper() in {'CONSTRAINT','PRIMARY','FOREIGN','UNIQUE'}:out=('ADD_CONSTRAINT',name,self.constraint())
                else:self.accept('COLUMN');c,cs=self.col();out=('ADD_COLUMN',name,c,cs)
            elif self.accept('RENAME'):
                if self.accept('COLUMN'):old=self.identifier();self.need('TO');out=('RENAME_COLUMN',name,old,self.identifier())
                else:self.need('TO');out=('RENAME_TABLE',name,self.identifier())
            elif self.accept('ALTER'):
                self.accept('COLUMN');col=self.identifier()
                if self.accept('TYPE'):out=('ALTER_COLUMN_TYPE',name,col,self.dtype())
                elif self.accept('SET'):self.need('NOT');self.need('NULL');out=('SET_NOT_NULL',name,col)
                elif self.accept('DROP'):self.need('NOT');self.need('NULL');out=('DROP_NOT_NULL',name,col)
                else:raise Unsupported('unsupported_alter_column')
            elif self.accept('DROP'):
                if self.accept('CONSTRAINT'):out=('DROP_CONSTRAINT',name,self.identifier())
                else:self.need('COLUMN');out=('DROP_COLUMN',name,self.identifier())
                self.accept('RESTRICT')
            else:raise Unsupported('unsupported_alter')
        elif self.accept('DROP'):self.need('TABLE');out=('DROP_TABLE',self.name());self.accept('RESTRICT')
        else:raise Unsupported('unsupported_ddl_statement')
        if self.peek():raise Unsupported('unsupported_ddl_tail')
        return out
    def query(self):
        roles=[];sources=[]
        def source():
            name=self.name();alias=self.alias() or name.split('.')[-1];sources.append((name,alias))
        def expressions(role):
            roles.extend((role,p) for p in self.expr())
            while self.accept(','):roles.extend((role,p) for p in self.expr())
        if self.accept('SELECT'):
            verb='READ';self.accept('DISTINCT')
            if self.accept('*'):roles.append(('PROJECTION_ALL',('*',)))
            else:expressions('PROJECTION')
            self.need('FROM');source()
            while self.peek().upper() in {'JOIN','INNER','LEFT'}:
                if self.accept('LEFT'):self.accept('OUTER')
                else:self.accept('INNER')
                self.need('JOIN');source();self.need('ON');paths=self.expr()
                if not paths or any(len(p)!=2 or p[0] not in {a for _,a in sources} for p in paths):raise Unsupported('unsupported_or_forward_join_reference')
                roles.extend(('JOIN',p) for p in paths)
        elif self.accept('UPDATE'):
            verb='UPDATE';source();self.need('SET')
            while True:
                roles.append(('WRITE',self.path()));self.need('=');roles.extend(('ASSIGNMENT_READ',p) for p in self.expr())
                if not self.accept(','):break
        elif self.accept('DELETE'):verb='DELETE';self.need('FROM');source()
        elif self.accept('INSERT'):
            verb='INSERT';self.need('INTO');name=self.name();sources.append((name,name.split('.')[-1]));cols=self.names();roles.extend(('WRITE',(c,)) for c in cols);self.need('VALUES');self.need('(');n=0
            while True:
                if self.expr():raise Unsupported('insert_column_expression')
                n+=1
                if not self.accept(','):break
            self.need(')')
            if n!=len(cols):raise Unsupported('insert_arity')
        else:raise Unsupported('unsupported_sql_verb')
        if verb!='INSERT' and self.accept('WHERE'):roles.extend(('FILTER',p) for p in self.expr())
        if verb=='READ' and self.accept('GROUP'):
            self.need('BY');expressions('GROUP')
            if self.accept('HAVING'):roles.extend(('HAVING',p) for p in self.expr())
        if verb=='READ' and self.accept('ORDER'):
            self.need('BY')
            while True:
                roles.extend(('ORDER',p) for p in self.expr());self.accept('ASC') or self.accept('DESC')
                if not self.accept(','):break
        if self.peek():raise Unsupported('unsupported_sql_tail')
        return verb,sources,roles


def apply(catalog,ast,project,scope,event,evidence):
    """Mutate only a disposable catalog. IDs retain rename identity; no SQL is run."""
    kind,name,*args=ast;tables=catalog
    def bad(reason):raise Unsupported(reason)
    def col(t,n):
        if n not in t['columns']:bad('missing_column')
        return t['columns'][n]
    def addcol(t,c):
        if c['name'] in t['columns']:bad('duplicate_column')
        t['columns'][c['name']]=dict(c,id=ident('sql-column',project,event,t['id'],c['name']),evidence=evidence,source_event_id=event)
    def cons(t,c):
        ids=[col(t,n)['id'] for n in c['columns']];key=c['kind'];n=c['name']
        if n and any(x['name']==n for x in t['constraints']):bad('duplicate_constraint')
        if key=='PRIMARY_KEY' and any(x['kind']==key for x in t['constraints']):bad('multiple_primary_keys')
        dst=None;remote=[]
        if key=='FOREIGN_KEY':
            target=tables.get(c['target'])
            if target is None:bad('missing_referenced_table')
            remote=[col(target,n)['id'] for n in c['target_columns']];dst=target['id']
            if len(ids)!=len(remote) or not any(x['kind'] in {'PRIMARY_KEY','UNIQUE'} and x['column_ids']==remote for x in target['constraints']):bad('unverified_referenced_key')
        if key=='PRIMARY_KEY':
            for v in c['columns']:col(t,v)['nullable']=False
        cid=ident('sql-constraint',project,event,t['id'],key,n,','.join(ids))
        if any(x['id']==cid for x in t['constraints']):bad('duplicate_constraint_identity')
        t['constraints'].append(dict(id=cid,kind=key,name=n,column_ids=ids,target_table_id=dst,target_column_ids=remote,actions=c.get('actions',{}),evidence=evidence,source_event_id=event))
    def referenced(ids):return any(set(ids)&set(c['target_column_ids']) for t in tables.values() for c in t['constraints'])
    if kind=='CREATE_TABLE':
        if name in tables or not args[0]:bad('duplicate_or_empty_table')
        t=dict(id=ident('sql-table',project,scope,event,name),name=name,columns={},constraints=[],evidence=evidence,source_event_id=event);tables[name]=t
        for c in args[0]:addcol(t,c)
        for c in sorted(args[1],key=lambda c:c['kind']=='FOREIGN_KEY'):cons(t,c)
        return t['id']
    if name not in tables:bad('missing_table')
    t=tables[name]
    if kind=='ADD_COLUMN':addcol(t,args[0]);[cons(t,c) for c in args[1]]
    elif kind=='ADD_CONSTRAINT':cons(t,args[0])
    elif kind=='RENAME_COLUMN':
        old,new=args;c=col(t,old)
        if new in t['columns']:bad('duplicate_column')
        del t['columns'][old];c['name']=new;t['columns'][new]=c
    elif kind=='RENAME_TABLE':
        new=(name.rsplit('.',1)[0]+'.' if '.' in name else '')+args[0]
        if new in tables:bad('duplicate_table')
        del tables[name];t['name']=new;tables[new]=t
    elif kind in {'ALTER_COLUMN_TYPE','SET_NOT_NULL','DROP_NOT_NULL'}:
        c=col(t,args[0]);cid=c['id']
        if kind=='ALTER_COLUMN_TYPE':
            if referenced([cid]) or any(x['kind']=='FOREIGN_KEY' and cid in x['column_ids'] for x in t['constraints']):bad('foreign_key_type_change_requires_explicit_constraint_migration')
            c['type']=args[1]
        elif kind=='SET_NOT_NULL':c['nullable']=False
        else:
            if any(x['kind']=='PRIMARY_KEY' and cid in x['column_ids'] for x in t['constraints']):bad('primary_key_not_null')
            c['nullable']=True
    elif kind=='DROP_COLUMN':
        cid=col(t,args[0])['id']
        if referenced([cid]) or any(cid in c['column_ids'] for c in t['constraints']):bad('dependent_constraint')
        del t['columns'][args[0]]
    elif kind=='DROP_CONSTRAINT':
        matches=[c for c in t['constraints'] if c['name']==args[0]]
        if len(matches)!=1:bad('missing_named_constraint')
        c=matches[0]
        if c['kind'] in {'PRIMARY_KEY','UNIQUE'} and referenced(c['column_ids']):bad('dependent_foreign_key')
        t['constraints'].remove(c)
    elif kind=='DROP_TABLE':
        if any(c['target_table_id']==t['id'] for other in tables.values() if other is not t for c in other['constraints']):bad('dependent_foreign_key')
        del tables[name]
    return t['id']


def replay(report,root):
    groups=defaultdict(list);other=[];pid=report['project_id']
    for f in report['files']:
        if not f['path'].lower().endswith('.sql'):continue
        p=PurePosixPath(f['path']);parts=p.parts
        indexes=[i for i in range(len(parts)-2) if parts[i:i+2]==('db','migration')]
        if f['source_set'] in {'TEST','EXAMPLE'} or not indexes:
            other.append(dict(file=f['path'],reason='test_or_nonconventional_migration_location'));continue
        i=indexes[0];groups[(f['module_id'],'/'.join(parts[:i+2]))].append(f)
    catalogs=[];events=[];files=[];edges=[]
    for (module,location),fs in sorted(groups.items()):
        scope=ident('sql-migration-scope',pid,module,location);catalog={};versions={};invalid=False;ordered=[]
        for f in sorted(fs,key=lambda f:f['path']):
            m=re.fullmatch(r'V(\d{1,9}(?:[._]\d{1,9}){0,7})__[^/]+\.sql',PurePosixPath(f['path']).name)
            if not m:
                files.append(dict(file=f['path'],scope_id=scope,status='WITHHELD',reason='unsupported_migration_filename',version=None));invalid=True;continue
            v=list(map(int,re.split('[._]',m[1])))
            while len(v)>1 and v[-1]==0:v.pop()
            v=tuple(v);ordered.append((v,f['path'],f));versions[v]=versions.get(v,0)+1
        if any(n>1 for n in versions.values()):invalid=True
        if len(fs)>200 or sum(f['bytes'] for f in fs)>2*1024*1024:invalid=True
        blocked=invalid;event_count=0
        for v,_,f in sorted(ordered):
            row=dict(file=f['path'],scope_id=scope,version=list(v),status='BLOCKED' if blocked else 'REPLAYED',reason='ambiguous_order_or_prior_failure' if blocked else None,sha256=f['sha256'])
            files.append(row)
            if blocked:continue
            p=root/f['path']
            if p.is_symlink() or not p.resolve().is_relative_to(root.resolve()):raise ContractError('Unsafe SQL source')
            raw=p.read_bytes()
            if len(raw)!=f['bytes'] or sha256(raw).hexdigest()!=f['sha256']:raise ContractError('SQL snapshot changed')
            working=deepcopy(catalog);local=[]
            try:
                text=raw.decode('utf-8');ts=lex(text);chunks=[];chunk=[]
                for tok in ts:
                    if tok[0]==';':
                        if chunk:chunks.append(chunk);chunk=[]
                    else:chunk.append(tok)
                if chunk:chunks.append(chunk)
                if not chunks or len(chunks)>200 or event_count+len(chunks)>500:raise Unsupported('empty_or_excessive_migration')
                for i,chunk in enumerate(chunks):
                    start=chunk[0][1];end=chunk[-1][2];line=text.count('\n',0,start)+1;last=text.rfind('\n',0,start)
                    ev=dict(file=f['path'],line=line,column=len(text[last+1:start].encode('utf-8'))+1,end_line=text.count('\n',0,end)+1,method='bounded_sql_ddl')
                    eid=ident('sql-migration-event',pid,scope,f['path'],i);ast=SQL([t[0] for t in chunk]).ddl();before=deepcopy(working.get(ast[1]));tid=apply(working,ast,pid,scope,eid,ev)
                    after=next((t for t in working.values() if t['id']==tid),None)
                    def state(t,key):
                        if not t:return {}
                        rows=t[key].values() if key=='columns' else t[key]
                        return {x['id']:{k:v for k,v in x.items() if k!='evidence'} for x in rows}
                    def changes(key):
                        a,b=state(before,key),state(after,key)
                        return [dict(id=i,before=a.get(i),after=b.get(i)) for i in sorted(set(a)|set(b)) if a.get(i)!=b.get(i)]
                    local.append(dict(id=eid,before_table_name=before['name'] if before else None,after_table_name=after['name'] if after else None,column_changes=changes('columns'),constraint_changes=changes('constraints'),scope_id=scope,version=list(v),ordinal=i+1,kind=ast[0],table_id=tid,table_name=ast[1],change=ast[2:] if ast[0] in {'RENAME_TABLE','RENAME_COLUMN','DROP_COLUMN','DROP_CONSTRAINT','ALTER_COLUMN_TYPE','SET_NOT_NULL','DROP_NOT_NULL'} else None,evidence=ev,statement_digest=sha256(text[start:end].encode()).hexdigest(),status='DECLARED'))
                    if sum(len(t['columns'])+len(t['constraints'])+1 for t in working.values())>5000:raise Unsupported('catalog_size_limit')
                catalog=working;events.extend(local);event_count+=len(local)
            except (Unsupported,UnicodeError,RecursionError,ValueError) as exc:
                row.update(status='WITHHELD',reason=str(exc) if isinstance(exc,Unsupported) else 'unsupported_migration_encoding_or_structure');blocked=True
        tables=[]
        for t in sorted(catalog.values(),key=lambda t:t['id']):
            t['columns']=sorted(t['columns'].values(),key=lambda c:c['id']);t['constraints'].sort(key=lambda c:c['id']);tables.append(t)
            if not blocked:
                def edge(src,dst,kind,record):edges.append(dict(id=ident('sql-schema-edge',pid,src,dst,kind),source=src,target=dst,kind=kind,status='DECLARED',evidence=record['evidence'],support_fact_ids=[record['source_event_id']]))
                for c in t['columns']:edge(t['id'],c['id'],'DECLARED_SQL_COLUMN',c)
                for c in t['constraints']:
                    edge(t['id'],c['id'],'DECLARES_SQL_CONSTRAINT',c)
                    for cid in c['column_ids']:edge(c['id'],cid,'CONSTRAINS_SQL_COLUMN',c)
                    for cid in c['target_column_ids']:edge(c['id'],cid,'REFERENCES_SQL_KEY_COLUMN',c)
                    if c['target_table_id']:
                        edge(c['id'],c['target_table_id'],'REFERENCES_SQL_TABLE',c)
                        def fkedge(src,dst,kind):edges.append(dict(id=ident('sql-fk-edge',pid,c['id'],src,dst,kind),source=src,target=dst,kind=kind,status='DECLARED',constraint_id=c['id'],evidence=c['evidence'],support_fact_ids=[c['source_event_id']]))
                        fkedge(t['id'],c['target_table_id'],'SQL_TABLE_DEPENDS_ON')
                        for src,dst in zip(c['column_ids'],c['target_column_ids']):fkedge(src,dst,'SQL_DECLARED_FOREIGN_KEY')
        catalogs.append(dict(id=scope,module_id=module,location=location,status='INCOMPLETE' if blocked else 'REPLAYED_SUBSET',tables=tables,baseline='ASSUMED_EMPTY',physical_verified=False,database_identity=None))
    return catalogs,events,files,other,edges


def bind_query(verb,sources,roles,catalog):
    tables={t['name']:t for t in catalog['tables']};aliases={};out=[]
    for name,alias in sources:
        if alias in aliases:raise Unsupported('duplicate_sql_alias')
        if name not in tables:raise Unsupported('unresolved_sql_table')
        aliases[alias]=tables[name]
    for role,p in roles:
        if role=='PROJECTION_ALL':
            for t in aliases.values():
                for c in t['columns']:out.append(dict(role='PROJECTION',table_id=t['id'],column_id=c['id']))
            continue
        if len(p)==1:matches=[(t,c) for t in aliases.values() for c in t['columns'] if c['name']==p[0]]
        elif len(p)==2 and p[0] in aliases:matches=[(aliases[p[0]],c) for c in aliases[p[0]]['columns'] if c['name']==p[1]]
        else:raise Unsupported('unresolved_sql_qualifier')
        if len(matches)!=1:raise Unsupported('ambiguous_or_missing_sql_column')
        t,c=matches[0];out.append(dict(role=role,table_id=t['id'],column_id=c['id']))
    writes=[x['column_id'] for x in out if x['role']=='WRITE']
    if len(writes)!=len(set(writes)):raise Unsupported('duplicate_write_column')
    return sorted({(x['role'],x['table_id'],x['column_id']):x for x in out}.values(),key=lambda x:(x['role'],x['table_id'],x['column_id'])),sorted({t['id'] for t in aliases.values()})


def extract(report,observations,root):
    if report['semantic_audit']['status']!='PASS':raise ContractError('SQL analysis requires valid semantic facts')
    from .database_operations import QUERY,MODIFY
    catalogs,events,files,other,edges=replay(report,root);pid=report['project_id'];refs={r['id']:r for r in report['references']};sy={s['id']:s for s in report['symbols']};shapes={};anns=defaultdict(list);ar=defaultdict(list)
    for o in observations:
        if o['kind']=='JPA_QUERY_METHOD':shapes[o['subject']]=o
        elif o['kind']=='JPA_QUERY_ANNOTATION':anns[o['subject']].append(o)
    for r in refs.values():
        if r['kind']=='TYPE_USE' and r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL':ar[(r['caller_id'],r.get('target_qualified_name'))].append(r)
    queries=[]
    for op in report['database_operations']['operations']:
        ref=refs[op['reference_id']];targets=ref['target_ids']
        if len(targets)!=1:continue
        sid=targets[0];qs=[a for a in anns[sid] if a['annotation']==QUERY and a['values'].get('nativeQuery') is True]
        if not qs:continue
        q=qs[0];text=q['values'].get('value');support=set(op['support_fact_ids']);bound=False;row=dict(id=ident('native-sql-query',pid,op['id']),operation_id=op['id'],reference_id=op['reference_id'],declaration=op['declaration'],status='WITHHELD',reason=None,verb=None,table_names=[],table_ids=[],column_dependencies=[],scope_id=None,physical_sql_verified=False,complete_access_set=False,query_digest=None,call_evidence=op['evidence'],query_evidence=None)
        try:
            shape=shapes.get(sid,{})
            if ref['status']!='STATIC_RESOLVED' or not shape.get('complete') or not shape.get('abstract') or len(qs)!=1 or shape['annotation_count']!=len(anns[sid]):raise Unsupported('unverified_native_query_method')
            found={}
            for a in anns[sid]:
                matches=[r for r in ar[(sid,a['annotation'])] if r.get('dependency_artifact')==a['artifact']]
                if a['state']!='BOUND' or not a['artifact'] or len(matches)!=1 or a['annotation'] in found:raise Unsupported('unverified_native_query_annotation')
                found[a['annotation']]=a;support.add(matches[0]['id'])
                if a is q:row['query_evidence']=matches[0]['evidence']
            if set(found)-{QUERY,MODIFY} or set(q['values'])-{'value','nativeQuery'} or not isinstance(text,str) or any(x in text for x in ('#{','${','\\')):raise Unsupported('unsupported_native_query_attributes')
            bound=True
            if MODIFY in found and set(found[MODIFY]['values'])-{'clearAutomatically','flushAutomatically'}:raise Unsupported('unsupported_modifying_attributes')
            ts=[x[0] for x in lex(text)]
            if ts and ts[-1]==';':ts.pop()
            if len(ts)>2048:raise Unsupported('native_query_token_limit')
            verb,sources,roles=SQL(ts).query()
            if (verb!='READ')!=(MODIFY in found):raise Unsupported('native_query_modifying_mismatch')
            row.update(verb=verb,table_names=sorted({n for n,_ in sources}),query_digest=digest(text))
            scopes=[c for c in catalogs if c['module_id']==sy[sid]['module_id']]
            if len(scopes)!=1 or scopes[0]['status']!='REPLAYED_SUBSET':raise Unsupported('no_unique_complete_migration_scope')
            cat=scopes[0];paths,tids=bind_query(verb,sources,roles,cat)
            row.update(status='CATALOG_CANDIDATE',scope_id=cat['id'],table_ids=tids,column_dependencies=paths)
        except (Unsupported,RecursionError) as exc:row['reason']=str(exc) if isinstance(exc,Unsupported) else 'sql_expression_depth_limit'
        row['support_fact_ids']=sorted(support);queries.append(row)
        def edge(dst,kind):edges.append(dict(id=ident('native-sql-edge',pid,row['id'],dst,kind),source=row['id'],target=dst,kind=kind,status='CANDIDATE',evidence=row['query_evidence'],support_fact_ids=row['support_fact_ids']))
        if bound:
            edges.append(dict(id=ident('native-sql-edge',pid,op['id'],row['id'],'HAS_NATIVE_SQL_QUERY'),source=op['id'],target=row['id'],kind='HAS_NATIVE_SQL_QUERY',status='STATIC_RESOLVED',evidence=row['query_evidence'],support_fact_ids=row['support_fact_ids']))
        if row['status']=='CATALOG_CANDIDATE':
            for tid in row['table_ids']:edge(tid,'POSSIBLE_NATIVE_SQL_TABLE')
            for role,cid in sorted({('WRITE' if p['role']=='WRITE' else 'READ',p['column_id']) for p in row['column_dependencies']}):edge(cid,'POSSIBLE_NATIVE_SQL_'+role+'_COLUMN')
    if snapshot(root)[0]!=report['source_snapshot']:raise ContractError('Snapshot changed during SQL analysis')
    edges.sort(key=lambda e:e['id']);queries.sort(key=lambda q:q['id'])
    if len({e['id'] for e in edges})!=len(edges):raise ContractError('Duplicate SQL edge identity')
    result=dict(version='4.5.0-sql-migration-subset',source_snapshot=report['source_snapshot'],semantic_fact_digest=report['semantic_audit']['fact_digest'],operation_digest=report['database_operations']['digest'],catalogs=catalogs,migration_files=files,migration_events=events,other_sql_files=other,native_queries=queries,relationships=edges,counts=dict(migration_scopes=len(catalogs),migration_files=len(files),by_migration_status=dict(Counter(f['status'] for f in files)),migration_events=len(events),tables=sum(len(c['tables']) for c in catalogs if c['status']=='REPLAYED_SUBSET'),columns=sum(len(t['columns']) for c in catalogs if c['status']=='REPLAYED_SUBSET' for t in c['tables']),foreign_keys=sum(x['kind']=='FOREIGN_KEY' for c in catalogs if c['status']=='REPLAYED_SUBSET' for t in c['tables'] for x in t['constraints']),other_sql_files=len(other),native_queries=len(queries),by_native_status=dict(Counter(q['status'] for q in queries)),relationships=len(edges),by_relationship=dict(Counter(e['kind'] for e in edges))),limitations=['Conventional versioned db/migration SQL only; hypothetical empty baseline and numeric filename ordering, not verified Flyway configuration/history. Repeatable or ambiguous migrations block the scope. Unsupported DDL/DML blocks the file and subsequent replay; incomplete catalog is a prefix, not final state.','Unquoted PostgreSQL-style identifiers and limited scalar types, basic CREATE/ALTER/DROP, PK/UNIQUE/FK declarations; no actual database validation, type coercion checks, indexes, checks, functions, triggers, data migrations, quoted identifiers, search_path or schema creation.','Bound native @Query subset only at observed repository call sites. No SQL execution, raw literals, JPA-to-physical identity, database binding or full access set; SQL-to-catalog links are candidates. No independent migration scope merge or runtime schema assumption.','Derived query association metadata, advanced grammar, physical mapping, constraints, datasource identity, transaction and dirty checking remain Gate A work.'])
    result['digest']=digest(result);return result
