"""4E.1: bounded JPQL structural dependency extraction; no SQL execution claims.
The parser deliberately rejects entire unsupported queries rather than publish partial paths.
"""
from collections import Counter, defaultdict
import re
from ..contracts import ContractError, ident
from .audit import digest
from .database_operations import QUERY

TOKEN = re.compile(r"\s+|'(?:''|[^'])*'|:[A-Za-z_]\w*|\?[1-9]\d*|\d+(?:\.\d+)?|[A-Za-z_]\w*|<=|>=|<>|!=|[.,()=<>+*/-]", re.ASCII)
ID = re.compile(r'[A-Za-z_]\w*\Z', re.ASCII)
RESERVED = set('SELECT DISTINCT FROM UPDATE DELETE SET WHERE JOIN INNER LEFT OUTER RIGHT FULL FETCH ON AS ORDER BY GROUP HAVING ASC DESC AND OR NOT IS NULL TRUE FALSE LIKE IN BETWEEN EXISTS CASE WHEN THEN ELSE END NEW MEMBER OF TREAT KEY VALUE INDEX'.split())
FUNCTIONS={'COUNT':(1,1),'LOWER':(1,1),'UPPER':(1,1),'LENGTH':(1,1),'ABS':(1,1),'SUM':(1,1),'AVG':(1,1),'MIN':(1,1),'MAX':(1,1),'CONCAT':(2,16)}

class Unsupported(ValueError): pass
class CountPath(tuple): pass
class ScalarPath(tuple): pass

def tokens(q):
    if not isinstance(q,str) or len(q)>32768:raise Unsupported('query_size_or_type')
    out=[]; pos=0
    while pos<len(q):
        if q.startswith(('--','/*','*/'),pos):raise Unsupported('unsupported_query_comment')
        m=TOKEN.match(q,pos)
        if not m:raise Unsupported('unsupported_query_token')
        t=m[0];pos=m.end()
        if not t.isspace():out.append(t)
        if len(out)>2048:raise Unsupported('query_token_limit')
    return out

class Parser:
    def __init__(self,q):self.ts=tokens(q);self.i=0;self.depth=0
    def peek(self):return self.ts[self.i] if self.i<len(self.ts) else ''
    def accept(self,k):
        if self.peek() and self.peek().upper()==k:self.i+=1;return True
        return False
    def need(self,k):
        if not self.accept(k):raise Unsupported('unsupported_query_structure')
    def identifier(self):
        s=self.peek()
        if not ID.fullmatch(s) or s.upper() in RESERVED:raise Unsupported('expected_identifier')
        self.i+=1;return s
    def path(self):
        p=[self.identifier()]
        while self.accept('.'):p.append(self.identifier())
        if len(p)>8:raise Unsupported('property_path_limit')
        return tuple(p)
    def alias(self,required=True):
        if self.accept('AS'):return self.identifier()
        if ID.fullmatch(self.peek()) and self.peek().upper() not in RESERVED:return self.identifier()
        if required:raise Unsupported('missing_alias')
        return None
    def atom(self):
        if self.accept('('):
            x=self.expr();self.need(')');return x
        t=self.peek()
        if t and (t.startswith(("'",':','?')) or t[0].isdigit() or t.upper() in {'NULL','TRUE','FALSE'}):self.i+=1;return []
        p=self.path()
        if self.accept('('):
            f=p[0].upper()
            if len(p)!=1 or f not in FUNCTIONS:raise Unsupported('unsupported_function')
            if f=='COUNT':
                self.accept('DISTINCT'); cp=self.path();self.need(')');return [CountPath(cp)]
            args=[self.expr()]
            while self.accept(','):args.append(self.expr())
            self.need(')');lo,hi=FUNCTIONS[f]
            if not lo<=len(args)<=hi:raise Unsupported('function_arity')
            return [ScalarPath(x) for a in args for x in a]
        return [p]
    def expr(self,min_prec=0):
        self.depth+=1
        if self.depth>48:raise Unsupported('expression_depth_limit')
        try:
            if self.accept('NOT'):left=self.expr(3)
            elif self.accept('-') or self.accept('+'):left=self.expr(7)
            else:left=self.atom()
            prec={'OR':1,'AND':2,'=':3,'<>':3,'!=':3,'<':3,'>':3,'<=':3,'>=':3,'LIKE':3,'IS':3,'+':4,'-':4,'*':5,'/':5}
            while self.peek().upper() in prec and prec[self.peek().upper()]>=min_prec:
                op=self.peek().upper();self.i+=1
                if op=='IS':self.accept('NOT');self.need('NULL')
                else:left+=self.expr(prec[op]+1)
            return left
        finally:self.depth-=1
    def parse(self):
        roles=[];joins=[]
        if self.accept('SELECT'):
            verb='READ';self.accept('DISTINCT');roles.extend(('PROJECTION',p) for p in self.expr())
            while self.accept(','):roles.extend(('PROJECTION',p) for p in self.expr())
            self.need('FROM')
        elif self.accept('UPDATE'):verb='UPDATE'
        elif self.accept('DELETE'):verb='DELETE';self.need('FROM')
        else:raise Unsupported('unsupported_query_verb')
        root=self.path();alias=self.alias()
        if verb=='READ':
            while self.peek().upper() in {'JOIN','INNER','LEFT'}:
                kind='INNER'
                if self.accept('LEFT'):kind='LEFT';self.accept('OUTER')
                else:self.accept('INNER')
                self.need('JOIN');fetch=self.accept('FETCH');p=self.path();a=self.alias(False)
                if not fetch and not a:raise Unsupported('missing_join_alias')
                joins.append((kind,fetch,p,a))
        elif verb=='UPDATE':
            self.need('SET')
            while True:
                roles.append(('WRITE',self.path()));self.need('=');roles.extend(('ASSIGNMENT_READ',p) for p in self.expr())
                if not self.accept(','):break
        if self.accept('WHERE'):roles.extend(('FILTER',p) for p in self.expr())
        if verb=='READ' and self.accept('GROUP'):
            self.need('BY');roles.extend(('GROUP',p) for p in self.expr())
            while self.accept(','):roles.extend(('GROUP',p) for p in self.expr())
            if self.accept('HAVING'):roles.extend(('HAVING',p) for p in self.expr())
        if verb=='READ' and self.accept('ORDER'):
            self.need('BY')
            while True:
                roles.extend(('ORDER',p) for p in self.expr())
                if not self.accept('ASC'):self.accept('DESC')
                if not self.accept(','):break
        if self.peek():raise Unsupported('unsupported_query_tail')
        return verb,'.'.join(root),alias,joins,roles


def extract(report,observations):
    if report['semantic_audit']['status']!='PASS':raise ContractError('Query dependencies require valid semantic facts')
    db=report['database_operations']; schema=report['jpa_schema']; sy={s['id']:s for s in report['symbols']}; refs={r['id']:r for r in report['references']}
    tables={t['id']:t for t in schema['tables']}; entity={t['entity_id']:t for t in tables.values()}; cols={c['id']:c for c in schema['columns']}; fields=defaultdict(dict)
    for c in cols.values():fields[c['table_id']][sy[c['field_id']]['name']]=c
    ass={a['column_id']:a for a in schema['associations']}; by_association={a['id']:a for a in ass.values()}; anns=defaultdict(list)
    for a in observations:
        if a['kind']=='JPA_QUERY_ANNOTATION' and a['annotation']==QUERY:anns[a['subject']].append(a)
    items=[];edges=[]
    for op in db['operations']:
        oid=op['id']; paths=[];joins=[]; projections=[]; expressions=[]; reason=None;state='NO_EXPLICIT_QUERY';root=tables.get(op['root_table_id']); allsup=set(op['support_fact_ids']);query_evidence=None
        def add_path(role,path,aliases):
            t=aliases.get(path[0].lower()); chain=[]; traversed=[]
            if not t:raise Unsupported('unknown_alias')
            if not t['complete']:raise Unsupported('incomplete_entity_schema')
            if len(path)==1:
                if isinstance(path,ScalarPath) or (role!='PROJECTION' and not isinstance(path,CountPath)):raise Unsupported('unsupported_entity_valued_expression')
                expressions.append(dict(role=role,kind='COUNT_ENTITY' if isinstance(path,CountPath) else 'ENTITY_PROJECTION',alias=path[0],table_id=t['id']))
                projections.append(t['id']);allsup.update(t['support_fact_ids']);return t,chain,traversed
            for i,name in enumerate(path[1:]):
                c=fields[t['id']].get(name)
                if not c:raise Unsupported('unknown_property')
                chain.append(c['id']);allsup.update(c['support_fact_ids']);a=ass.get(c['id']);last=i==len(path)-2
                if a:
                    target=entity.get(a['target_entity_id']);fk=a.get('referenced_column_id')
                    if not target or not target['complete'] or fk not in cols:raise Unsupported('unresolved_association_key')
                    traversed.append(a['id']);allsup.update(a['support_fact_ids']);allsup.update(cols[fk]['support_fact_ids']);t=target
                    if last and role!='JOIN':raise Unsupported('unsupported_association_valued_expression')
                elif not last:raise Unsupported('non_association_navigation')
            if role=='WRITE' and (len(chain)!=1 or traversed or aliases[path[0].lower()]!=root):raise Unsupported('unsupported_write_target')
            if role=='JOIN' and (not traversed or chain[-1] not in ass):raise Unsupported('join_not_association')
            paths.append(dict(role=role,path='.'.join(path),column_ids=chain,association_ids=traversed,terminal_column_id=chain[-1],target_table_id=t['id']))
            return t,chain,traversed
        try:
            if op['basis']=='BOUND_JPQL_LEADING_INTENT':
                ref=refs[op['reference_id']];targets=ref['target_ids']
                if len(targets)!=1 or len(anns[targets[0]])!=1:raise Unsupported('missing_query_binding')
                a=anns[targets[0]][0];q=a['values'].get('value');matched=[refs[i] for i in sorted(allsup & refs.keys()) if refs[i]['caller_id']==targets[0] and refs[i].get('target_qualified_name')==QUERY and refs[i]['status']=='EXTERNAL' and refs[i].get('dependency_artifact')==a['artifact']]
                if a['state']!='BOUND' or not a['artifact'] or len(matched)!=1 or not isinstance(q,str) or digest(q)!=op['query_digest']:raise Unsupported('query_provenance_mismatch')
                if not root or not root['complete']:raise Unsupported('incomplete_root_schema')
                verb,name,alias,jps,roles=Parser(q).parse()
                if verb!=op['operation'] or name!=root['entity_name']:raise Unsupported('query_root_or_verb_mismatch')
                query_evidence=matched[0]['evidence'];aliases={alias.lower():root}
                for kind,fetch,p,al in jps:
                    t,chain,traversed=add_path('JOIN',p,aliases)
                    if al:
                        if al.lower() in aliases:raise Unsupported('duplicate_alias')
                        aliases[al.lower()]=t
                    joins.append(dict(kind=kind,fetch=fetch,path='.'.join(p),alias=al,target_table_id=t['id'],association_ids=traversed))
                for role,p in roles:add_path(role,p,aliases)
                state='PARSED_SUBSET'
            elif op['basis']=='DERIVED_PROPERTY_PATH_CANDIDATE':
                state='DERIVED_CANDIDATE'
                # New operation records retain ordered property chains, operators,
                # and traversed associations. No synthetic SQL or physical JOIN claim.
                for path in op.get('derived_property_paths',[]):
                    p=dict(path)
                    for cid in p['column_ids']:allsup.update(cols[cid]['support_fact_ids'])
                    for aid in p['association_ids']:allsup.update(by_association[aid]['support_fact_ids'])
                    paths.append(p)
                if not paths and op['derived_property_column_ids']:
                    # Read compatibility for older semantic report contracts.
                    for cid in op['derived_property_column_ids']:
                        c=cols[cid];allsup.update(c['support_fact_ids']);paths.append(dict(role='DERIVED_PROPERTY',path=None,column_ids=[cid],association_ids=[],terminal_column_id=cid,target_table_id=c['table_id']))
            elif op['operation']=='UNKNOWN':state='WITHHELD';reason=op['reason'] or 'upstream_unknown'
        except (Unsupported,RecursionError) as e:
            paths=[];joins=[];projections=[];expressions=[];state='WITHHELD';reason=str(e) if isinstance(e,Unsupported) else 'expression_depth_limit';allsup=set(op['support_fact_ids']);query_evidence=None
        # Candidate physical access only; logical paths are explicitly distinguished from SQL.
        paths=sorted({(p['role'],p['path'],tuple(p['column_ids']),p.get('operator')):p for p in paths}.values(),key=lambda p:(p['role'],p['path'] or '',p['column_ids'],p.get('operator') or ''))
        used=set();links=set()
        for p in paths:
            p['association_key_pairs']=[dict(association_id=aid,source_column_id=by_association[aid]['column_id'],target_column_id=by_association[aid]['referenced_column_id'],source_table_id=cols[by_association[aid]['column_id']]['table_id'],target_table_id=cols[by_association[aid]['referenced_column_id']]['table_id'],status='CANDIDATE') for aid in p['association_ids']]
            for cid in p['column_ids']:
                used.add(cols[cid]['table_id']);links.add((cid,'POSSIBLE_QUERY_WRITE_COLUMN' if p['role']=='WRITE' else 'POSSIBLE_QUERY_READ_COLUMN'))
            for aid in p['association_ids']:
                a=by_association[aid];fk=a['referenced_column_id'];used.add(cols[fk]['table_id']);links.add((fk,'POSSIBLE_QUERY_JOIN_KEY'))
        used.update(projections)
        if state in {'PARSED_SUBSET','DERIVED_CANDIDATE'} and root:used.add(root['id'])
        sup=sorted(allsup)
        for tid in used:links.add((tid,'POSSIBLE_QUERY_TABLE_DEPENDENCY'))
        for target,kind in sorted(links):edges.append(dict(id=ident('query-dependency',report['project_id'],oid,target,kind),source=oid,target=target,kind=kind,status='CANDIDATE',evidence=query_evidence or op['evidence'],support_fact_ids=sup))
        items.append(dict(operation_id=oid,reference_id=op['reference_id'],declaration=op['declaration'],query_digest=op['query_digest'],status=state,reason=reason,paths=paths,joins=joins,entity_expression_table_ids=sorted(set(projections)),entity_expressions=sorted({(e['role'],e['kind'],e['alias'],e['table_id']):e for e in expressions}.values(),key=lambda e:(e['role'],e['kind'],e['alias'],e['table_id'])),logical_table_ids=sorted(used),query_evidence=query_evidence,call_evidence=op['evidence'],support_fact_ids=sup,complete_access_set=False,physical_sql_verified=False))
    items.sort(key=lambda x:x['operation_id']);edges.sort(key=lambda x:x['id'])
    out=dict(version='4.4.1-jpql-dependencies',semantic_fact_digest=report['semantic_audit']['fact_digest'],operation_digest=db['digest'],schema_digest=schema['digest'],queries=items,relationships=edges,counts=dict(operation_records=len(items),by_status=dict(Counter(x['status'] for x in items)),distinct_parsed_query_digests=len({x['query_digest'] for x in items if x['status']=='PARSED_SUBSET'}),relationships=len(edges),by_relationship=dict(Counter(e['kind'] for e in edges)),explicit_join_occurrences=sum(len(x['joins']) for x in items),property_path_occurrences=sum(len(x['paths']) for x in items)),limitations=['Bound JPQL subset only; unsupported syntax is withheld atomically. Parser is not Hibernate semantic validation. Native SQL, subqueries, named queries, ON predicates, collection joins and dynamic expressions are not supported.','Whole entity projections and COUNT(alias) are recorded as entity expressions, not proof that every column is read. Association navigation is a logical dependency, not proof of SQL JOIN. All access edges are candidates.','No physical schema, runtime SQL, fetch plan, transaction, dirty checking, cascade, complete access set or whole-project recall claim. Derived property chains and operators retain candidate confidence; association traversal is logical evidence, not an executed SQL join.'])
    out['digest']=digest(out);return out
