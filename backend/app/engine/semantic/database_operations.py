"""Phase 4D: call-site operation intent, not an SQL execution trace.
Only positive compiler evidence and conservative candidate derivation; no query text published.
"""
from collections import Counter, defaultdict
import re
from ..contracts import ContractError, ident
from .audit import digest

# Match owner, method and generic declaration signature; do not match method names alone.
CRUD='org.springframework.data.repository.CrudRepository'
JPA='org.springframework.data.jpa.repository.JpaRepository'
LIST='org.springframework.data.repository.ListCrudRepository'
CONTRACTS={}
for owner in (CRUD,LIST):
    for name,sig,op in [('save','(S)','SAVE'),('saveAll','(java.lang.Iterable<S>)','SAVE'),('findById','(ID)','READ'),('existsById','(ID)','READ'),('findAll','()','READ'),('findAllById','(java.lang.Iterable<ID>)','READ'),('count','()','READ'),('delete','(T)','DELETE'),('deleteById','(ID)','DELETE'),('deleteAll','()','DELETE'),('deleteAll','(java.lang.Iterable<? extends T>)','DELETE'),('deleteAllById','(java.lang.Iterable<? extends ID>)','DELETE')]:
        CONTRACTS[(owner+'.'+name,sig)]=op
for name,sig,op in [('saveAndFlush','(S)','SAVE'),('saveAllAndFlush','(java.lang.Iterable<S>)','SAVE'),('deleteAllInBatch','()','DELETE'),('deleteAllInBatch','(java.lang.Iterable<T>)','DELETE'),('deleteAllByIdInBatch','(java.lang.Iterable<ID>)','DELETE'),('getReferenceById','(ID)','REFERENCE'),('flush','()','FLUSH')]:
    CONTRACTS[(JPA+'.'+name,sig)]=op
PAGEABLE='org.springframework.data.domain.Pageable'
SORT='org.springframework.data.domain.Sort'
for owner in ('org.springframework.data.repository.PagingAndSortingRepository','org.springframework.data.repository.ListPagingAndSortingRepository'):
    CONTRACTS[(owner+'.findAll',f'({PAGEABLE})')]='READ'
    CONTRACTS[(owner+'.findAll',f'({SORT})')]='READ'
CONTRACTS[(JPA+'.findAll',f'({PAGEABLE})')]='READ'
CONTRACTS[(JPA+'.findAll',f'({SORT})')]='READ'
QUERY='org.springframework.data.jpa.repository.Query'
MODIFY='org.springframework.data.jpa.repository.Modifying'


def extract(report,observations):
    if report['semantic_audit']['status']!='PASS':raise ContractError('Database operation analysis requires valid semantic facts')
    repos=report['spring_repositories'];schema=report['jpa_schema'];sy={s['id']:s for s in report['symbols']};refs={r['id']:r for r in report['references']}
    byrepo={r['repository_id']:r for r in repos['repositories']};tables={t['entity_id']:t for t in schema['tables']};byname=defaultdict(list); cols=defaultdict(list)
    for t in tables.values():byname[(sy[t['entity_id']]['module_id'],t['entity_name'])].append(t)
    for c in schema['columns']:cols[c['table_id']].append(c)
    associations={a['field_id']:a for a in schema['associations']};shapes={};anns=defaultdict(list);ar=defaultdict(list)
    for o in observations:
        if o['kind']=='JPA_QUERY_METHOD':shapes[o['subject']]=o
        elif o['kind']=='JPA_QUERY_ANNOTATION':anns[o['subject']].append(o)
    for r in refs.values():
        if r['kind']=='TYPE_USE' and r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL':ar[(r['caller_id'],r.get('target_qualified_name'))].append(r)
    def annotations(sid):
        result={};support=[]
        for a in anns[sid]:
            matches=[r for r in ar[(sid,a['annotation'])] if r.get('dependency_artifact')==a['artifact']]
            if not matches or not a['artifact'] or a['state']!='BOUND' or a['annotation'] in result:raise ValueError('unverified_query_annotation')
            result[a['annotation']]=a['values'];support.extend(r['id'] for r in matches)
        if len(result)!=shapes[sid]['annotation_count']:raise ValueError('other_method_annotations_not_modeled')
        return result,support
    def property_paths(t,token,depth=0):
        # The existing strict schema gate applies to every table traversed.
        if depth>4 or not token or not t['complete']:return []
        out=[]
        for c in cols[t['id']]:
            field=sy[c['field_id']]['name'];part=field[0].upper()+field[1:]
            if token==part:out.append([c])
            if token.startswith(part) and token!=part and c['field_id'] in associations:
                a=associations[c['field_id']];target=tables.get(a['target_entity_id'])
                if target and target['complete'] and a.get('referenced_column_id'):
                    out.extend([c]+p for p in property_paths(target,token[len(part):],depth+1))
        return out
    def path_record(columns,role,operator):
        return dict(role=role,operator=operator,path='.'.join(sy[c['field_id']]['name'] for c in columns),
            column_ids=[c['id'] for c in columns],association_ids=[associations[c['field_id']]['id'] for c in columns[:-1]],
            terminal_column_id=columns[-1]['id'],target_table_id=columns[-1]['table_id'])
    boxed={'boolean':'java.lang.Boolean','byte':'java.lang.Byte','short':'java.lang.Short','int':'java.lang.Integer','long':'java.lang.Long','float':'java.lang.Float','double':'java.lang.Double','char':'java.lang.Character'}
    def compatible(path,param,operator):
        typ=path[-1]['java_type']
        if operator in {'CONTAINING','CONTAINING_IGNORE_CASE','IGNORE_CASE'} and typ!='java.lang.String':return False
        return bool(typ and boxed.get(typ,typ)==boxed.get(param,param))
    def predicate_matches(t,token,param):
        possibilities=[]
        for suffix,operator in (('','EQUALS'),('ContainingIgnoreCase','CONTAINING_IGNORE_CASE'),('Containing','CONTAINING'),('IgnoreCase','IGNORE_CASE')):
            if suffix and not token.endswith(suffix):continue
            prop=token[:-len(suffix)] if suffix else token
            for path in property_paths(t,prop):
                possibilities.append((path,operator))
        if len(possibilities)>1:raise ValueError('ambiguous_derived_property_or_operator')
        return [(path,operator) for path,operator in possibilities if compatible(path,param,operator)]
    def derived(t,name,signature,sid):
        # Bounded, source-backed candidate subset: AND of 1–4 predicates, equality
        # and selected String operators, optional single sort, trailing Pageable.
        # Reject ambiguous token splits; never infer a method's runtime dispatch.
        m=re.fullmatch(r'(findAll|find|exists|count|deleteAll|delete|remove)By([A-Z][A-Za-z0-9]{0,179}?)(?:OrderBy([A-Z][A-Za-z0-9]{0,80}?)(Asc|Desc))?',name)
        if not m or not t or not t['complete']:raise ValueError('unverified_derived_property_contract')
        if not re.fullmatch(r'\([\w.$]+(?:,[\w.$]+){0,4}\)',signature or ''):raise ValueError('unsupported_derived_parameter_shape')
        params=signature[1:-1].split(',');page_support=[]
        if params[-1]==PAGEABLE:
            if m[1] not in {'find','findAll'}:raise ValueError('unsupported_derived_pageable_usage')
            evidence=[r for r in ar[(sid,PAGEABLE)] if r.get('dependency_artifact')]
            if not evidence:raise ValueError('unverified_derived_pageable_type')
            page_support=[r['id'] for r in evidence];params.pop()
        if not 1<=len(params)<=4:raise ValueError('unsupported_derived_parameter_shape')
        token=m[2];solutions=[];budget=[0]
        def search(remaining,index,found):
            budget[0]+=1
            if budget[0]>300:raise ValueError('derived_predicate_budget')
            if len(solutions)>1:return
            if index==len(params)-1:
                for path,operator in predicate_matches(t,remaining,params[index]):solutions.append(found+[(path,operator)])
                return
            for boundary in re.finditer(r'And(?=[A-Z])',remaining):
                for path,operator in predicate_matches(t,remaining[:boundary.start()],params[index]):
                    search(remaining[boundary.end():],index+1,found+[(path,operator)])
        search(token,0,[])
        if len(solutions)!=1:raise ValueError('unverified_or_ambiguous_derived_property')
        selected=solutions[0];paths=[path_record(path,'DERIVED_FILTER',operator) for path,operator in selected];fields=[c for path,_ in selected for c in path]
        if m[3]:
            if property_paths(t,m[2]+'OrderBy'+m[3]+m[4]):raise ValueError('ambiguous_derived_order_token')
            order=property_paths(t,m[3])
            if len(order)!=1:raise ValueError('unverified_or_ambiguous_derived_order')
            paths.append(path_record(order[0],'DERIVED_ORDER',m[4].upper()));fields.extend(order[0])
        return ('DELETE' if m[1] in {'deleteAll','delete','remove'} else 'READ'),fields,paths,page_support
    operations=[];edges=[]
    for call in repos['repository_calls']:
        rid=call['reference_id'];r=refs[rid];repo=byrepo[call['repository_id']];table=tables.get(repo['entity_id']);target=None;basis='UNSUPPORTED';op='UNKNOWN';status='UNRESOLVED';reason=None;query_hash=None;fields=[];derived_paths=[];root=None
        support=[rid,*repo['support_fact_ids']];
        try:
            if call['inherited']:
                if r['status']!='EXTERNAL' or not r.get('dependency_artifact') or r.get('ownership')!='EXTERNAL':raise ValueError('unverified_framework_method')
                op=CONTRACTS.get((call['declaration'],call['signature']),'UNKNOWN')
                if op=='UNKNOWN':raise ValueError('unsupported_inherited_contract')
                basis='SPRING_DATA_API_CONTRACT';status='STATIC_RESOLVED'
                if op not in {'REFERENCE','FLUSH'}:root=table
            else:
                if r['status']!='STATIC_RESOLVED' or len(r['target_ids'])!=1:raise ValueError('unverified_repository_method')
                target=sy[r['target_ids'][0]];sid=target['id'];shape=shapes.get(sid,{})
                if not shape.get('abstract') or not shape.get('complete') or target['owner_id']!=repo['repository_id']:raise ValueError('custom_or_unverified_method_body')
                a,sup=annotations(sid);support.extend([sid,*sup])
                if QUERY in a:
                    q=a[QUERY];mod=a.get(MODIFY)
                    if set(q)-{'value','nativeQuery'} or q.get('nativeQuery',False) is not False:raise ValueError('native_or_named_query_not_modeled')
                    text=q.get('value');
                    if not isinstance(text,str) or not text.strip() or any(x in text for x in (';', '#{', '${', '--','/*')):raise ValueError('dynamic_or_unsupported_query')
                    query_hash=digest(text)
                    # Narrow leading JPQL shape only. No claim of grammar validity or full read set.
                    scrub=re.sub(r"'(?:''|[^'])*'", "''",text)
                    if scrub.count("'")%2:raise ValueError('unbalanced_query_literal')
                    m=re.match(r'^\s*(SELECT)\b.+?\bFROM\s+([\w.$]+)\s+([A-Za-z_]\w*)\b',scrub,re.I|re.S) or re.match(r'^\s*(UPDATE|DELETE\s+FROM)\s+([\w.$]+)\s+([A-Za-z_]\w*)\b',scrub,re.I)
                    if not m:raise ValueError('unsupported_jpql_root')
                    verb=m[1].upper().split()[0]
                    if (verb!='SELECT')!=(mod is not None):raise ValueError('query_modifying_annotation_mismatch')
                    if mod is not None and set(mod)-{'clearAutomatically','flushAutomatically'}:raise ValueError('unsupported_modifying_attributes')
                    # SELECT subqueries or multiple root clauses are outside this subset.
                    if len(re.findall(r'\bSELECT\b',scrub,re.I))>(1 if verb=='SELECT' else 0) or len(re.findall(r'\bFROM\b',scrub,re.I))>(0 if verb=='UPDATE' else 1):raise ValueError('multi_root_or_subquery_not_modeled')
                    if verb in {'SELECT','DELETE'}:
                        tail=re.split(r'\b(?:WHERE|ORDER\s+BY|GROUP\s+BY|HAVING)\b',scrub[m.end():],maxsplit=1,flags=re.I)[0]
                        if ',' in tail:raise ValueError('multi_root_or_subquery_not_modeled')
                    if verb=='UPDATE' and not re.match(r'\s+SET\b',scrub[m.end():],re.I):raise ValueError('unsupported_update_shape')
                    ts=byname[(target['module_id'],m[2])]
                    if len(ts)!=1:raise ValueError('ambiguous_or_missing_jpql_root_entity')
                    root=ts[0];op={'SELECT':'READ','UPDATE':'UPDATE','DELETE':'DELETE'}[verb];status='DECLARED';basis='BOUND_JPQL_LEADING_INTENT'
                elif not a:
                    op,fields,derived_paths,extra_support=derived(table,target['name'],call['signature'],sid);root=table;status='CANDIDATE';basis='DERIVED_PROPERTY_PATH_CANDIDATE'
                    support.extend(i for c in fields for i in c['support_fact_ids']);support.extend(extra_support)
                else:raise ValueError('modifying_without_query')
        except ValueError as exc:op='UNKNOWN';status='UNRESOLVED';reason=str(exc);root=None;basis='UNSUPPORTED';fields=[];derived_paths=[]
        oid=ident('db-operation',report['project_id'],rid);support=sorted(set(support+(root['support_fact_ids'] if root else [])))
        item=dict(id=oid,reference_id=rid,caller_id=call['caller_id'],repository_id=repo['repository_id'],repository_relationship_id=call['relationship_id'],declaration=call['declaration'],signature=call['signature'],operation=op,basis=basis,status=status,reason=reason,root_table_id=root['id'] if root else None,root_entity_id=root['entity_id'] if root else None,query_digest=query_hash,derived_property_column_ids=sorted({c['id'] for c in fields}),derived_property_paths=derived_paths,physical_sql_verified=False,complete_access_set=False,evidence=call['evidence'],support_fact_ids=support)
        operations.append(item)
        def edge(src,dst,kind,st):edges.append(dict(id=ident('db-operation-edge',report['project_id'],src,dst,kind),source=src,target=dst,kind=kind,status=st,evidence=call['evidence'],support_fact_ids=support))
        edge(call['caller_id'],oid,'HAS_REPOSITORY_OPERATION','STATIC_RESOLVED')
        edge(oid,repo['repository_id'],'ON_REPOSITORY','STATIC_RESOLVED')
        if root:
            edge(oid,root['id'],{'READ':'POSSIBLY_READS_FROM','SAVE':'POSSIBLY_WRITES_TO','UPDATE':'POSSIBLY_WRITES_TO','DELETE':'POSSIBLY_DELETES_FROM'}[op],'CANDIDATE')
    operations.sort(key=lambda x:x['id']);edges.sort(key=lambda x:x['id'])
    result=dict(version='4.3.1-db-operation-intent',semantic_fact_digest=report['semantic_audit']['fact_digest'],repository_digest=repos['digest'],schema_digest=schema['digest'],operations=operations,relationships=edges,counts=dict(observed_repository_calls=len(repos['repository_calls']),operations=len(operations),by_operation=dict(Counter(x['operation'] for x in operations)),by_status=dict(Counter(x['status'] for x in operations)),by_basis=dict(Counter(x['basis'] for x in operations)),unresolved_reasons=dict(Counter(x['reason'] for x in operations if x['reason'])),with_root_table=sum(bool(x['root_table_id']) for x in operations),relationships=len(edges),upstream_withheld_calls=len(repos['withheld_repository_calls'])),limitations=['Repository API or declared query intent, not runtime SQL execution. SAVE may persist or merge; REFERENCE/FLUSH have no table access claim.','JPQL subset recognizes leading verb and named root; does not parse joins, predicates, projections, alias references or all touched tables/columns. Native SQL, named queries, custom methods, multi-root/subqueries and dynamic expressions remain open.','Derived candidates cover 1–4 AND predicates with equality or selected String operators, exact parameter types, optional single order, and bound trailing Pageable on find methods. Unsupported or ambiguous forms are withheld. Named-query overrides, fragments and runtime bindings are not resolved.','Root table access is always candidate; no actual database identity, physical schema, cascade, flush or transaction behavior is proven. Every operation has complete_access_set=false.','Only upstream published repository calls are covered. Missing receivers/callers may hide additional operations. No raw query text published.'])
    result['digest']=digest(result);return result
