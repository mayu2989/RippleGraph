"""Bounded declarations and conditional effects, never a transaction/SQL execution trace."""
from collections import Counter, defaultdict
from ..contracts import ContractError, ident
from .audit import digest

TX='org.springframework.transaction.annotation.Transactional'
PROP={'REQUIRED','REQUIRES_NEW','SUPPORTS','MANDATORY','NOT_SUPPORTED','NEVER','NESTED'}
ISOL={'DEFAULT','READ_UNCOMMITTED','READ_COMMITTED','REPEATABLE_READ','SERIALIZABLE'}
ACTIONS={'a':'NO_ACTION','r':'RESTRICT','c':'CASCADE','n':'SET_NULL','d':'SET_DEFAULT'}

def extract(report, observations):
    if report['semantic_audit']['status']!='PASS':raise ContractError('Transaction effects require audited facts')
    pid=report['project_id']; sy={s['id']:s for s in report['symbols']}; refs=report['references']; j=report['jpa_schema']; p=report['physical_schema']; ops=report['database_operations']['operations']; q=report['query_dependencies']
    ann=defaultdict(list); rr=defaultdict(list)
    for o in observations:
        if o['kind'] in ('TX_ANNOTATION','JPA_ANNOTATION'):ann[o['subject']].append(o)
    for r in refs:
        if r['kind']=='TYPE_USE' and r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL':rr[(r['caller_id'],r.get('target_qualified_name'))].append(r)
    declarations=[]; contexts=[]; cascades=[]; policies=[]; effects=[]; mutations=[]; edges={}; notices=[]; tx={}
    def edge(src,dst,kind,ev,support,status='CANDIDATE'):
        k=ident('tx-effect-edge',pid,src,dst,kind); item=edges.get(k)
        if item:item['support_fact_ids']=sorted(set(item['support_fact_ids']+list(support)));return
        edges[k]=dict(id=k,source=src,target=dst,kind=kind,status=status,evidence=ev,support_fact_ids=sorted(set(support)))
    def bound(o):return [r for r in rr[(o['subject'],o['annotation'])] if o['state']=='BOUND' and o.get('artifact') and r.get('dependency_artifact')==o['artifact']]
    for sid,aa in sorted(ann.items()):
        a=[x for x in aa if x['kind']=='TX_ANNOTATION'];s=sy.get(sid)
        if not a or not s:continue
        rs=bound(a[0]);v=a[0]['values'];reason=None
        if len(a)!=1 or not rs or s['kind'] not in ('class','method','interface'):reason='unverified_or_unsupported_transaction_annotation'
        if set(v)-{'propagation','isolation','readOnly','timeout','timeoutString','value','transactionManager','rollbackFor','noRollbackFor','rollbackForClassName','noRollbackForClassName','label'}:reason='unsupported_attributes'
        prop=v.get('propagation','org.springframework.transaction.annotation.Propagation.REQUIRED');iso=v.get('isolation','org.springframework.transaction.annotation.Isolation.DEFAULT');ro=v.get('readOnly',False);timeout=v.get('timeout',-1)
        if prop not in {f'org.springframework.transaction.annotation.Propagation.{x}' for x in PROP} or iso not in {f'org.springframework.transaction.annotation.Isolation.{x}' for x in ISOL} or type(ro)!=bool or type(timeout)!=int or timeout < -1:reason='unsupported_attribute_value'
        # Don't publish raw qualifiers, exception names or expression strings. Explicit rules are not inferred.
        advanced=sorted(set(v)-{'propagation','isolation','readOnly','timeout'});ev=rs[0]['evidence'] if rs else s['evidence'];sup=[r['id'] for r in rs];tid=ident('transaction-declaration',pid,sid)
        item=dict(id=tid,subject_id=sid,subject=s['qualified_name'],kind=s['kind'],status='WITHHELD' if reason else 'DECLARED',reason=reason,propagation=None if reason else prop.rsplit('.',1)[-1],isolation=None if reason else iso.rsplit('.',1)[-1],read_only=None if reason else ro,timeout_seconds=None if reason else timeout,unmodeled_explicit_attributes=advanced,manager_binding_verified=False,runtime_boundary_verified=False,evidence=ev,support_fact_ids=sup)
        declarations.append(item);tx[sid]=item
        if not reason:edge(sid,tid,'DECLARES_TRANSACTION',ev,sup,'DECLARED')
    for r in refs:
        if r['kind']=='TYPE_USE' and r['spelling'] in ('Transactional',TX) and r['status']=='UNRESOLVED' and r['caller_id'] in sy and sy[r['caller_id']]['source_set']=='PRODUCTION':
            notices.append(dict(subject_id=r['caller_id'],reference_id=r['id'],reason='unresolved_transaction_annotation_like_reference'))
    def context(sid):
        s=sy.get(sid,{})
        if sid in tx:return tx[sid],'METHOD_DECLARATION'
        if s.get('kind')=='method' and s.get('owner_id') in tx:return tx[s['owner_id']],'DIRECT_OWNER_DECLARATION'
        return None,'NO_DIRECT_DECLARATION'
    table_by_entity={t['entity_id']:t for t in j['tables']}; cols={c['id']:c for c in j['columns']}; fieldgroups=defaultdict(list)
    for c in cols.values():fieldgroups[c['field_id']].append(c)
    fieldcols={fid:cc[0] for fid,cc in fieldgroups.items() if len(cc)==1 and not cc[0].get('inherited_from')}; maps={m['logical_id']:m for m in p['mappings'] if m.get('observed_id') and m['status']!='WITHHELD'}
    for op in ops:
        d,basis=context(op['caller_id']);oid=op['id'];status='CANDIDATE' if d and d['status']=='DECLARED' else 'UNKNOWN'
        contexts.append(dict(operation_id=oid,transaction_id=d['id'] if d else None,basis=basis,status=status,read_only_write_warning=bool(status=='CANDIDATE' and d['read_only'] and d['propagation'] not in ('NEVER','NOT_SUPPORTED') and op['operation'] in ('SAVE','UPDATE','DELETE')),flush_intent='EXPLICIT_REPOSITORY_CONTRACT' if op['basis']=='SPRING_DATA_API_CONTRACT' and op['declaration'].rsplit('.',1)[-1] in ('flush','saveAndFlush','saveAllAndFlush') else None,runtime_boundary_verified=False,complete=False))
        if status=='CANDIDATE':edge(oid,d['id'],'POSSIBLE_TRANSACTION_CONTEXT',op['evidence'],op['support_fact_ids']+d['support_fact_ids'])
    # Explicit owning to-one mappings only; no inferred cascade from ordinary FK or fetch behavior.
    for a in j['associations']:
        aa=[o for o in ann[a['field_id']] if o['annotation'] in ('jakarta.persistence.'+a['kind'],'javax.persistence.'+a['kind'])];rs=bound(aa[0]) if len(aa)==1 else []
        if not rs:continue
        o=aa[0];v=o['values'];prefix=o['annotation'].rsplit('.',1)[0]+'.CascadeType.';raw=v.get('cascade',[]);orphan=v.get('orphanRemoval',False)
        if not isinstance(raw,list) or any(x not in {prefix+y for y in ('ALL','PERSIST','MERGE','REMOVE','REFRESH','DETACH')} for x in raw) or type(orphan)!=bool:
            notices.append(dict(subject_id=a['id'],reason='unsupported_orm_cascade_attributes'));continue
        kinds=sorted({x.rsplit('.',1)[-1] for x in raw});effective=sorted({'PERSIST','MERGE','REMOVE','REFRESH','DETACH'} if 'ALL' in kinds else set(kinds));cid=ident('orm-cascade-policy',pid,a['id']);ev=a['evidence'];sup=sorted(set(a['support_fact_ids']+[r['id'] for r in rs]))
        row=dict(id=cid,association_id=a['id'],source_entity_id=a['source_entity_id'],target_entity_id=a['target_entity_id'],cascade=kinds,effective_cascade=effective,orphan_removal=orphan,status='DECLARED',evidence=ev,support_fact_ids=sup);cascades.append(row)
        if effective or orphan:edge(a['id'],cid,'DECLARES_ORM_CASCADE',ev,sup,'DECLARED')
    # Observed constraint policies, reverse parent -> child. No cross-schema guesses.
    for k in p['observed_constraints']:
        if k['kind']!='FOREIGN_KEY':continue
        kid=k['id'];parent=k['target_table_id'];child=k['table_id'];fid=ident('fk-action-policy',pid,kid);ev=k['evidence']
        row=dict(id=fid,constraint_id=kid,parent_table_id=parent,child_table_id=child,parent_column_ids=k['target_column_ids'],child_column_ids=k['column_ids'],on_delete=ACTIONS[k['on_delete']],on_update=ACTIONS[k['on_update']],validated=k['validated'],status='OBSERVED_METADATA',evidence=ev);policies.append(row)
        if parent:edge(parent,fid,'OBSERVED_FK_ACTION_POLICY',ev,[kid],'DECLARED');edge(fid,child,'FK_ACTION_AFFECTS_CHILD',ev,[kid],'DECLARED')
        else:notices.append(dict(subject_id=kid,reason='foreign_key_parent_outside_snapshot'))
    def effect(op,policy,target,kind,action,ev,sup):
        eid=ident('conditional-db-effect',pid,op['id'],policy,target,kind,action)
        effects.append(dict(id=eid,operation_id=op['id'],policy_id=policy,target_id=target,kind=kind,action=action,status='CANDIDATE',effect_class=({'NO_ACTION':'POSSIBLE_CONSTRAINT_BLOCK','RESTRICT':'POSSIBLE_CONSTRAINT_BLOCK','CASCADE':'POSSIBLE_CHILD_DELETE' if kind=='DB_FK_DELETE' else 'POSSIBLE_CHILD_KEY_UPDATE','SET_NULL':'POSSIBLE_CHILD_KEY_UPDATE','SET_DEFAULT':'POSSIBLE_CHILD_KEY_UPDATE'}.get(action,'POSSIBLE_ORM_'+action)),condition='operation_executes_and_matching_rows_or_entities_exist',runtime_verified=False,evidence=ev,support_fact_ids=sorted(set(sup))))
        edge(op['id'],eid,'POSSIBLE_DATABASE_EFFECT',ev,sup);edge(eid,target,'EFFECT_TARGET',ev,sup)
    query_by_op={x['operation_id']:x for x in q['queries']}
    for op in ops:
        root=op['root_table_id'];kind=op['operation'];m=maps.get(root);ev=op['evidence'];sup=op['support_fact_ids'];entity=op['root_entity_id']
        if m and kind in ('DELETE','UPDATE'):
            write_ids={maps[x['terminal_column_id']]['observed_id'] for x in query_by_op.get(op['id'],{}).get('paths',[]) if x['role']=='WRITE' and x['terminal_column_id'] in maps}
            for k in policies:
                if k['parent_table_id']!=m['observed_id']:continue
                if kind=='UPDATE' and not write_ids.intersection(k['parent_column_ids']):continue
                action=k['on_delete' if kind=='DELETE' else 'on_update'];effect(op,k['id'],k['child_table_id'],'DB_FK_'+kind,action,ev,sup+[k['constraint_id'],m['observed_id'],*m['support_fact_ids']])
        # JPA bulk queries and batch deletes bypass entity cascade; only narrow API contracts.
        method=op['declaration'].rsplit('.',1)[-1]
        if op['basis']=='SPRING_DATA_API_CONTRACT' and method in ('save','saveAll','saveAndFlush','saveAllAndFlush','delete','deleteById','deleteAll','deleteAllById'):
            for a in cascades:
                if a['source_entity_id']!=entity:continue
                for action in sorted(set(a['effective_cascade'])&({'PERSIST','MERGE'} if kind=='SAVE' else {'REMOVE'} if kind=='DELETE' else set())):
                    effect(op,a['id'],a['target_entity_id'],'ORM_CASCADE',action,ev,sup+a['support_fact_ids'])
    # Direct compiler-observed assignments and generated setter calls only. Managed state/flush unknown.
    writes={(o['subject'],o['target'],o['file'],o['start'],o['end']) for o in observations if o['kind']=='TX_FIELD_WRITE'}
    byentity=defaultdict(list)
    for c in cols.values():
        if not c.get('inherited_from'):byentity[sy[c['field_id']]['owner_id']].append(c)
    for r in refs:
        caller=sy.get(r['caller_id'],{})
        if caller.get('source_set')!='PRODUCTION' or caller.get('origin')!='HANDWRITTEN' or r['status']!='STATIC_RESOLVED' or len(r['target_ids'])!=1:continue
        sid=r['target_ids'][0];t=sy.get(sid,{});c=None;basis=None
        if r['kind']=='FIELD_ACCESS' and (r['caller_id'],sid,r['evidence']['file'],r['start_offset_utf16'],r['end_offset_utf16']) in writes:c=fieldcols.get(sid);basis='DIRECT_FIELD_ASSIGNMENT'
        elif r['kind']=='CALL' and t.get('origin')=='GENERATED' and t.get('kind')=='method':
            candidates=[c for c in byentity[t['owner_id']] if t['name']=='set'+sy[c['field_id']]['name'][:1].upper()+sy[c['field_id']]['name'][1:] and t['signature']=='('+sy[c['field_id']]['declared_type']+')']
            if len(candidates)==1:c=candidates[0];basis='GENERATED_SETTER_NAME_SIGNATURE_CANDIDATE'
        if not c:continue
        d,_=context(r['caller_id']);mid=ident('entity-mutation',pid,r['id'],c['id']);sup=[r['id'],*c['support_fact_ids']];ev=r['evidence'];updatable=c.get('attributes',{}).get('updatable',True);insertable=c.get('attributes',{}).get('insertable',True)
        lifecycle=[o['annotation'].rsplit('.',1)[-1] for o in ann[r['caller_id']] if o['annotation'] in {p+n for p in ('jakarta.persistence.','javax.persistence.') for n in ('PrePersist','PreUpdate','PostPersist','PostUpdate','PreRemove','PostRemove','PostLoad')} and bound(o)]
        phase=lifecycle[0] if len(lifecycle)==1 else None
        lifecycle_insert=phase=='PrePersist' and insertable
        possible_update=updatable and phase not in ('PrePersist','PreRemove','PostRemove')
        mutations.append(dict(id=mid,reference_id=r['id'],caller_id=r['caller_id'],column_id=c['id'],basis=basis,status='CANDIDATE',transaction_id=d['id'] if d and d['status']=='DECLARED' else None,managed_entity_verified=False,flush_verified=False,updatable=updatable,insertable=insertable,lifecycle_phase=phase,possible_lifecycle_insert_write=lifecycle_insert,possible_implicit_write=possible_update,evidence=ev,support_fact_ids=sorted(set(sup))))
        edge(r['caller_id'],mid,'POSSIBLE_ENTITY_MUTATION',ev,sup)
        if possible_update:edge(mid,c['id'],'POSSIBLE_IMPLICIT_COLUMN_WRITE',ev,sup)
        if lifecycle_insert:edge(mid,c['id'],'POSSIBLE_LIFECYCLE_INSERT_COLUMN_WRITE',ev,sup)
    result=dict(version='4.7.0-transaction-effect-subset',semantic_fact_digest=report['semantic_audit']['fact_digest'],operation_digest=report['database_operations']['digest'],physical_digest=p['digest'],declarations=declarations,operation_contexts=contexts,orm_cascades=cascades,fk_policies=policies,effects=effects,mutations=mutations,relationships=list(edges.values()),notices=notices,limitations=['Direct Spring Transactional declaration and direct owner context only. Proxy interception, self invocation, inheritance, interface and composed annotations, actual manager, propagation execution, rollback and flush remain unverified. No declaration does not imply no transaction.','JPA cascade only supported owning to-one declarations, one-hop entity API candidates; collections, orphan transition analysis, bulk and provider-specific semantics incomplete.','Observed FK actions are catalog policies, not executed effects; one-hop conditional effects only, UPDATE requires explicit JPQL key write. NO ACTION/RESTRICT may block when referencing rows exist; SET DEFAULT/NULL may fail other constraints. No transitive or row-level proof.','Direct assignments and generated setter signatures are possible entity mutations, not proof of managed state or dirty checking. No alias/lifetime/control-flow or SQL trace; updatable=false suppresses implicit update edge; compiler-bound PrePersist mutations are insert candidates only, not dirty-check updates. Inherited field writes are withheld until receiver-to-concrete-entity binding is proven. No complete access set.'])
    for k in ('declarations','operation_contexts','orm_cascades','fk_policies','effects','mutations','relationships','notices'):result[k].sort(key=lambda x:digest(x))
    result['counts']={k:len(result[k]) for k in ('declarations','operation_contexts','orm_cascades','fk_policies','effects','mutations','relationships','notices')};result['counts']['by_relationship']=dict(Counter(e['kind'] for e in result['relationships']));result['counts']['by_effect']=dict(Counter(e['kind']+':'+e['action'] for e in effects));result['digest']=digest(result);return result
