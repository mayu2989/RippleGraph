"""Evidence-backed direct Spring Data bindings, static receiver observations and injection declarations.
No bean container execution, database operations or inferred runtime implementation."""
from collections import Counter, defaultdict
from ..contracts import ContractError, ident
from .audit import digest

BASES={'org.springframework.data.jpa.repository.JpaRepository',*('org.springframework.data.repository.'+x for x in ('Repository','CrudRepository','ListCrudRepository','PagingAndSortingRepository','ListPagingAndSortingRepository'))}
COMPONENTS={'APPLICATION_SERVICE','REST_CONTROLLER','WEB_CONTROLLER','FRAMEWORK_COMPONENT','FRAMEWORK_CONFIGURATION','CONFIGURATION','APPLICATION_ENTRY_CONFIGURATION','DATA_ACCESS','HTTP_FILTER','MESSAGE_CONFIGURATION','EXCEPTION_ADVICE'}
ENTITIES={'jakarta.persistence.Entity','javax.persistence.Entity'}

def extract(report, observations):
    if report['semantic_audit']['status']!='PASS':raise ContractError('Spring repository analysis requires valid semantic facts')
    sy={s['id']:s for s in report['symbols']}; refs={r['id']:r for r in report['references']}; bycaller=defaultdict(list); spans=defaultdict(list)
    for r in refs.values():
        bycaller[r['caller_id']].append(r)
        if r['language']=='Java' and r['kind']=='CALL':spans[(r['evidence']['file'],r.get('start_offset_utf16'),r.get('end_offset_utf16'),r['spelling'])].append(r)
    roles=defaultdict(list)
    for c in report['classification']['claims']:
        if c['subject_kind']=='symbol' and c['status']=='STATIC_RESOLVED':roles[c['subject_id']].append(c)
    def production(s):return s and s['language']=='Java' and s['source_set']=='PRODUCTION'
    def supported(sid,allowed):return [c for c in roles[sid] if c['role'] in allowed]
    def ext(sid,q,artifact):return [r for r in bycaller[sid] if r['kind']=='TYPE_USE' and r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL' and r['target_qualified_name']==q and r.get('dependency_artifact')==artifact]
    def project(sid,target):return [r for r in bycaller[sid] if r['kind']=='TYPE_USE' and r['status']=='STATIC_RESOLVED' and tuple(r['target_ids'])==(target,)]
    edges={}; mappings=[]; withheld=[]; calls=[]; withheld_calls=[]; injections=[]; beans=[]
    def add(source,target,kind,status,evidence,support,**meta):
        support=sorted(set(support)); eid=ident('spring-dependency',report['project_id'],source,target,kind,*support)
        edges[eid]=dict(id=eid,source=source,target=target,kind=kind,status=status,evidence=evidence,support_fact_ids=support,**meta);return eid
    byrepo=defaultdict(list); candidates=defaultdict(set)
    for o in observations:
        if o['kind']=='REPO_BIND':byrepo[o['repo']].append(o)
        elif o['kind']=='INJECTION_CANDIDATE':candidates[(o['subject'],o['name'])].add(o['candidate'])
    repo_subjects={sid for sid,cs in roles.items() if any(c['role']=='DATA_ACCESS' for c in cs) and sy[sid]['kind']=='interface'}|set(byrepo)
    # Include unresolved source hints in withheld accounting, not in confirmed mappings.
    repo_subjects|={c['subject_id'] for c in report['classification']['claims'] if c['subject_kind']=='symbol' and c['role']=='DATA_ACCESS' and sy[c['subject_id']]['kind']=='interface'}
    for rid in sorted(repo_subjects):
        r=sy[rid]; options=byrepo[rid]; valid=[]
        for o in options:
            e=sy.get(o['entity']);base=ext(rid,o['base'],o['artifact']);domain=project(rid,o['entity']);entity_roles=[c for c in roles[o['entity']] if c['role']=='PERSISTENCE_MODEL' and c['detail'] in ENTITIES]
            if production(r) and production(e) and r['module_id']==e['module_id'] and o['base'] in BASES and o['id_type'] and base and domain and entity_roles:
                valid.append((o,base,domain,entity_roles))
        if not valid or len({(x[0]['entity'],x[0]['id_type']) for x in valid})!=1:
            withheld.append(dict(repository_id=rid,repository=r['qualified_name'],reason='missing_or_ambiguous_direct_generic_entity_binding',evidence=r['evidence']));continue
        o,base,domain,er=sorted(valid,key=lambda x:x[0]['base'])[0];e=sy[o['entity']]
        support=[x['id'] for x in base+domain]+[i for c in er for i in c['support_fact_ids']]
        eid=add(rid,e['id'],'MANAGES_ENTITY','STATIC_RESOLVED',base[0]['evidence'],support)
        mappings.append(dict(repository_id=rid,repository=r['qualified_name'],entity_id=e['id'],entity=e['qualified_name'],id_type=o['id_type'],base=o['base'],dependency_artifact=o['artifact'],relationship_id=eid,status='STATIC_RESOLVED',support_fact_ids=sorted(set(support)),evidence=base[0]['evidence']))
    mapped={x['repository_id']:x for x in mappings}
    for o in observations:
        if o['kind']!='REPO_RECEIVER' or o['repo'] not in mapped:continue
        rs=spans[(o['file'],o['start'],o['end'],o['spelling'])]
        if len(rs)!=1:
            withheld_calls.append(dict(repository_id=o['repo'],file=o['file'],start_offset_utf16=o['start'],end_offset_utf16=o['end'],reason='missing_or_ambiguous_call_reference'));continue
        r=rs[0];caller=sy.get(r['caller_id']);repo=sy[o['repo']]
        if not production(caller) or caller['module_id']!=repo['module_id']:
            withheld_calls.append(dict(repository_id=o['repo'],reference_id=r['id'],reason='caller_not_published_or_not_production',evidence=r['evidence']));continue
        q=r.get('target_qualified_name') or '';target=sy.get(r['target_ids'][0]) if len(r['target_ids'])==1 else None
        if not ((r['status']=='STATIC_RESOLVED' and target and target['owner_id']==repo['id']) or (r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL' and r.get('dependency_artifact') and q.rsplit('.',1)[0] in BASES)):
            withheld_calls.append(dict(repository_id=o['repo'],reference_id=r['id'],reason='unsupported_or_unverified_method_declaration',evidence=r['evidence']));continue
        support=[r['id'],*mapped[repo['id']]['support_fact_ids']]
        eid=add(caller['id'],repo['id'],'USES_REPOSITORY','STATIC_RESOLVED',r['evidence'],support,reference_id=r['id'])
        calls.append(dict(reference_id=r['id'],caller_id=caller['id'],caller=caller['qualified_name'],repository_id=repo['id'],repository=repo['qualified_name'],declaration=q,signature=r.get('target_signature'),status='STATIC_RESOLVED',relationship_id=eid,evidence=r['evidence'],inherited=r['status']=='EXTERNAL'))
    for o in observations:
        if o['kind'] not in {'INJECTION_DECL','BEAN_DECL'}:continue
        s=sy.get(o['subject']);owner=sy.get(s['owner_id']) if s else None
        if not production(s) or not production(owner):continue
        claims=supported(owner['id'],COMPONENTS)
        if not claims:continue
        support=[s['id'],*[i for c in claims for i in c['support_fact_ids']]]
        if o['kind']=='BEAN_DECL':
            a=ext(s['id'],'org.springframework.context.annotation.Bean',o['artifact'])
            if not a:continue
            beans.append(dict(method_id=s['id'],method=s['qualified_name'],return_type=o['return_type'],return_symbol_id=o['target'],status='DECLARED',evidence=a[0]['evidence'],support_fact_ids=sorted(set(support+[x['id'] for x in a]))));continue
        target=sy.get(o['target']);mode=o['mode'];candidate_ids=[]
        # Explicit annotation binding comes from compiler element metadata, not spelling. Generated
        # constructors have no original parameter location, so anchor at the constructor owner.
        if mode.startswith('AUTOWIRED'):
            if not o['annotation_artifact']:continue
            if s['origin']=='HANDWRITTEN':
                aa=ext(s['id'],'org.springframework.beans.factory.annotation.Autowired',o['annotation_artifact'])
                if not aa:continue
                support.extend(x['id'] for x in aa)
        if target and (not production(target) or target['module_id']!=owner['module_id']):continue
        iid=ident('spring-injection',report['project_id'],s['id'],mode,o['name'],o['declared_type'])
        for cid in sorted(candidates[(s['id'],o['name'])]):
            c=sy.get(cid)
            if not production(c) or c['module_id']!=owner['module_id']:continue
            cs=supported(cid,COMPONENTS)
            if cid not in mapped and (c['kind']!='class' or not cs):continue
            candidate_ids.append(cid)
            add(iid,cid,'POSSIBLE_BEAN','CANDIDATE',s['evidence'],support+[cid,*[i for role in cs for i in role['support_fact_ids']]],candidate_basis='compiler_assignable_and_framework_role')
        add(owner['id'],iid,'DECLARES_INJECTION','DECLARED',s['evidence'],support)
        if target:add(iid,target['id'],'REQUIRES_TYPE','STATIC_RESOLVED',s['evidence'],support+[target['id']])
        injections.append(dict(id=iid,component_id=owner['id'],component=owner['qualified_name'],subject_id=s['id'],name=o['name'],mode=mode,origin=s['origin'],declared_type=o['declared_type'],declared_type_id=o['target'],dependency_artifact=o['artifact'],annotation_artifact=o['annotation_artifact'],candidate_ids=candidate_ids,binding_status='AMBIGUOUS' if len(candidate_ids)>1 else 'CANDIDATE' if candidate_ids else 'UNRESOLVED',status='DECLARED',evidence=s['evidence'],support_fact_ids=sorted(set(support))))
    result=dict(version='4.1.0-spring-repositories',semantic_fact_digest=report['semantic_audit']['fact_digest'],repositories=mappings,withheld_repositories=withheld,repository_calls=sorted(calls,key=lambda x:x['reference_id']),withheld_repository_calls=sorted(withheld_calls,key=lambda x:(x['repository_id'],x.get('reference_id',''),x.get('file',''),x.get('start_offset_utf16',0))),injection_points=sorted(injections,key=lambda x:x['id']),bean_declarations=sorted(beans,key=lambda x:x['method_id']),relationships=sorted(edges.values(),key=lambda x:x['id']),counts=dict(repositories=len(mappings),withheld_repositories=len(withheld),repository_calls=len(calls),withheld_repository_calls=len(withheld_calls),inherited_repository_calls=sum(x['inherited'] for x in calls),injection_points=len(injections),injection_by_mode=dict(Counter(x['mode'] for x in injections)),injection_binding_status=dict(Counter(x['binding_status'] for x in injections)),bean_declarations=len(beans),relationships=len(edges),by_relationship=dict(Counter(e['kind'] for e in edges.values()))),limitations=['Direct registered Spring Data generic superinterfaces with a project @Entity only; transitive generic repository inheritance, custom implementations, NoRepositoryBean and repository scanning are not modeled.','Repository calls identify the static receiver and declaration, not a runtime proxy or actual database operation. Only explicit member calls with a mapped interface and direct declaration or supported external base are modeled.','Single-constructor and explicit @Autowired field/constructor declarations only on classified production components; simple nongeneric parameter types. Generated constructors anchor to owning source class. Qualifiers, optional injection, profiles, setter injection, @Bean selection and runtime conditions are not modeled. All possible bean edges remain candidates, including unique candidates.','Bean method declarations do not prove registration or binding; external types may have no published candidate. No JPA table/column mapping, query semantics or V2 Relate persistence.'])
    result['digest']=digest(result);return result
