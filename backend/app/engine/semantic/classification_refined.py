"""Phase 3.1: contextual roles and observed interactions, not business-logic guesses."""
from collections import Counter, defaultdict
from .audit import digest
from ..contracts import ident, ContractError
from ..inventory import snapshot
from .classification import MASK, java_offset

VERSION='3.1.0-contextual-roles'
CALLABLE={'function','method','constructor'}
TYPES={'class','interface','record','enum','annotation_type','type'}
CONTEXT_ROLES={'REST_CONTROLLER','WEB_CONTROLLER','APPLICATION_SERVICE','DATA_ACCESS','PERSISTENCE_MODEL','DATACLASS','HTTP_FILTER','AUTHENTICATION_INTEGRATION','MESSAGE_CONFIGURATION','FRAMEWORK_COMPONENT','FRAMEWORK_CONFIGURATION','APPLICATION_ENTRY_CONFIGURATION','EXCEPTION_ADVICE','JSX_COMPONENT','HTTP_HANDLER','MESSAGE_HANDLER','EVENT_LISTENER','HTTP_ROUTE_CANDIDATE','WEBSOCKET_ROUTE_CANDIDATE','HTTP_CLIENT','HTTP_CLIENT_CALLER','MESSAGING_CLIENT'}

def refine(report, root):
    base=report['classification']; sy={s['id']:s for s in report['symbols']}; claims={c['id']:c for c in base['claims']}; direct=defaultdict(list); refs=defaultdict(list)
    for c in claims.values():
        if c['subject_kind']=='symbol':direct[c['subject_id']].append(c)
    for r in report['references']:refs[r['evidence']['file']].append(r)
    rows={}
    def add(s,kind,role,status,evidence,rule,support,parents=(),target=None):
        key=(s,kind,role,status,rule,tuple(support),tuple(parents),target)
        rid=ident('classification-refinement',report['project_id'],*key)
        rows[rid]={'id':rid,'symbol_id':s,'kind':kind,'role':role,'status':status,'evidence':evidence,'rule':rule,'support_fact_ids':list(support),'support_role_claim_ids':list(parents),'related_symbol_id':target}
    # Context is lexical containment, not a new direct role. Stop at nested types.
    for s in sy.values():
        if s['ownership']!='PROJECT' or s['kind'] not in CALLABLE|{'field','variable'}:continue
        owner=sy.get(s['owner_id']); seen=set()
        while owner and owner['id'] not in seen:
            seen.add(owner['id']); contexts=[c for c in direct[owner['id']] if c['role'] in CONTEXT_ROLES]
            if contexts:
                for c in contexts:
                    add(s['id'],'LEXICAL_CONTEXT',c['role'],c['status'],s['evidence'],'lexical_owner_context',[s['id'],owner['id'],*c['support_fact_ids']],[c['id']],owner['id'])
                break
            if owner['kind'] in TYPES:break
            owner=sy.get(owner['owner_id'])
    # Calls are interactions, not proof that the caller is a service/repository.
    for r in report['references']:
        s=sy.get(r['caller_id'])
        if not s or s['origin']!='HANDWRITTEN' or s['kind'] not in CALLABLE or r['kind']!='CALL' or r['status']!='STATIC_RESOLVED' or len(r['target_ids'])!=1:continue
        target=sy[r['target_ids'][0]]
        # A direct role or the immediate class owner's role is sufficient for contextual target classification.
        candidates=direct[target['id']]+direct.get(target['owner_id'],[])
        for c in candidates:
            if c['role'] not in CONTEXT_ROLES or c['status']!='STATIC_RESOLVED':continue
            add(s['id'],'OBSERVED_INTERACTION','CALLS_'+c['role'],'STATIC_RESOLVED',r['evidence'],'resolved_call_to_role_context',[r['id'],target['id'],*c['support_fact_ids']],[c['id']],target['id'])
    # A dataclass decorator call with the exact resolved stdlib target and source location
    # strengthens the candidate, but is not a DTO or persistence-model label.
    for c in claims.values():
        if c['subject_kind']!='symbol' or c['role']!='DATACLASS':continue
        e=c['evidence']; s=sy[c['subject_id']]
        for r in refs[e['file']]:
            x=r['evidence']
            if r['kind']=='CALL' and r['status']=='EXTERNAL' and r['ownership']=='STANDARD_LIBRARY' and r.get('target_qualified_name')=='dataclasses.dataclass' and x['line']==e['line'] and x['column']==e['column']:
                add(s['id'],'ROLE_REFINEMENT','DATACLASS','STATIC_RESOLVED',x,'resolved_dataclass_decorator_call',[s['id'],r['id']],[c['id']]);break
    # Exact, simple @RequestBody T parameter: distinguish boundary use from entity/DTO intent.
    # Generic/qualified/annotated complex parameter forms are deliberately not inferred here.
    for p,rs in refs.items():
        bound=[r for r in rs if r['kind']=='TYPE_USE' and r['status']=='EXTERNAL' and r.get('target_qualified_name')=='org.springframework.web.bind.annotation.RequestBody' and r.get('end_offset_utf16') is not None]
        if not bound:continue
        text=(root/p).read_text(encoding='utf-8'); utf16=text.encode('utf-16-le'); masked=MASK.sub(lambda m:' '*len(m[0]),text)
        for ann in bound:
            handler=sy.get(ann['caller_id']); hc=[c for c in direct.get(ann['caller_id'],[]) if c['role']=='HTTP_HANDLER' and c['status']=='STATIC_RESOLVED']
            if not handler or not hc:continue
            start=ann['end_offset_utf16']
            for r in rs:
                if r['caller_id']!=handler['id'] or r['kind']!='TYPE_USE' or r['status']!='STATIC_RESOLVED' or len(r['target_ids'])!=1 or r.get('start_offset_utf16') is None or r.get('end_offset_utf16') is None or r['start_offset_utf16']<start:continue
                a,b=java_offset(utf16,start),java_offset(utf16,r['start_offset_utf16']); end=java_offset(utf16,r['end_offset_utf16']); target=sy[r['target_ids'][0]]
                if masked[a:b].strip() or target['kind'] not in TYPES:continue
                import re
                if not re.match(r'\s+[A-Za-z_$][\w$]*\s*[,)]',masked[end:]):continue
                add(target['id'],'BOUNDARY_USE','HTTP_REQUEST_BODY_TYPE','STATIC_RESOLVED',r['evidence'],'bound_request_body_parameter',[ann['id'],r['id'],handler['id'],*hc[0]['support_fact_ids']],[hc[0]['id']],handler['id'])
    if snapshot(root)[0]!=report['source_snapshot']:raise ContractError('Source changed during classification refinement')
    ordered=sorted(rows.values(),key=lambda r:r['id']); groups=defaultdict(list)
    for r in ordered:groups[r['symbol_id']].append(r)
    coverage=defaultdict(Counter); unknown=Counter(); symbol_rows=[]
    for s in sorted(sy.values(),key=lambda s:s['id']):
        d=direct[s['id']]; rr=groups[s['id']]; status=lambda xs:'STATIC_RESOLVED' if any(x['status']=='STATIC_RESOLVED' for x in xs) else 'CANDIDATE' if xs else 'UNKNOWN'
        roles=d+[x for x in rr if x['kind']=='ROLE_REFINEMENT']; contextual=[x for x in rr if x['kind']=='LEXICAL_CONTEXT']; observations=[x for x in rr if x['kind'] in {'OBSERVED_INTERACTION','BOUNDARY_USE'}]
        # Explicit denominator: all handwritten project type/callable declarations, including ordinary utilities.
        eligible=s['origin']=='HANDWRITTEN' and s['ownership']=='PROJECT' and s['kind'] in TYPES|CALLABLE
        for group in ('all',s['language']):
            c=coverage[group];c['symbols']+=1;c['generated']+=s['origin']=='GENERATED';c['handwritten']+=s['origin']=='HANDWRITTEN';c['eligible_declarations']+=eligible
            if eligible:
                c['direct_role']+=bool(roles);c['direct_verified']+=status(roles)=='STATIC_RESOLVED';c['context_only']+=not roles and bool(contextual);c['interaction_only']+=not roles and not contextual and bool(observations);c['no_role_or_context_or_interaction']+=not roles and not contextual and not observations
        if eligible and not roles and not contextual and not observations:unknown[(s['language'],s['kind'],s['source_set'])]+=1
        symbol_rows.append({'symbol_id':s['id'],'eligible_declaration':eligible,'direct_status':status(roles),'context_status':status(contextual),'interaction_status':status(observations),'refinement_ids':[x['id'] for x in rr],'business_criticality':'UNKNOWN'})
    return {'version':VERSION,'semantic_fact_digest':base['semantic_fact_digest'],'base_classification_digest':base['digest'],'digest':digest([ordered,symbol_rows]),'coverage':{k:dict(v) for k,v in sorted(coverage.items())},'unknown_eligible_by_kind':[{'language':k[0],'kind':k[1],'source_set':k[2],'count':v} for k,v in sorted(unknown.items())],'counts_by_kind':dict(Counter(x['kind'] for x in ordered)),'counts_by_status':dict(Counter(x['status'] for x in ordered)),'claims':ordered,'symbols':symbol_rows,'limitations':['Coverage denominator is handwritten project callable/type declarations, not a ground-truth set of architecturally important symbols.','Lexical role context is not a direct role; generated context is retained but excluded from coverage. Observed calls to role-bearing targets do not establish business logic.','Request-body use is not proof of DTO intent. Only simple compiler-bound request-body parameters are recognized; response DTO, Python route verification and independent precision/recall remain open.','No inferred business criticality or runtime behavior.']}
