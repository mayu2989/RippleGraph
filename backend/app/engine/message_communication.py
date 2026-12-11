"""Bounded reviewed messaging overlay; no execution, runtime proof or graph mutation."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import re
from .contracts import ContractError, ident
from .inventory import snapshot
from .semantic.audit import audit, digest

VERSION='5.1.0-reviewed-message-communication'
ROLES={'ENDPOINT':'addEndpoint','APP_PREFIX':'setApplicationDestinationPrefixes','BROKER_PREFIX':'enableSimpleBroker','USER_PREFIX':'setUserDestinationPrefix','HANDLER':'MessageMapping','CLIENT_SEND':'publish','CLIENT_SUBSCRIBE':'subscribe','SERVER_SEND':'convertAndSend','SERVER_USER_SEND':'convertAndSendToUser','EVENT_PUBLISH':'publishEvent','EVENT_LISTENER':'EventListener'}
ANNOTATIONS={'HANDLER','EVENT_LISTENER'}
CONFIG={'ENDPOINT','APP_PREFIX','BROKER_PREFIX','USER_PREFIX'}
EVENTS={'EVENT_PUBLISH','EVENT_LISTENER'}

def require(ok,message):
    if not ok: raise ContractError(message)

def path_ok(s):
    return isinstance(s,str) and len(s)<=512 and s.startswith('/') and not s.endswith('/') and '//' not in s and all(x not in ('.','..') and re.fullmatch(r'[A-Za-z0-9_~.-]*(?:\{\})?[A-Za-z0-9_~.-]*',x) and x for x in s[1:].split('/'))

def within(path,prefix):
    return path.startswith(prefix+'/')

def extract(report,root,contracts):
    root=Path(root); a=audit(report,root)
    require(a['status']=='PASS' and a['fact_digest']==report.get('semantic_audit',{}).get('fact_digest'),'Messaging overlay requires current audited facts')
    require(isinstance(contracts,list) and len(contracts)<=1000,'Messaging contract limit')
    files={f['path']:f for f in report['files']};sy={s['id']:s for s in report['symbols']};refs=defaultdict(list)
    for r in report['references']:
        e=r['evidence'];refs[(e['file'],e['line'],r['kind'],r['spelling'].rsplit('.',1)[-1])].append(r)
    sites=[]; edges=[]; seen=set(); cache={}; groups=defaultdict(list)
    for c in contracts:
        require(isinstance(c,dict) and set(c)=={'scope','role','file','line','sha256','quotes','values'},'Invalid messaging contract fields')
        scope,role,p,line=c['scope'],c['role'],c['file'],c['line'];values=c['values'];quotes=c['quotes']
        require(isinstance(scope,str) and bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,80}',scope)) and role in ROLES,'Invalid messaging scope or role')
        require(isinstance(line,int) and not isinstance(line,bool) and line>0 and isinstance(quotes,list) and 1<=len(quotes)<=10 and all(isinstance(q,str) and len(q)<=2000 for q in quotes),'Invalid messaging anchor')
        require(isinstance(values,list) and 1<=len(values)<=8 and (role=='BROKER_PREFIX' or len(values)==1) and all(isinstance(v,str) for v in values) and len(set(values))==len(values),'Invalid messaging values')
        require(all(re.fullmatch(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+',v) for v in values) if role in EVENTS else all(path_ok(v) for v in values),'Unsupported messaging destination')
        require(role not in CONFIG or all('{}' not in v for v in values),'Dynamic broker config unsupported')
        f=files.get(p);require(f and f['source_set']=='PRODUCTION' and f['sha256']==c['sha256'],'Messaging source hash or scope mismatch')
        if p not in cache:
            data=(root/p).read_bytes();require(sha256(data).hexdigest()==f['sha256'],'Messaging source changed');cache[p]=data.decode('utf8').splitlines()
        require(cache[p][line-1:line-1+len(quotes)]==quotes and ROLES[role] in quotes[0],'Messaging source anchor mismatch')
        key=(p,line,role);require(key not in seen,'Duplicate messaging site');seen.add(key)
        hits=refs[(p,line,'TYPE_USE' if role in ANNOTATIONS else 'CALL',ROLES[role])]
        r=hits[0] if len(hits)==1 else None
        owner=sy.get(r['caller_id']) if r else None
        # Reviewed syntax may be retained even when external libraries are unresolved;
        # no link is emitted without a unique existing caller identity.
        eligible=bool(owner and owner['source_set']=='PRODUCTION' and owner['evidence']['file']==p)
        rid=ident('message-site',report['project_id'],scope,p,str(line),role)
        row={'id':rid,'scope':scope,'role':role,'values':values,'source_sha256':c['sha256'],'source_quotes':quotes,'evidence':r['evidence'] if r else {'file':p,'line':line,'column':1,'end_line':line+len(quotes)-1,'method':'reviewed_source_anchor'},'reference_id':r['id'] if r else None,'caller_id':owner['id'] if eligible else None,'binding_status':r['status'] if r else 'UNRESOLVED','target_qualified_name':r.get('target_qualified_name') if r else None,'status':'CANDIDATE' if eligible else 'WITHHELD','reason':'reviewed_contract_not_runtime_proof' if eligible else 'unique_reference_and_caller_not_available','runtime_verified':False,'verified_impact_allowed':False}
        sites.append(row);groups[scope].append(row)
    def edge(s,t,kind,basis,config=()):
        edges.append({'id':ident('message-link',s['id'],t,kind),'source':s['caller_id'] if kind=='DECLARES_MESSAGE_SITE' else s['id'],'target':t,'kind':kind,'status':'CANDIDATE','evidence':s['evidence'],'support_fact_ids':sorted({x['reference_id'] for x in [s,*basis,*config] if x['reference_id']}),'support_site_ids':sorted({x['id'] for x in [s,*basis,*config]}),'runtime_verified':False,'verified_impact_allowed':False})
    for s in sites:
        if s['caller_id']:edge(s,s['id'],'DECLARES_MESSAGE_SITE',[])
    for scope,rows in sorted(groups.items()):
        by=defaultdict(list)
        for s in rows:
            if s['status']=='CANDIDATE':by[s['role']].append(s)
        # Require one unambiguous reviewed config for broker routing; events are independent.
        cfg=[x for k in sorted(CONFIG) for x in by[k]]
        if all(len(by[k])==1 for k in CONFIG):
            app=by['APP_PREFIX'][0]['values'][0];user=by['USER_PREFIX'][0]['values'][0];broker=by['BROKER_PREFIX'][0]['values']
            for s in by['CLIENT_SEND']:
                hits=[h for h in by['HANDLER'] if s['values'][0]==app+h['values'][0]]
                if len(hits)==1:edge(s,hits[0]['id'],'POSSIBLE_STOMP_HANDLER',hits,cfg)
            for s in by['SERVER_SEND']+by['SERVER_USER_SEND']:
                raw=s['values'][0]
                if not any(within(raw,b) for b in broker):continue
                dest=user+raw if s['role']=='SERVER_USER_SEND' else raw
                for t in by['CLIENT_SUBSCRIBE']:
                    if t['values'][0]==dest:edge(s,t['id'],'POSSIBLE_STOMP_DELIVERY',[t],cfg)
        for s in by['EVENT_PUBLISH']:
            for t in by['EVENT_LISTENER']:
                if s['values']==t['values']:edge(s,t['id'],'POSSIBLE_APPLICATION_EVENT_DELIVERY',[t])
    require(snapshot(root)[0]==report['source_snapshot'],'Source changed during messaging overlay')
    sites.sort(key=lambda x:x['id']);edges.sort(key=lambda x:x['id'])
    out={'version':VERSION,'project_id':report['project_id'],'source_snapshot':report['source_snapshot'],'semantic_fact_digest':a['fact_digest'],'contract_digest':digest(contracts),'sites':sites,'relationships':edges,'counts':{'sites':len(sites),'by_role':dict(Counter(s['role'] for s in sites)),'by_status':dict(Counter(s['status'] for s in sites)),'relationships':len(edges),'by_relationship':dict(Counter(e['kind'] for e in edges))},'limitations':['Explicit operator-reviewed source contracts, not automatic messaging discovery. Exact quote and audited reference/caller identity are checked; transport semantics, configuration scope and event type values are operator assertions, not compiler-proven interpretations.','Exact normalized destination patterns only; {} denotes reviewed interpolation, not a proof of equal runtime values. Broker origin, wildcard/overlap, authentication, recipient identity, lifecycle and delivery are not verified. User destinations require matching user prefix and broker prefix.','Event type matching uses reviewed fully qualified names, not runtime dispatch or inheritance. All edges are candidates, excluded from verified impact. Missing callers withheld; unregistered communication sites outside coverage.']}
    out['digest']=digest(out);return out
