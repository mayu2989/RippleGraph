"""Source-only TypeScript declaration channel. Same compiler, different query; not independent corroboration."""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
import json, os, shutil, subprocess, tempfile, time
from pathlib import Path
from app.engine.inventory import snapshot, inventory
from app.engine.contracts import ident
from app.engine.semantic.typescript import compiler_path
from app.engine.semantic.audit import digest
from app.engine.adaptive.provider import observation
from app.graph import project_graph_v2 as graph

WORKER=Path(__file__).resolve().parents[3]/'workers/adaptive17c3/declarations.cjs'
MAX_BYTES=12*1024**2; MAX_FILES=600; MAX_MODULES=12; MAX_OUTPUT=32*1024**2; MAX_WALL=180
LANGUAGES={'JavaScript','TypeScript'}


def _run(payload,compiler,node,timeout):
    with tempfile.TemporaryDirectory(prefix='rg17c3-') as wd, tempfile.TemporaryFile() as out:
        try:
            p=subprocess.run([node,'--max-old-space-size=768',str(WORKER),str(compiler)],input=json.dumps(payload).encode(),cwd=wd,env={'PATH':os.defpath,'HOME':wd,'TMPDIR':wd,'LANG':'C.UTF-8'},stdout=out,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        except subprocess.TimeoutExpired:return None,'TIMEOUT'
        if p.returncode:return None,'WORKER_FAILURE_OR_BUDGET'
        if out.tell()>MAX_OUTPUT:return None,'OUTPUT_LIMIT'
        out.seek(0)
        try:return json.load(out),None
        except (UnicodeError,ValueError):return None,'INVALID_OUTPUT'


def discover(root,base,snap,rows,*,wall=MAX_WALL):
    if not 0<wall<=MAX_WALL:raise ValueError('invalid wall budget')
    files,modules=inventory(base['project_id'],rows);groups=defaultdict(list)
    for f in files:
        if f.language in LANGUAGES:groups[f.module_id].append(f)
    compiler=compiler_path();node=shutil.which('node');result=[];reports=[];start=time.monotonic()
    hashes={p:h for p,_,h in rows}
    def text(p):
        raw=(root/p).read_bytes()
        if sha256(raw).hexdigest()!=hashes[p]:raise ValueError('source changed')
        return raw.decode('utf-8')
    for i,(mid,group) in enumerate(sorted(groups.items())):
        m=next(m for m in modules if m['id']==mid);cfg=(Path(m['root'])/'tsconfig.json').as_posix();cfg=cfg if cfg in hashes else None
        report={'module_id':mid,'files':len(group),'config':cfg,'observed_sites':0};remain=wall-(time.monotonic()-start)
        reason=None
        if i>=MAX_MODULES or len(group)>MAX_FILES or sum(f.bytes for f in group)>MAX_BYTES:reason='SOURCE_BUDGET'
        elif remain<=0:reason='TOTAL_WALL_LIMIT'
        elif not compiler or not node:reason='COMPILER_UNAVAILABLE'
        if reason:reports.append(dict(report,status=reason));continue
        try:
            source=[{'path':f.path,'text':text(f.path)} for f in group];paths=[f['path'] for f in source]
            if cfg:
                cfgtext=text(cfg)
                if len(cfgtext.encode())>1024*1024:raise ValueError('config budget')
                source.append({'path':cfg,'text':cfgtext})
            raw,err=_run({'files':source,'sources':paths,'config':cfg},compiler,node,min(75,remain))
        except UnicodeError:raw,err=None,'SOURCE_ENCODING'
        if err:reports.append(dict(report,status=err));continue
        info={'name':'typescript-declaration-query','version':raw['version'],'compiler_sha256':sha256(compiler.read_bytes()).hexdigest(),'config_sha256':digest({'module_root':m['root'],'config':hashes.get(cfg),'query':'unique_named_declaration','profile':raw['config_status']})}
        # Unsupported config is diagnostic only: do not infer a binding using a different profile.
        publish=raw['config_status'] not in {'UNSUPPORTED_CONFIG','INVALID_CONFIG'}
        report.update(status='COMPLETE' if publish and not raw['failed'] else 'PARTIAL',observed_sites=len(raw['observations']),config_status=raw['config_status'],failed_files=raw['failed'],counts=raw['counts'],provider=info)
        reports.append(report)
        if not publish:continue
        allowed=set(paths);seen=set()
        for row in raw['observations']:
            s=row['site'];a=row['owner'];b=row['target'];k=(s['file'],s['start_utf16'],s['end_utf16'])
            if k in seen or any(x['file'] not in allowed for x in (s,a,*([b] if b else []))):raise ValueError('invalid worker site or module')
            seen.add(k)
            result.append(observation(info,snap['sha256'],hashes,'DECL_REF',s,owner={**a,'file_sha256':hashes[a['file']]},targets=[{**b,'file_sha256':hashes[b['file']]}] if b else [],resolution=row['resolution'],assumptions=['named source declaration, not validated invocation or runtime dispatch','same TypeScript compiler family as baseline'],runtime_verified=False))
    return result,{'modules':reports,'status':'COMPLETE' if reports and all(r['status']=='COMPLETE' for r in reports) else 'NOT_APPLICABLE' if not reports else 'PARTIAL','files':sum(len(x) for x in groups.values()),'observed_sites':sum(r['observed_sites'] for r in reports),'published_observations':len(result),'runtime_verified':False}


def reconcile(root,baseline,snap,rows,observations):
    """Use exact source identity, never qualified-name matching alone. Preserve baseline bytes."""
    out=deepcopy(baseline);pid=out['project_id'];base_sha=digest(baseline)
    nodes={n['id']:n for n in out['nodes']};edges={e['id']:e for e in out['relationships']};hashes={p:h for p,_,h in rows};declarations=defaultdict(list);references=defaultdict(list);calls=defaultdict(list)
    for n in nodes.values():
        ev=n['evidence'];f=n['fact']
        if n['layer']!='semantic' or f.get('language') not in LANGUAGES:continue
        if n['kind'] in {'method','function','field'}:declarations[(ev.get('file'),ev.get('line'),ev.get('column'),ev.get('end_line'),n['kind'],f.get('name'))].append(n['id'])
        elif n['kind']=='reference' and f.get('kind')=='CALL':references[(ev.get('file'),f.get('start_offset_utf16'),f.get('end_offset_utf16'))].append(n)
    for e in edges.values():
        if e['layer']=='semantic' and e['relationship']=='CALLS':calls[(e['source'],e['target'])].append(e)
    texts={};spans={}
    def validate_span(s):
        file=s['file'];h=hashes.get(file)
        if not h:raise ValueError('unbound source file')
        if file not in texts:
            raw=(root/file).read_bytes()
            if sha256(raw).hexdigest()!=h:raise ValueError('stale source')
            t=raw.decode();texts[file]=t.encode('utf-16-le');spans[file]={}
        raw=texts[file];a,b=s['start_utf16'],s['end_utf16']
        if type(a)!=int or type(b)!=int or not 0<=a<b<=len(raw)//2:raise ValueError('invalid UTF16 span')
        def pos(offset):
            if offset not in spans[file]:
                prefix=raw[:2*offset].decode('utf-16-le');line=prefix.count('\n')+1;column=len(prefix.rsplit('\n',1)[-1].encode())+1;spans[file][offset]=(line,column)
            return spans[file][offset]
        if pos(a)!=(s['line'],s['column']) or pos(b)!=(s['end_line'],s['end_column']):raise ValueError('coordinate mismatch')
    def mapped(s):
        validate_span(s)
        if hashes[s['file']]!=s['file_sha256']:raise ValueError('stale declaration')
        hits=declarations[(s['file'],s['line'],s['column'],s['end_line'],s['kind'],s['name'])]
        return hits[0] if len(hits)==1 else None
    counts=Counter();decisions=[];seen=set()
    for o in sorted(observations,key=lambda o:o['obs_id']):
        s=o['site'];validate_span(s);key=(s['file'],s['start_utf16'],s['end_utf16'])
        if key in seen or o['snapshot_sha256']!=snap['sha256'] or o['file_sha256']!=hashes[s['file']] or o['runtime_verified'] is not False or o['obs_id']!='observation:'+digest({k:v for k,v in o.items() if k!='obs_id'}):raise ValueError('duplicate or invalid observation')
        seen.add(key);owner=o['owner']
        if owner['file']!=s['file'] or not owner['start_utf16']<=s['start_utf16']<s['end_utf16']<=owner['end_utf16'] or not owner['body']:raise ValueError('call site outside executable owner')
        for declaration in (owner,*o['targets']):
            if declaration['callable_field']!=(declaration['kind']=='field') or (declaration['callable_field'] and not declaration['body']):raise ValueError('invalid callable identity')
        a=mapped(owner);targets=[mapped(t) for t in o['targets']];b=targets[0] if len(targets)==1 else None
        detail={};ref=references.get(key,[])
        if o['resolution']!='UNIQUE_LOCAL_DECLARATION' or not a or not b:decision='UNRESOLVED_OR_UNMAPPED'
        elif len(ref)!=1:decision='UNMAPPED_OR_AMBIGUOUS_REFERENCE'
        else:
            r=ref[0];f=r['fact'];prior=f.get('caller_id');prior_targets=f.get('target_ids') or []
            detail={'provider_target':b,'caller_id':a,'reference_id':r['id']}
            if prior and prior!=a:decision='CALLER_IDENTITY_CONFLICT'
            elif f.get('status')=='STATIC_RESOLVED' and prior_targets and set(prior_targets)!={b}:
                decision='CONFLICT_WITHHELD'
                # Only exact reference-derived edge can be downgraded in the shadow.
                for t in prior_targets:
                    eid=ident('relationship',r['id'],a,t)
                    if eid in edges:edges[eid]['status']='AMBIGUOUS';edges[eid]['fact']['status']='AMBIGUOUS';edges[eid]['fact']['adaptive_conflict_observation']=o['obs_id']
            elif ident('relationship',r['id'],a,b) in edges:decision='AGREEMENT'
            else:
                eid=ident('adaptive-declaration-call',pid,o['obs_id'],a,b);ev={**s,'method':'adaptive_typescript_declaration'};q=['declaration_not_dispatch','invocation_not_verified','shared_compiler_family']
                if o['owner']['callable_field'] or o['targets'][0]['callable_field']:q.append('callable_field_declaration')
                fact=dict(id=eid,source=a,target=b,kind='CALLS',status='CANDIDATE',evidence=ev,channels=[o['obs_id']],qualifiers=q,tier='CANDIDATE_PROVIDER',runtime_verified=False)
                edges[eid]=dict(id=eid,source=a,target=b,relationship='CALLS',status='CANDIDATE',layer='semantic',evidence=ev,fact=fact,verified_impact_allowed=False)
                decision='ADDED_CALL_CANDIDATE';detail['edge_id']=eid
        counts[decision]+=1;decisions.append(dict(obs_id=o['obs_id'],decision=decision,**detail))
        nid=o['obs_id'];
        if nid in nodes:raise ValueError('duplicate observation node')
        nodes[nid]=dict(id=nid,kind='analysis_observation',name='DECL_REF',status='OBSERVATION',layer='adaptive_observations',evidence={**s,'method':'adaptive_typescript_observation'},fact={**o,'decision':decision,**detail})
    if len(nodes)>graph.MAX_NODES or len(edges)>graph.MAX_EDGES:raise ValueError('graph budget')
    out['nodes']=sorted(nodes.values(),key=lambda n:n['id']);out['relationships']=sorted(edges.values(),key=lambda e:e['id']);nodes['@v2-project:'+pid]['fact']['adaptive_revision']=dict(version='17C3-ts-v1',baseline_graph_digest=base_sha,counts=dict(counts),runtime_verified=False,no_automatic_promotion=True)
    if digest(baseline)!=base_sha:raise ValueError('baseline mutated')
    return out,dict(counts=dict(counts),decisions=decisions,baseline_graph_digest=base_sha,candidate_graph_digest=digest(out),runtime_verified=False)


def prepare(root,baseline,*,wall=MAX_WALL):
    snap,rows=snapshot(root);m=next(n['fact'] for n in baseline['nodes'] if n['id']=='@v2-project:'+baseline['project_id'])
    if m['source_snapshot']!=snap or m.get('adaptive_revision'):raise ValueError('original deterministic baseline required')
    if any(n['layer']=='hybrid' or n['status']=='AI_INFERRED' for n in baseline['nodes']+baseline['relationships']):raise ValueError('AI baseline forbidden')
    obs,summary=discover(root,baseline,snap,rows,wall=wall);out,report=reconcile(root,baseline,snap,rows,obs)
    if snapshot(root)[0]!=snap:raise ValueError('source changed during analysis')
    return out,dict(report,source_snapshot=snap,provider_summary=summary,provider_called=False)


def persist_shadow(pid,baseline,candidate):
    with graph.LOCK:
        path=graph.store_path(pid);root=path.parent/'source'
        if digest(graph.load(pid))!=digest(baseline):raise ValueError('baseline changed before persistence')
        folder=Path(tempfile.mkdtemp(prefix='adaptive-17c3-ts-',dir=path.parent));target=folder/'graph.rl'
        sha=graph.persist(target,candidate,root)
        if sha!=digest(candidate) or digest(graph.load(pid))!=digest(baseline):raise ValueError('candidate or baseline mismatch')
        return target,sha


def load_shadow(pid,path,expected):
    with graph.LOCK:
        p=Path(path);base=graph.store_path(pid)
        if p.is_symlink() or p.parent.is_symlink() or not p.is_file() or p.resolve().parent.parent!=base.parent.resolve() or p.name!='graph.rl' or not p.parent.name.startswith('adaptive-17c3-ts-'):raise ValueError('invalid shadow location')
        with graph.connection(p,True) as conn:result=graph.read_graph(conn,pid)
        m=next(n['fact'] for n in result['nodes'] if n['id']=='@v2-project:'+pid)
        if digest(result)!=expected or snapshot(base.parent/'source')[0]!=m['source_snapshot'] or digest(graph.load(pid))!=m['adaptive_revision']['baseline_graph_digest']:raise ValueError('stale or mismatched revision')
        return result
