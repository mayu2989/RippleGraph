"""Resource-budgeted shadow revision. Trusted operator only; not an OS sandbox."""
import json,os,sys,subprocess,tempfile,time,signal
from collections import Counter
from pathlib import Path
from app.engine.inventory import snapshot
from app.engine.semantic.audit import digest
from app.graph import project_graph_v2 as graph
from ..adaptive import routes,revision as old
from ..adaptive.provider import key
from . import index,reconcile

BATCH_CALLS=600
MAX_WALL=300
MAX_BATCH_WALL=75
MAX_BATCHES=40
MAX_RESULT=24*1024**2

def batches(calls,budget=BATCH_CALLS):
    if not 1<=budget<=BATCH_CALLS:raise ValueError('invalid batch budget')
    # Stable deterministic work partition; keep file locality where possible.
    keys=sorted(calls)
    return [keys[i:i+budget] for i in range(0,len(keys),budget)]

def run_worker(root,py,snap,assigned,timeout):
    with tempfile.TemporaryDirectory(prefix='rg17c-worker-') as wd:
        env={'PATH':os.defpath,'HOME':wd,'TMPDIR':wd,'LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'}
        args=[sys.executable,'-I',str(Path(__file__).with_name('worker.py').resolve())]
        with tempfile.TemporaryFile() as stdout,tempfile.TemporaryFile() as stderr:
            p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=stdout,stderr=stderr,cwd=wd,env=env,start_new_session=True)
            try:p.communicate(json.dumps({'root':str(root.resolve()),'files':py,'snapshot':snap['sha256'],'assigned':assigned}).encode(),timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid,signal.SIGKILL);p.communicate();return None,'BATCH_TIMEOUT'
            if p.returncode:return None,'BATCH_WORKER_FAILED'
            if stdout.tell()>MAX_RESULT:return None,'BATCH_OUTPUT_LIMIT'
            stdout.seek(0)
            try:return json.load(stdout),None
            except (ValueError,UnicodeError):return None,'BATCH_INVALID_OUTPUT'

def discover(root,rows,snap,indexed,*,wall=MAX_WALL,batch_size=BATCH_CALLS,runner=run_worker):
    if not 0<wall<=MAX_WALL:raise ValueError('invalid wall budget')
    py=[r for r in rows if r[0].endswith('.py')];defs,calls,texts,parse_failures=indexed
    schedule=batches(calls,batch_size);done=set();out=[];info=None;reports=[];counts=Counter();skipped={};started=time.monotonic()
    for i,assigned in enumerate(schedule):
        remain=wall-(time.monotonic()-started)
        if i>=MAX_BATCHES or remain<=0:
            reason='BATCH_COUNT_LIMIT' if i>=MAX_BATCHES else 'TOTAL_WALL_LIMIT';skipped.update({k:reason for k in assigned});reports.append({'batch':i,'assigned':len(assigned),'observed':0,'status':reason});continue
        result,error=runner(root,py,snap,assigned,min(remain,MAX_BATCH_WALL))
        if error:
            skipped.update({k:error for k in assigned});reports.append({'batch':i,'assigned':len(assigned),'observed':0,'status':error});continue
        if info is not None and info!=result['provider']:raise ValueError('provider fingerprint changed between batches')
        info=result['provider']
        if sorted(result['index_failed_files'])!=sorted(parse_failures):raise ValueError('worker index mismatch')
        allowed=set(assigned);seen=set()
        for o in result['observations']:
            k=key(o['site'])
            if k not in allowed or k in seen or k in done or o['provider']!=info:raise ValueError('duplicate or out-of-batch observation')
            seen.add(k);out.append(o);counts[o['resolution']]+=1
        done.update(seen)
        for k in allowed-seen:skipped[k]=result['file_errors'].get(k[0],'WORKER_OMISSION')
        reports.append({'batch':i,'assigned':len(assigned),'observed':len(seen),'status':'COMPLETE' if seen==allowed else 'PARTIAL'})
    if done.intersection(skipped) or done.union(skipped)!=set(calls):raise ValueError('work accounting mismatch')
    status='COMPLETE' if not skipped and not parse_failures and not counts['RESOLVER_ERROR'] else 'PARTIAL'
    return {'provider':info,'observations':out,'counts':dict(counts),'status':status,'python_files':len(py),'parsed_files':len(texts),'call_sites':len(calls),'observed_sites':len(done),'skipped_sites':len(skipped),'skipped_by_reason':dict(Counter(skipped.values())),'skipped_locations':[dict(site=calls[k]['site'],reason=v) for k,v in sorted(skipped.items())],'parse_failed_files':parse_failures,'batches':reports,'budget':{'source_bytes':index.MAX_SOURCE_BYTES,'ast_nodes':index.MAX_AST_NODES,'call_sites':index.MAX_CALLS,'batch_calls':batch_size,'max_batches':MAX_BATCHES,'wall_seconds':wall,'batch_wall_seconds':MAX_BATCH_WALL,'worker_memory_bytes':2*1024**3},'runtime_verified':False}

def prepare(root,baseline,*,wall=MAX_WALL,batch_size=BATCH_CALLS):
    snap,rows=snapshot(root);meta=next(n['fact'] for n in baseline['nodes'] if n['id']=='@v2-project:'+baseline['project_id'])
    if meta['source_snapshot']!=snap or meta.get('adaptive_revision'):raise ValueError('original deterministic baseline required')
    if any(n['layer']=='hybrid' or n['status']=='AI_INFERRED' for n in baseline['nodes']) or any(e['layer']=='hybrid' or e['status']=='AI_INFERRED' for e in baseline['relationships']):raise ValueError('deterministic baseline required')
    indexed=index.source_index(root,[r for r in rows if r[0].endswith('.py')]);p=discover(root,rows,snap,indexed,wall=wall,batch_size=batch_size)
    r=routes.collect(root,baseline,snap,rows) if any(x[0].endswith('.py') for x in rows) else {'observations':[],'counts':{},'withheld':[],'profiles':{}}
    candidate,report=reconcile.reconcile(root,baseline,snap,rows,p,r,indexed=indexed)
    if snapshot(root)[0]!=snap:raise ValueError('source changed')
    summary={k:v for k,v in p.items() if k!='observations'}
    m=next(n['fact']['adaptive_revision'] for n in candidate['nodes'] if n['id']=='@v2-project:'+baseline['project_id']);m['provider_coverage']=summary
    return candidate,dict(report,source_snapshot=snap,provider_summary=summary,route_diagnostics=r['withheld'],provider_called=False,candidate_graph_digest=digest(candidate))

def persist_shadow(pid,baseline,candidate):
    with graph.LOCK:
        path=graph.store_path(pid);root=path.parent/'source'
        if digest(graph.load(pid))!=digest(baseline):raise ValueError('baseline changed before persistence')
        folder=Path(tempfile.mkdtemp(prefix='adaptive-17c1-',dir=path.parent));target=folder/'graph.rl'
        sha=graph.persist(target,candidate,root)
        if sha!=digest(candidate) or digest(graph.load(pid))!=digest(baseline):raise ValueError('candidate or baseline mismatch')
        return target,sha

def load_shadow(pid,path,expected_digest):
    with graph.LOCK:
        p=Path(path);base=graph.store_path(pid);root=base.parent/'source'
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(base.parent.resolve()) or p.name!='graph.rl' or not p.parent.name.startswith('adaptive-17c1-'):raise ValueError('invalid shadow location')
        with graph.connection(p,True) as conn:result=graph.read_graph(conn,pid)
        m=next(n['fact'] for n in result['nodes'] if n['id']=='@v2-project:'+pid)
        if digest(result)!=expected_digest or snapshot(root)[0]!=m['source_snapshot'] or digest(graph.load(pid))!=m['adaptive_revision']['baseline_graph_digest']:raise ValueError('stale or mismatched revision')
        return result
