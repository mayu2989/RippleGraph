"""Local, explicit shadow revision runner. No external AI or source execution."""
import json,os,sys,subprocess,tempfile
from pathlib import Path
from app.engine.inventory import snapshot
from app.engine.semantic.audit import digest
from app.graph import project_graph_v2 as graph
from . import provider,routes,reconcile

def verify_frozen(root):
    from hashlib import sha256
    raw=(root/'docs/v2/RELEASE-MANIFEST.json').read_bytes()
    if sha256(raw).hexdigest()!='1477e3fcdf5d67b75677461512e77c425099c50885bb32099b4d053fc38e3c0b':raise ValueError('expected exact 14E manifest')
    entries=json.loads(raw)['sha256']
    if len(entries)!=312:raise ValueError('manifest count')
    for n,h in entries.items():
        p=root/n
        if p.is_symlink() or not p.resolve().is_relative_to(root.resolve()) or sha256(p.read_bytes()).hexdigest()!=h:raise ValueError('frozen file mismatch: '+n)
    return len(entries)

def discover(root,rows,snap):
    py=[r for r in rows if r[0].endswith('.py')]
    if not py:return {'provider':None,'observations':[],'counts':{},'call_sites':0,'failed_files':[]}
    # Separate process, isolated Python startup, clean cwd, minimal environment. Not an OS sandbox.
    with tempfile.TemporaryDirectory(prefix='rg-adaptive-worker-') as wd:
        args=[sys.executable,'-I',str(Path(provider.__file__).resolve())]
        env={'PATH':os.defpath,'HOME':wd,'TMPDIR':wd,'LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'}
        result=subprocess.run(args,input=json.dumps({'root':str(root.resolve()),'files':py,'snapshot':snap['sha256']}),text=True,capture_output=True,cwd=wd,env=env,timeout=150,check=False)
        if result.returncode or len(result.stdout.encode())>32*1024*1024:raise ValueError('provider failed or exceeded output budget')
        return json.loads(result.stdout)

def prepare(root,baseline):
    snap,rows=snapshot(root);meta=next(n['fact'] for n in baseline['nodes'] if n['id']=='@v2-project:'+baseline['project_id'])
    if meta['source_snapshot']!=snap:raise ValueError('source snapshot mismatch')
    if any(n['layer']=='hybrid' or n['status']=='AI_INFERRED' for n in baseline['nodes']) or any(e['layer']=='hybrid' or e['status']=='AI_INFERRED' for e in baseline['relationships']):raise ValueError('deterministic baseline required')
    p=discover(root,rows,snap);r=routes.collect(root,baseline,snap,rows);candidate,report=reconcile.reconcile(root,baseline,snap,rows,p,r)
    if snapshot(root)[0]!=snap:raise ValueError('source changed')
    return candidate,dict(report,source_snapshot=snap,provider_summary={k:v for k,v in p.items() if k!='observations'},route_diagnostics=r['withheld'],provider_called=False)

def persist_shadow(pid,baseline,candidate):
    with graph.LOCK:
        path=graph.store_path(pid);root=path.parent/'source'
        if digest(graph.load(pid))!=digest(baseline):raise ValueError('baseline changed before persistence')
        folder=Path(tempfile.mkdtemp(prefix='adaptive-17a-',dir=path.parent));target=folder/'graph.rl'
        sha=graph.persist(target,candidate,root)
        if sha!=digest(candidate):raise ValueError('candidate readback mismatch')
        if digest(graph.load(pid))!=digest(baseline):raise ValueError('baseline changed after persistence')
        return target,sha

def load_shadow(pid,path,expected_digest):
    with graph.LOCK:
        p=Path(path);base=graph.store_path(pid);root=base.parent/'source'
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(base.parent.resolve()) or p.name!='graph.rl' or not p.parent.name.startswith('adaptive-17a-'):raise ValueError('invalid shadow location')
        with graph.connection(p,True) as conn:result=graph.read_graph(conn,pid)
        m=next(n['fact'] for n in result['nodes'] if n['id']=='@v2-project:'+pid)
        if digest(result)!=expected_digest or snapshot(root)[0]!=m['source_snapshot'] or digest(graph.load(pid))!=m['adaptive_revision']['baseline_graph_digest']:raise ValueError('stale or mismatched candidate revision')
        return result
