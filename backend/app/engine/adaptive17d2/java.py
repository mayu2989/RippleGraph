"""Bounded same-compiler override observations; exact source anchors, not runtime dispatch."""
import base64,hashlib,os,shutil,subprocess,tempfile,time
from collections import defaultdict
from pathlib import Path
from app.engine.adaptive17c3b.java_declarations import span
WORKER=Path(__file__).resolve().parents[3]/'workers/adaptive17d2/Dispatch.java'
def collect(root,files):
    groups=defaultdict(list);out=[];coverage=[];start=time.monotonic()
    for f in files:
        if f.language=='Java' and f.source_set=='PRODUCTION':groups[f.module_id].append(f)
    java=shutil.which('java')
    for mid,fs in sorted(groups.items()):
        report=dict(language='Java',module_id=mid,files=len(fs),scope='production',family='javac');coverage.append(report)
        remain=120-(time.monotonic()-start)
        if not java or len(fs)>500 or sum(f.bytes for f in fs)>12*1024**2 or remain<=0:
            report.update(status='PARTIAL',reason='UNAVAILABLE_OR_BUDGET');continue
        texts={}
        with tempfile.TemporaryDirectory(prefix='rg-dispatch-') as wd,tempfile.TemporaryFile() as stdout:
            p=Path(wd);src=p/'source';src.mkdir();empty=p/'empty';empty.mkdir()
            try:
                for f in fs:
                    raw=(root/f.path).read_bytes()
                    if hashlib.sha256(raw).hexdigest()!=f.sha256:raise ValueError('stale source')
                    texts[f.path]=raw.decode('utf-8');dest=src/f.path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
                r=subprocess.run([java,'-Xmx384m','-XX:ActiveProcessorCount=2','--class-path',str(empty),str(WORKER),str(src),str(empty)],cwd=p,env={'PATH':os.defpath,'HOME':wd,'TMPDIR':wd,'LANG':'C.UTF-8'},stdout=stdout,stderr=subprocess.DEVNULL,timeout=min(75,remain))
                if r.returncode or stdout.tell()>8*1024**2:raise RuntimeError('WORKER_FAILURE_OR_OUTPUT_LIMIT')
                stdout.seek(0);records=[[base64.b64decode(x,validate=True).decode() for x in l.split(b'\t')] for l in stdout.read().splitlines()]
                calls={};impl=defaultdict(list);seen={};summary=None
                def anchor(f,a,b,name):return dict(span(f,texts[f],int(a),int(b)),name=name,module_id=mid)
                for x in records:
                    if x[0]=='FILE' and len(x)==3 and x[1] in texts and x[1] not in seen:seen[x[1]]=x[2]
                    elif x[0]=='SUMMARY' and len(x)==3 and summary is None:summary=x
                    elif x[0]=='CALL' and len(x)==13:
                        _,f,a,b,oa,ob,on,t,ta,tb,tn,mode,n=x;k=(f,a,b)
                        if k in calls:raise ValueError('duplicate call')
                        calls[k]=dict(site=span(f,texts[f],int(a),int(b)),caller=anchor(f,oa,ob,on),declaration=anchor(t,ta,tb,tn),classification=mode,expected=int(n),family='javac',provider='javac-elements-overrides',language='Java')
                    elif x[0]=='IMPL' and len(x)==8:
                        _,f,a,b,t,ta,tb,tn=x;impl[(f,a,b)].append(anchor(t,ta,tb,tn))
                    else:raise ValueError('invalid worker row')
                if set(seen)!=set(texts) or summary is None or not set(impl)<=set(calls):raise ValueError('incomplete worker')
                for k,c in calls.items():
                    if len(impl[k])!=c.pop('expected'):raise ValueError('incomplete candidate set')
                    c['implementations']=impl[k]
                out.extend(calls.values());report.update(status='PARTIAL' if int(summary[2]) or any(v!='ANALYZED' for v in seen.values()) else 'ANALYZED_BOUNDED',compiler_errors=int(summary[2]),worker_version=summary[1],worker_sha256=hashlib.sha256(WORKER.read_bytes()).hexdigest(),observed_calls=len(calls))
            except (subprocess.TimeoutExpired,RuntimeError,UnicodeError,KeyError,ValueError) as e:
                report.update(status='PARTIAL',reason=type(e).__name__,detail=str(e)[:160])
    return out,coverage
