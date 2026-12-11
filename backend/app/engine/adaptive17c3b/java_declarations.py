"""Conservative Java declaration candidates. Source-only, same compiler family."""
import base64,hashlib,os,shutil,subprocess,tempfile,time
from collections import Counter,defaultdict
from copy import deepcopy
from pathlib import Path
from app.engine.inventory import snapshot,inventory
from app.engine.semantic.audit import digest
from app.engine.contracts import ident
from app.engine.adaptive.provider import observation
from app.graph import project_graph_v2 as graph
WORKER=Path(__file__).resolve().parents[3]/'workers/adaptive17c3b/JavaDeclarations.java'
MAX_WALL=180; MAX_BYTES=12*1024**2; MAX_FILES=500; MAX_OUTPUT=8*1024**2

def span(file,text,a,b):
    raw=text.encode('utf-16-le')
    if not 0<=a<b<=len(raw)//2:raise ValueError('invalid span')
    def pos(i):
        p=raw[:2*i].decode('utf-16-le');return p.count('\n')+1,len(p.rsplit('\n',1)[-1].encode())+1
    l,c=pos(a);el,ec=pos(b);return dict(file=file,start_utf16=a,end_utf16=b,line=l,column=c,end_line=el,end_column=ec)

def _run(root,files,texts,java,timeout):
    with tempfile.TemporaryDirectory(prefix='rg-java-decl-') as wd,tempfile.TemporaryFile() as out:
        p=Path(wd);src=p/'source';src.mkdir();empty=p/'empty';empty.mkdir()
        for f in files:
            dest=src/f.path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(texts[f.path].encode())
        try:
            r=subprocess.run([java,'-Xmx512m','-XX:ActiveProcessorCount=2','--class-path',str(empty),str(WORKER),str(src),str(empty)],cwd=p,env={'PATH':os.defpath,'HOME':wd,'TMPDIR':wd,'LANG':'C.UTF-8'},stdout=out,stderr=subprocess.DEVNULL,timeout=timeout)
        except subprocess.TimeoutExpired:return None,'TIMEOUT'
        if r.returncode or out.tell()>MAX_OUTPUT:return None,'WORKER_FAILURE_OR_BUDGET'
        out.seek(0)
        try:return [[base64.b64decode(x,validate=True).decode() for x in line.split(b'\t')] for line in out.read(MAX_OUTPUT+1).splitlines()],None
        except (ValueError,UnicodeError):return None,'INVALID_OUTPUT'

def discover(root,base,snap,rows,wall=MAX_WALL):
    if not 0<wall<=MAX_WALL:raise ValueError('invalid wall budget')
    files,_=inventory(base['project_id'],rows);groups=defaultdict(list);hashes={p:h for p,_,h in rows};texts={};reports=[];obs=[];start=time.monotonic();java=shutil.which('java')
    for f in files:
        if f.language=='Java':groups[f.module_id].append(f)
    for i,(mid,group) in enumerate(sorted(groups.items())):
        for scope in ('main','test'):
            selected=[f for f in group if (f.source_set=='TEST')==(scope=='test')];visible=group if scope=='test' else selected
            if not selected:continue
            report=dict(module_id=mid,scope=scope,files=len(selected));remaining=wall-(time.monotonic()-start);reason=None
            if i>=12 or len(visible)>MAX_FILES or sum(f.bytes for f in visible)>MAX_BYTES:reason='SOURCE_BUDGET'
            elif not java:reason='COMPILER_UNAVAILABLE'
            elif remaining<=0:reason='TOTAL_WALL_LIMIT'
            if reason:reports.append(dict(report,status=reason));continue
            try:
                for f in visible:
                    raw=(root/f.path).read_bytes()
                    if hashlib.sha256(raw).hexdigest()!=hashes[f.path]:raise ValueError('stale source')
                    texts[f.path]=raw.decode('utf-8')
            except UnicodeError:reports.append(dict(report,status='SOURCE_ENCODING'));continue
            raw,err=_run(root,visible,texts,java,min(75,remaining))
            if err:reports.append(dict(report,status=err));continue
            allowed={f.path for f in visible};owners={f.path for f in selected};coverage={};summary=None;pending=[]
            for r in raw:
                if len(r)==3 and r[0]=='FILE' and r[1] in allowed and r[1] not in coverage:coverage[r[1]]=r[2]
                elif len(r)==3 and r[0]=='SUMMARY' and summary is None:summary=r
                elif len(r)==11 and r[0]=='CANDIDATE' and r[1] in allowed and r[7] in allowed:pending.append(r)
                else:raise ValueError('invalid Java worker row')
            if set(coverage)!=allowed or not summary:raise ValueError('incomplete Java worker protocol')
            info=dict(name='javac-unique-receiver-declaration',version=summary[2],worker_sha256=hashlib.sha256(WORKER.read_bytes()).hexdigest(),config_sha256=digest([mid,scope,'source-only','no-processors']))
            added=0
            for _,f,a,b,oa,ob,on,t,ta,tb,tn in pending:
                if f not in owners:continue
                if coverage[f]!='ANALYZED' or coverage[t]!='ANALYZED':continue
                s=span(f,texts[f],int(a),int(b));owner=span(f,texts[f],int(oa),int(ob));target=span(t,texts[t],int(ta),int(tb));owner.update(name=on,file_sha256=hashes[f]);target.update(name=tn,file_sha256=hashes[t]);obs.append(observation(info,snap['sha256'],hashes,'DECL_REF',s,owner=owner,targets=[target],resolution='UNIQUE_RECEIVER_DECLARATION',assumptions=['unresolved argument attribution','declaration not invocation or runtime dispatch','shared javac compiler family'],runtime_verified=False));added+=1
            reports.append(dict(report,status='COMPLETE' if all(v=='ANALYZED' for v in coverage.values()) else 'PARTIAL',compiler_visited_sites=int(summary[1]),published_observations=added,provider=info,failed_files=[k for k,v in coverage.items() if v!='ANALYZED']))
    return obs,dict(status='COMPLETE' if reports and all(r['status']=='COMPLETE' for r in reports) else 'PARTIAL' if reports else 'NOT_APPLICABLE',modules=reports,published_observations=len(obs),runtime_verified=False)

def reconcile(root,base,snap,rows,obs):
    original=digest(base);out=deepcopy(base);pid=base['project_id'];ns={n['id']:n for n in out['nodes']};es={e['id']:e for e in out['relationships']};hashes={p:h for p,_,h in rows};refs=defaultdict(list);decls=defaultdict(list);texts={}
    for n in ns.values():
        f=n['fact'];e=n['evidence']
        if n['layer']!='semantic' or f.get('language')!='Java':continue
        if n['kind']=='reference' and f.get('kind')=='CALL':refs[(e['file'],f.get('start_offset_utf16'),f.get('end_offset_utf16'))].append(n)
        elif n['kind'] in {'method','constructor'} and f.get('origin')=='HANDWRITTEN':decls[(e['file'],e['line'],e['column'],e['end_line'],f['name'])].append(n)
    def valid(s):
        f=s['file']
        if f not in texts:
            raw=(root/f).read_bytes()
            if hashes.get(f)!=hashlib.sha256(raw).hexdigest():raise ValueError('stale source')
            texts[f]=raw.decode('utf-8')
        actual=span(f,texts[f],s['start_utf16'],s['end_utf16'])
        if any(s[k]!=v for k,v in actual.items()):raise ValueError('coordinate mismatch')
    def mapped(s):
        valid(s)
        if s['file_sha256']!=hashes[s['file']]:raise ValueError('stale declaration')
        # javac baseline uses inclusive end line; convert exclusive offset.
        last=span(s['file'],texts[s['file']],s['start_utf16'],s['end_utf16'])['end_line']
        if s['end_column']==1:last-=1
        hits=decls[(s['file'],s['line'],s['column'],last,s['name'])];return hits[0] if len(hits)==1 else None
    counts=Counter();decisions=[];seen=set()
    for o in sorted(obs,key=lambda x:x['obs_id']):
        s=o['site'];valid(s);key=(s['file'],s['start_utf16'],s['end_utf16'])
        if key in seen or o['snapshot_sha256']!=snap['sha256'] or o['file_sha256']!=hashes[s['file']] or o['runtime_verified'] is not False or o['obs_id']!='observation:'+digest({k:v for k,v in o.items() if k!='obs_id'}):raise ValueError('invalid observation')
        seen.add(key);owner=o['owner'];targets=o['targets'];detail={}
        if owner['file']!=s['file'] or not owner['start_utf16']<=s['start_utf16']<s['end_utf16']<=owner['end_utf16']:raise ValueError('invalid owner')
        a=mapped(owner);b=mapped(targets[0]) if len(targets)==1 else None;rr=refs[key]
        if not a or not b or len(rr)!=1:decision='UNMAPPED_OR_AMBIGUOUS'
        else:
            r=rr[0]['fact'];aa=a['id'];bb=b['id'];detail=dict(caller_id=aa,provider_target=bb,reference_id=r['id'])
            if r.get('caller_id')!=aa or a['fact']['module_id']!=b['fact']['module_id'] or (a['fact'].get('source_set')!='TEST' and b['fact'].get('source_set')=='TEST'):decision='IDENTITY_CONFLICT_WITHHELD'
            elif r['status']!='UNRESOLVED':decision='AGREEMENT' if r.get('target_ids')==[bb] else 'EXISTING_BINDING_WITHHELD'
            elif any(e['source']==aa and e['target']==bb and e['relationship']=='CALLS' and e['evidence'].get('file')==s['file'] and e['evidence'].get('line')==s['line'] and e['evidence'].get('column')==s['column'] for e in es.values()):decision='EXISTING_EDGE'
            else:
                eid=ident('adaptive-java-call',pid,o['obs_id'],aa,bb);ev={**s,'method':'adaptive_java_declaration'};fact=dict(id=eid,source=aa,target=bb,kind='CALLS',status='CANDIDATE',evidence=ev,channels=[o['obs_id']],qualifiers=['declaration_not_dispatch','unresolved_argument_attribution','shared_compiler_family'],tier='CANDIDATE_PROVIDER',runtime_verified=False);es[eid]=dict(id=eid,source=aa,target=bb,relationship='CALLS',status='CANDIDATE',layer='semantic',evidence=ev,fact=fact,verified_impact_allowed=False);decision='ADDED_CALL_CANDIDATE';detail['edge_id']=eid
        counts[decision]+=1;decisions.append(dict(obs_id=o['obs_id'],decision=decision,**detail));ns[o['obs_id']]=dict(id=o['obs_id'],kind='analysis_observation',name='DECL_REF',status='OBSERVATION',layer='adaptive_observations',evidence={**s,'method':'adaptive_java_observation'},fact={**o,'decision':decision,**detail})
    if len(ns)>graph.MAX_NODES or len(es)>graph.MAX_EDGES:raise ValueError('graph budget')
    ns['@v2-project:'+pid]['fact']['adaptive_revision']=dict(version='17C3-java-v1',baseline_graph_digest=original,counts=dict(counts),runtime_verified=False,no_automatic_promotion=True);out['nodes']=sorted(ns.values(),key=lambda n:n['id']);out['relationships']=sorted(es.values(),key=lambda e:e['id'])
    if digest(base)!=original:raise ValueError('baseline mutated')
    return out,dict(counts=dict(counts),decisions=decisions,baseline_graph_digest=original,candidate_graph_digest=digest(out),runtime_verified=False)

def prepare(root,base,wall=MAX_WALL):
    snap,rows=snapshot(root);m=next(n['fact'] for n in base['nodes'] if n['id']=='@v2-project:'+base['project_id'])
    if m['source_snapshot']!=snap or m.get('adaptive_revision') or any(n['layer']=='hybrid' or n['status']=='AI_INFERRED' for n in base['nodes']+base['relationships']):raise ValueError('original deterministic baseline required')
    obs,s=discover(root,base,snap,rows,wall);out,r=reconcile(root,base,snap,rows,obs)
    if snapshot(root)[0]!=snap:raise ValueError('source changed during analysis')
    return out,dict(r,source_snapshot=snap,provider_summary=s,provider_called=False)
def persist_shadow(pid,baseline,candidate):
    with graph.LOCK:
        path=graph.store_path(pid);root=path.parent/'source'
        if digest(graph.load(pid))!=digest(baseline):raise ValueError('baseline changed before persistence')
        folder=Path(tempfile.mkdtemp(prefix='adaptive-17c3-java-',dir=path.parent));target=folder/'graph.rl'
        sha=graph.persist(target,candidate,root)
        if sha!=digest(candidate) or digest(graph.load(pid))!=digest(baseline):raise ValueError('candidate or baseline mismatch')
        return target,sha


def load_shadow(pid,path,expected):
    with graph.LOCK:
        p=Path(path);base=graph.store_path(pid)
        if p.is_symlink() or p.parent.is_symlink() or not p.is_file() or p.resolve().parent.parent!=base.parent.resolve() or p.name!='graph.rl' or not p.parent.name.startswith('adaptive-17c3-java-'):raise ValueError('invalid shadow location')
        with graph.connection(p,True) as conn:result=graph.read_graph(conn,pid)
        m=next(n['fact'] for n in result['nodes'] if n['id']=='@v2-project:'+pid)
        if digest(result)!=expected or snapshot(base.parent/'source')[0]!=m['source_snapshot'] or digest(graph.load(pid))!=m['adaptive_revision']['baseline_graph_digest']:raise ValueError('stale or mismatched revision')
        return result
