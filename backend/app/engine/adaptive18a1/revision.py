"""Actual semantic pass: preserve old graph, add source-root-aware CALLS candidates."""
from collections import Counter,defaultdict
from copy import deepcopy
from pathlib import Path
from hashlib import sha256
from app.engine.contracts import ProjectContext,ident,validate
from app.engine.inventory import inventory,snapshot
from app.engine.semantic.audit import digest
from app.engine.semantic.python_refined import RefinedPythonAdapter
from app.graph import project_graph_v2 as graph
from .roots import discover

VERSION='18A1-v1'
class RootAwareAdapter(RefinedPythonAdapter):
    name='python-source-root-aware'
    def __init__(self,aliases):self.aliases=aliases
    def mark_attribute_overrides(self):
        # Keep canonical module and declaration identities; add only proven
        # unique alias lookup entries. Existing src conventions are preserved.
        for mid,aliases in self.aliases.items():
            for name,path in aliases.items():
                scope=self.scopes.get(path); key=(mid,name)
                if not scope:continue
                existing=self.modules.get(key,[])
                if existing and existing!=[scope]:
                    # A collision in the frozen adapter's src convention also
                    # invalidates this alias. Do not select by path preference.
                    self.modules[key]=list(dict.fromkeys([*existing,scope]));continue
                self.modules[key]=[scope]
        super().mark_attribute_overrides()


def prepare(root,parent):
    root=Path(root).resolve(); snap,rows=snapshot(root);pid=parent['project_id'];before=digest(parent)
    meta=next(n['fact'] for n in parent['nodes'] if n['id']=='@v2-project:'+pid)
    if meta['source_snapshot']!=snap or meta.get('root_revision') or any(n['status']=='AI_INFERRED' or n['layer']=='hybrid' for n in parent['nodes']+parent['relationships']):raise ValueError('fresh deterministic parent required')
    files,modules=inventory(pid,rows);py=[f for f in files if f.language=='Python' and f.source_set=='PRODUCTION'];texts={}
    if len(py)>500 or sum(f.bytes for f in py)>8*1024**2:raise ValueError('Python root discovery budget')
    for f in py:
        raw=(root/f.path).read_bytes()
        if sha256(raw).hexdigest()!=f.sha256:raise ValueError('source changed')
        texts[f.path]=raw
    aliases,roots=discover(root,py,modules,texts)
    ctx=ProjectContext(pid,snap['sha256'],tuple(files),tuple(modules));adapter=RootAwareAdapter(aliases)
    # Include all Python source sets in the frozen scope analyzer so test or
    # example declarations cannot disappear and silently alter binding decisions.
    allpy=[f for f in files if f.language=='Python']
    def read(f):
        raw=(root/f.path).read_bytes()
        if sha256(raw).hexdigest()!=f.sha256:raise ValueError('source changed')
        return raw
    batches=adapter.analyze_project(ctx,allpy,read)
    facts=validate(list(batches.values()),files,modules)
    out=deepcopy(parent);ns={n['id']:n for n in out['nodes']};es={e['id']:e for e in out['relationships']}; oldsite=defaultdict(list);counts=Counter();decisions=[]
    def loc(e):return (e.get('file'),e.get('line'),e.get('column'),e.get('end_line'))
    for e in es.values():
        if e['relationship'] in {'CALLS','CONSTRUCTS'}:oldsite[(e['source'],*loc(e['evidence']))].append(e)
    refs={r['id']:r for r in facts['references'] if r['kind']=='CALL' and r['status']=='STATIC_RESOLVED'}
    new_edges={e['id']:e for e in facts['relationships'] if e['kind']=='CALLS'}
    prod={f.path:f for f in py}
    for r in sorted(refs.values(),key=lambda r:r['id']):
        a=r['caller_id'];targets=r['target_ids'];ev=r['evidence'];old=ns.get(r['id']);state=None
        if not a or len(targets)!=1:continue
        b=targets[0];an=ns.get(a);bn=ns.get(b);e=new_edges.get(ident('relationship',r['id'],a,b))
        if not an or not bn or not e or an['kind'] not in {'function','method'} or bn['kind'] not in {'function','method'}:continue
        af=an['fact'];bf=bn['fact'];mid=af.get('module_id')
        if mid not in aliases or bf.get('module_id')!=mid or ev['file'] not in prod or bn['evidence']['file'] not in prod:continue
        if not old or old['kind']!='reference' or old['fact'].get('caller_id')!=a or old['fact'].get('end_column')!=r.get('end_column') or loc(old['evidence'])!=loc(ev):state='UNMAPPED_REFERENCE'
        else:
            prior=oldsite[(a,*loc(ev))]
            if prior: state='AGREEMENT' if all(x['target']==b for x in prior) else 'EXISTING_SITE_WITHHELD'
            elif old['status']!='UNRESOLVED':state='NON_UNRESOLVED_REFERENCE_WITHHELD'
            else:
                state='ADDED_ROOT_AWARE_CALL';eid=ident('root-aware-call',pid,r['id'],a,b); evidence={**ev,'method':'python_root_aware_scope_binding'}
                fact=dict(id=eid,source=a,target=b,kind='CALLS',status='CANDIDATE',evidence=evidence,resolution_method='python_root_aware_scope_binding',tier='SOURCE_ROOT_CANDIDATE',root_evidence={'module_id':mid,'roots':roots[mid]['roots'],'status':roots[mid]['status'],'proof_digest':digest(roots[mid])},support_fact_ids=[r['id'],a,b],runtime_verified=False)
                es[eid]=dict(id=eid,source=a,target=b,relationship='CALLS',status='CANDIDATE',layer='semantic',evidence=evidence,fact=fact,verified_impact_allowed=False)
        counts[state]+=1;decisions.append(dict(reference_id=r['id'],caller=a,target=b,site=ev,state=state))
    if len(es)>graph.MAX_EDGES:raise ValueError('graph budget')
    ns['@v2-project:'+pid]['fact']['root_revision']=dict(version=VERSION,parent_digest=before,roots=roots,counts=dict(counts),runtime_verified=False)
    out['nodes']=sorted(ns.values(),key=lambda n:n['id']);out['relationships']=sorted(es.values(),key=lambda e:e['id'])
    if digest(parent)!=before or snapshot(root)[0]!=snap:raise ValueError('parent/source changed')
    return out,dict(version=VERSION,roots=roots,counts=dict(counts),decisions=decisions,parsed_files={k:v.status for k,v in batches.items()},source_snapshot=snap,parent_digest=before,candidate_digest=digest(out),runtime_verified=False)
