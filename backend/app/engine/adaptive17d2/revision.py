"""Call-site-specific potential dispatch overlay. Original CALLS and frozen graph unchanged."""
from collections import defaultdict,Counter
from copy import deepcopy
from pathlib import Path
import tempfile
from app.engine.inventory import snapshot,inventory
from app.engine.contracts import ident
from app.engine.semantic.audit import digest
from app.graph import project_graph_v2 as graph
from . import java,python
VERSION='17D2-v1'; LAYER='adaptive_dispatch'; TIER='POTENTIAL_DISPATCH_CANDIDATE'

def reconcile(root,parent,snap,rows,observations,coverage):
    before=digest(parent);pid=parent['project_id'];out=deepcopy(parent);ns={n['id']:n for n in out['nodes']};es={e['id']:e for e in out['relationships']};hashes={p:h for p,_,h in rows};symbols=defaultdict(list);calls=defaultdict(list);refs=defaultdict(list)
    def loc(e):return (e.get('file'),e.get('line'),e.get('column'),e.get('end_line'))
    for n in ns.values():
        f=n['fact'];e=n['evidence']
        if n['layer']=='semantic' and n['kind'] in {'method','function','class'} and f.get('source_set')=='PRODUCTION' and f.get('origin')=='HANDWRITTEN':symbols[(f.get('language'),*loc(e),f.get('name'),f.get('module_id'))].append(n)
        if n['kind']=='reference' and f.get('kind')=='CALL':refs[(f.get('caller_id'),*loc(e))].append(n)
    for e in es.values():
        if e['layer']=='semantic' and e['relationship']=='CALLS':calls[(e['source'],*loc(e['evidence']))].append(e)
    def mapped(a,lang):
        end=a['end_line']-(lang=='Java' and a['end_column']==1);hits=symbols[(lang,a['file'],a['line'],a['column'],end,a['name'],a['module_id'])];return hits[0] if len(hits)==1 else None
    def annotate(a):
        if a['file'] not in hashes:raise ValueError('unknown source anchor')
        return {**a,'file_sha256':hashes[a['file']]}
    counts=Counter();decisions=[];emitted=[];classified=set();seen=set()
    def obs(o,state,**detail):
        site=annotate(o['site']);payload=dict(version=VERSION,kind='DISPATCH_OBSERVATION',snapshot_sha256=snap['sha256'],site=site,provider=o['provider'],family=o['family'],state=state,classification=o['classification'],caller=annotate(o['caller']),declaration=annotate(o['declaration']),implementations=[annotate(x) for x in o['implementations']],runtime_verified=False,**detail)
        for k in ('receiver_basis','receiver','hierarchy'):
            if k in o:payload[k]=annotate(o[k]) if k=='receiver' else [annotate(x) for x in o[k]] if k=='hierarchy' else o[k]
        for x in payload['implementations']:
            if 'implementation_hierarchy' in x:x['implementation_hierarchy']=[annotate(a) for a in x['implementation_hierarchy']]
        oid='dispatch-observation:'+digest(payload);ns[oid]=dict(id=oid,kind='analysis_observation',name=state,status='OBSERVATION',layer=LAYER,evidence={**site,'method':'bounded_dispatch_observation'},fact=dict(id=oid,**payload));counts[state]+=1;decisions.append(dict(observation_id=oid,**payload));return oid
    for o in sorted(observations,key=lambda x:(x['site']['file'],x['site']['line'],x['site']['column'],x['site']['end_column'])):
        lang=o['language'];site=o['site'];a=mapped(o['caller'],lang);b=mapped(o['declaration'],lang);k=(lang,*loc(site),site['end_column'])
        if k in seen:raise ValueError('duplicate dispatch site')
        seen.add(k)
        if not a or not b or a['kind'] not in {'method','function'} or b['kind']!='method':obs(o,'UNMAPPED_DECLARATION');continue
        loc_key=(a['id'],*loc(site));rr=refs[loc_key];matches=calls[loc_key]
        # A shared start line is not a unique call. Use the full reference span and exactly one declared target.
        exact=[r for r in rr if r['fact'].get('end_offset_utf16')==site.get('end_utf16') and r['fact'].get('start_offset_utf16')==site.get('start_utf16')] if lang=='Java' else [r for r in rr if r['fact'].get('end_column')==site['end_column']]
        if len(rr)!=1 or len(exact)!=1 or len(matches)!=1 or matches[0]['target']!=b['id'] or matches[0]['status'] not in {'STATIC_RESOLVED','CANDIDATE'} or exact[0]['status']=='AMBIGUOUS':obs(o,'CALL_DECLARATION_NOT_UNIQUELY_SUPPORTED',caller_id=a['id'],declaration_id=b['id']);continue
        call=matches[0];targets=[];unmapped=False
        for x in o['implementations']:
            m=mapped(x,lang)
            if not m or m['kind']!='method' or m['id']==b['id'] or m['fact'].get('has_implementation') is False:unmapped=True;continue
            targets.append(m)
        if unmapped or len({m['id'] for m in targets})!=len(targets):obs(o,'IMPLEMENTATION_MAPPING_INCOMPLETE',call_edge_id=call['id'],caller_id=a['id'],declaration_id=b['id']);continue
        classified.add(call['id']);cls=o['classification']
        if cls=='VIRTUAL':cls='VIRTUAL_SINGLE_KNOWN_OVERRIDE' if len(targets)==1 else 'VIRTUAL_MULTIPLE_KNOWN_OVERRIDES' if targets else 'VIRTUAL_NO_KNOWN_OVERRIDE'
        state='CANDIDATES_EMITTED' if targets and o['classification']=='VIRTUAL' else 'NO_DISPATCH_CANDIDATE'
        oid=obs(o,state,call_edge_id=call['id'],caller_id=a['id'],declaration_id=b['id'],dispatch_class=cls,known_implementation_ids=[m['id'] for m in targets],binding_status='NOT_ESTABLISHED')
        if state!='CANDIDATES_EMITTED':continue
        for m in targets:
            eid=ident('potential-dispatch',pid,call['id'],m['id']);ev={**site,'method':'callsite_bounded_dispatch'};fact=dict(id=eid,source=a['id'],target=m['id'],kind='POTENTIAL_DISPATCH',status='CANDIDATE',tier=TIER,call_edge_id=call['id'],declaration_id=b['id'],dispatch_class=cls,binding_status='NOT_ESTABLISHED',support_fact_ids=[oid,call['id'],a['id'],b['id'],m['id']],evidence=ev,runtime_verified=False,assumptions=['receiver has an applicable runtime type','override is selected at this call site','external implementations and runtime configuration are not exhaustively known'])
            if eid in es:raise ValueError('duplicate dispatch edge')
            e=dict(id=eid,source=a['id'],target=m['id'],relationship='POTENTIAL_DISPATCH',status='CANDIDATE',layer=LAYER,evidence=ev,fact=fact,verified_impact_allowed=False);es[eid]=e;emitted.append(e);counts['ADDED_DISPATCH_CANDIDATE']+=1
    # Include all unclassified CALLS in frontier. Not a statement of missing implementations.
    frontier=[dict(call_edge_id=e['id'],caller_id=e['source'],declaration_id=e['target'],site=e['evidence'],reason='DISPATCH_NOT_ANALYZED_OR_NOT_UNIQUELY_SUPPORTED') for e in es.values() if e['layer']=='semantic' and e['relationship']=='CALLS' and e['id'] not in classified]
    counts['UNCLASSIFIED_CALLS']=len(frontier)
    if len(ns)>graph.MAX_NODES or len(es)>graph.MAX_EDGES:raise ValueError('graph budget')
    ns['@v2-project:'+pid]['fact']['dispatch_revision']=dict(version=VERSION,parent_graph_digest=before,counts=dict(counts),coverage=coverage,runtime_verified=False)
    out['nodes']=sorted(ns.values(),key=lambda n:n['id']);out['relationships']=sorted(es.values(),key=lambda e:e['id'])
    if digest(parent)!=before:raise ValueError('parent mutated')
    return out,dict(version=VERSION,counts=dict(counts),coverage=coverage,decisions=decisions,predictions=[dict(edge=e,review='NOT_REVIEWED') for e in emitted],unclassified_calls=frontier,parent_graph_digest=before,candidate_graph_digest=digest(out),source_snapshot=snap,runtime_verified=False,provider_called=False)

def prepare(root,parent):
    snap,rows=snapshot(root);meta=next(n['fact'] for n in parent['nodes'] if n['id']=='@v2-project:'+parent['project_id'])
    if meta['source_snapshot']!=snap or meta.get('dispatch_revision') or any(n['layer']=='hybrid' or n['status']=='AI_INFERRED' for n in parent['nodes']+parent['relationships']):raise ValueError('fresh deterministic parent required')
    files,mods=inventory(parent['project_id'],rows);p,pc=python.collect(root,files,mods,parent['project_id'],snap);j,jc=java.collect(root,files);g,r=reconcile(root,parent,snap,rows,p+j,pc+jc)
    if snapshot(root)[0]!=snap:raise ValueError('source changed')
    return g,r

def persist_shadow(pid,baseline,candidate):
    with graph.LOCK:
        path=graph.store_path(pid);root=path.parent/'source';original=digest(baseline)
        if digest(graph.load(pid))!=original:raise ValueError('baseline changed')
        folder=Path(tempfile.mkdtemp(prefix='adaptive-17d2-',dir=path.parent));target=folder/'graph.rl';h=graph.persist(target,candidate,root)
        with graph.connection(target,True) as c:back=graph.read_graph(c,pid)
        if h!=digest(candidate) or digest(back)!=h or digest(graph.load(pid))!=original:raise ValueError('persistence mismatch')
        return target,h
