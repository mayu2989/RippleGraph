"""Opt-in HTTP candidate overlay. Existing facts and graph are never modified."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json, os, shutil, subprocess, tempfile, re
from .contracts import ContractError, ident
from .inventory import snapshot
from .semantic.audit import audit, digest
from .semantic.typescript import compiler_path

WORKER=Path(__file__).resolve().parents[2]/'workers/http-communication/worker.cjs'
LIMIT=5000

def route_candidates(path,method,routes,*,prefer_specific=True):
    """Return overlapping declared routes; exact literal requests prefer a unique
    most-specific path within one module. Dynamic overlap is not resolved."""
    parts=path.split('/'); hits=[]
    for r in routes:
        if r['http_method'] not in (method,'ANY'):continue
        rp=r['path'].split('/')
        if len(rp)!=len(parts):continue
        param=lambda s:bool(re.fullmatch(r'\{[\w-]+\}',s))
        if any(not(param(s) or re.fullmatch(r'[A-Za-z0-9_~.-]*',s)) for s in rp):continue
        if all(a==b or (a=='{}' and b!='') or (param(b) and a!='') for a,b in zip(parts,rp)):
            hits.append((r,sum(not param(s) for s in rp)))
    if prefer_specific and '{}' not in parts and hits and len({r['module_id'] for r,_ in hits})==1:
        best=max(n for _,n in hits);hits=[(r,n) for r,n in hits if n==best]
    return sorted([r for r,_ in hits],key=lambda r:r['id'])

def declared_routes(report, fact_digest, cross_framework):
    families = [('spring_routes', 'routes')]
    if cross_framework:
        families.extend((('fastapi_architecture', 'endpoints'), ('javascript_architecture', 'endpoints')))
    routes, route_digests = [], {}
    for layer, group in families:
        overlay = report.get(layer)
        if overlay is None:
            continue
        payload = {key: value for key, value in overlay.items() if key != 'digest'}
        if overlay['semantic_fact_digest'] != fact_digest or digest(payload) != overlay['digest']:
            raise ContractError('Route report mismatch')
        if layer != 'spring_routes' and (overlay['project_id'] != report['project_id']
                or overlay['source_snapshot'] != report['source_snapshot']):
            raise ContractError('Route report scope mismatch')
        route_digests[layer] = overlay['digest']
        for route in overlay[group]:
            if layer == 'javascript_architecture' and not route.get('http_match_eligible'):
                continue
            routes.append(route)
    return routes, route_digests


def extract(report,root,wrappers=(),*,cross_framework=False):
    root=Path(root); a=audit(report,root)
    if a['status']!='PASS' or a['fact_digest']!=report.get('semantic_audit',{}).get('fact_digest'):raise ContractError('HTTP overlay requires current audited facts')
    routes, route_digests = declared_routes(report, a['fact_digest'], cross_framework)
    sy={s['id']:s for s in report['symbols']}; files={f['path']:f for f in report['files']}; approved={}
    # Explicitly reviewed wrappers: identity and source digest, not a name heuristic.
    for w in wrappers:
        if set(w)!={'file','qualified_name','sha256','default_method'} or w['default_method'] not in {'GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'}:raise ContractError('Invalid wrapper contract')
        f=files.get(w['file']); matches=[s for s in sy.values() if s['evidence']['file']==w['file'] and s['qualified_name']==w['qualified_name'] and s['kind']=='function' and s['source_set']=='PRODUCTION' and s['language'] in ('TypeScript','JavaScript')]
        if not f or f['sha256']!=w['sha256'] or len(matches)!=1 or matches[0]['id'] in approved:raise ContractError('Wrapper identity or source digest mismatch')
        approved[matches[0]['id']]=w
    refs={}; selected=defaultdict(list); requests=[]; relationships=[]
    for r in report['references']:
        if r['kind']!='CALL' or r['language'] not in ('TypeScript','JavaScript'):continue
        f=files[r['evidence']['file']]; targets=r['target_ids']; w=approved.get(targets[0]) if len(targets)==1 else None
        direct=r['status']=='EXTERNAL' and r['ownership']=='STANDARD_LIBRARY' and r.get('target_qualified_name')=='fetch'
        if not (direct or (w and r['status']=='STATIC_RESOLVED')):continue
        # Underlying transport inside an explicitly reviewed wrapper is not a separate app request.
        if direct and r['caller_id'] in approved:continue
        if f['source_set']!='PRODUCTION':continue
        refs[r['id']]=(r,w);selected[f['path']].append({'id':r['id'],'start':r.get('start_offset_utf16'),'end':r.get('end_offset_utf16'),'default_method':w['default_method'] if w else 'GET'})
    if len(refs)>LIMIT or len(selected)>500 or sum(files[p]['bytes'] for p in selected)>12*1024*1024:raise ContractError('HTTP overlay input limit')
    inputs=[]
    for p,calls in sorted(selected.items()):
        data=(root/p).read_bytes()
        if sha256(data).hexdigest()!=files[p]['sha256']:raise ContractError('Source changed during HTTP extraction')
        inputs.append({'path':p,'text':data.decode('utf8'),'calls':calls})
    rows=[]
    if inputs:
        node=shutil.which('node');compiler=compiler_path()
        if not node or not compiler:raise ContractError('Trusted Node and TypeScript compiler required')
        with tempfile.TemporaryDirectory(prefix='rg-http-') as tmp, tempfile.TemporaryFile() as out:
            p=subprocess.run([node,'--max-old-space-size=512',str(WORKER),str(compiler)],input=json.dumps({'files':inputs}).encode(),stdout=out,stderr=subprocess.DEVNULL,cwd=tmp,env={'PATH':os.defpath,'HOME':tmp,'LANG':'C.UTF-8'},timeout=45)
            out.seek(0);raw=out.read(8*1024*1024+1)
        if p.returncode or len(raw)>8*1024*1024:raise ContractError('HTTP syntax worker failed')
        rows=json.loads(raw)
    if len(rows)!=len(refs) or {x['id'] for x in rows}!=set(refs):raise ContractError('HTTP worker coverage mismatch')
    for x in sorted(rows,key=lambda x:x['id']):
        r,w=refs[x['id']];rid=ident('http-request',report['project_id'],r['id']); hits=[];status='WITHHELD';reason=x.get('reason')
        if not reason:
            hits=route_candidates(x['path'],x['method'],routes,prefer_specific=not cross_framework)
            status='CANDIDATE' if len(hits)==1 and hits[0].get('status')!='AMBIGUOUS' else 'AMBIGUOUS' if hits else 'UNMATCHED'
            reason={'CANDIDATE':'declared_method_and_path_match','AMBIGUOUS':'overlapping_declared_routes','UNMATCHED':'no_supported_declared_route'}[status]
        row={'id':rid,'reference_id':r['id'],'caller_id':r['caller_id'],'wrapper_id':r['target_ids'][0] if w else None,'transport_basis':'OPERATOR_REVIEWED_WRAPPER' if w else 'COMPILER_BOUND_STDLIB_FETCH','wrapper_source_sha256':w['sha256'] if w else None,'path':x.get('path'),'http_method':x.get('method'),'query_present':x.get('query_present'),'dynamic_segments':x.get('dynamic_segments'),'status':status,'reason':reason,'route_ids':[h['id'] for h in hits],'handler_ids':[h['handler_id'] for h in hits],'evidence':r['evidence'],'runtime_verified':False,'verified_impact_allowed':False}
        requests.append(row)
        def edge(source,target,kind,support):
            relationships.append({'id':ident('http-link',rid,source,target,kind),'source':source,'target':target,'kind':kind,'status':'CANDIDATE','evidence':r['evidence'],'support_fact_ids':support,'verified_impact_allowed':False})
        if r['caller_id']:edge(r['caller_id'],rid,'DECLARES_HTTP_REQUEST',[r['id']])
        if status=='CANDIDATE':edge(rid,hits[0]['id'],'POSSIBLE_HTTP_ROUTE',[r['id'],*hits[0].get('support_fact_ids',[])])
    if snapshot(root)[0]!=report['source_snapshot']:raise ContractError('Source changed during HTTP overlay')
    result={'version':'5.0.0-http-communication-subset','project_id':report['project_id'],'source_snapshot':report['source_snapshot'],'semantic_fact_digest':a['fact_digest'],'spring_route_digest':route_digests.get('spring_routes'),'wrapper_contracts':list(wrappers),'requests':requests,'relationships':relationships,'counts':{'requests':len(requests),'by_status':dict(Counter(r['status'] for r in requests)),'relationships':len(relationships),'by_relationship':dict(Counter(r['kind'] for r in relationships))},'limitations':['Relative paths only; literal and whole template segments, literal method options; interpolation must produce a single nonempty safe segment. Query contents, origin, proxy, context path, runtime routing, security and DTO compatibility not verified.','Wrapper semantics explicitly operator-reviewed, not inferred; unregistered wrappers and unresolved calls are outside coverage. Direct compiler-bound global fetch only. Unsupported arguments withheld.','Route matching uses existing supported Spring declarations; withheld routes may affect actual dispatch. Multiple candidates are not traversed. All links remain candidates; no verified impact, persistence or AI promotion.']}
    if cross_framework:
        result['version'] = '14.0.0-cross-framework-http-candidates'
        result['route_digests'] = route_digests
        result['limitations'][-1] = ('Supported Spring, mounted FastAPI and eligible JavaScript endpoints are considered together. '
                                     'Overlapping matches remain ambiguous. Endpoint and request evidence describe possible matches with routing and deployment unresolved.')
    result['digest']=digest(result);return result
