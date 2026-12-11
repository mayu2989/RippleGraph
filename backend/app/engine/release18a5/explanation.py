"""Reuse frozen directional guardrails on the unified graph, including dispatch paths."""
from app.engine import ai_runtime as ai
from app.engine.hybrid import HybridError, SECRET, digest
from app.engine.adaptive17d2 import traversal
from . import pipeline

def explanation_packet(snapshot,node_id,analysis,scenario,depth,limit,question):
    if not isinstance(question,str) or len(question)>1000:raise HybridError('Question limit is 1000 characters')
    if SECRET.search(question):raise HybridError('Possible credential in question')
    if type(limit) is not int or not 1<=limit<=12:raise HybridError('Select 1–12 impact witnesses')
    if analysis=='change':
        r=traversal.change_analyze(snapshot,node_id,'possible',depth,limit); items=r['impacts']
    elif analysis=='failure':
        r=traversal.failure_analyze(snapshot,node_id,scenario,depth,limit); items=r['exposures']
    else:raise HybridError('Unknown explanation analysis')
    def node(n):return {k:n[k] for k in ('id','name','kind','status','layer')}
    def evidence(ev):
        if not isinstance(ev,dict):return {}
        return {k:ev[k] for k in ('file','line','column','end_line','method') if k in ev}
    paths=[]
    for i,item in enumerate(items,1):
        p={'id':f'path-{i}','target':node(item['node']),'hops':item['hops'],
           'confidence':item['confidence'],'steps':[]}
        for k in ('effect','evidence_basis'):
            if k in item:p[k]=item[k]
        for s in item['path']:
            step={k:s[k] for k in ('edge_id','relationship','layer','status','direction')}
            f,t=node(s['from_node']),node(s['to_node'])
            a,b=(f,t) if s['direction']=='forward' else (t,f)
            if (a['id'],b['id'])!=(s['stored_source'],s['stored_target']):
                raise HybridError('Impact witness direction inconsistent with stored edge')
            step.update(dependency_source=a,dependency_target=b,impact_from=f,impact_to=t,evidence=evidence(s['evidence']))
            for k in ('assumption','rationale','conditional','candidate_evidence','effect'):
                if k in s:step[k]=s[k]
            p['steps'].append(step)
        paths.append(p)
    return {'packet_version':'9B-directional-witness-v1','project_id':r['project_id'],'graph_digest':r['graph_digest'],'source_snapshot':r['source_snapshot'],
        'analysis':analysis,'scenario':scenario if analysis=='failure' else None,'root':node(r['root']),
        'question':question,'depth':depth,'limit':limit,'counts':r['counts'],'truncated':r['truncated'],
        'truncation_reasons':r['truncation_reasons'],'paths':paths,'runtime_verified':False,
        'limitations':['Bounded selected paths only; absence of a path is not safety.',
                       'Business context and mitigation are not established by graph connectivity.',
                       'Names and source locations are included, not raw source code.']}


def explain(pid,node_id,analysis='change',scenario='component_error',depth=5,limit=6,question='',review_digest=None,local=False):
    packet=explanation_packet(pipeline.load(pid),node_id,analysis,scenario,depth,limit,question)
    technical=ai.guardrails.technical(packet)
    if local:
        if review_digest is not None:raise HybridError('Local explanation cannot approve AI')
        return {**technical,'storage':'Relate','provider_called':False,'claims':[],'status':'DETERMINISTIC_ONLY'}
    if review_digest is None:return {**ai.review(packet,'explanation'),'technical':technical}
    dest=ai.approve(packet,'explanation',review_digest)
    if not packet['paths']:return {**ai.validate_explanation(packet,{'claims':[]}), 'provider_called':False,'packet':packet,'technical':technical,'reason':'No supported witnesses'}
    try:result=ai.validate_explanation(packet,ai.explanation_provider(packet,dest))
    except HybridError as exc:result={**ai.validate_explanation(packet,{'claims':[]}), 'status':'DETERMINISTIC_FALLBACK','provider_error':str(exc)}
    if digest(pipeline.load(pid))!=packet['graph_digest']:raise HybridError('Graph changed during AI request; preview again')
    return {**result,'provider_called':True,'packet':packet,'technical':technical,'model':dest['model'],'storage':'Relate'}
