"""Graph-derived technical witnesses; LLM text never becomes a technical fact."""
from .hybrid import HybridError, SECRET

KINDS = ('BUSINESS_HYPOTHESIS', 'RECOMMENDATION')
FIELDS = {'kind','text','path_ids','target_id','edge_id','dependency_source_id','dependency_target_id'}


def technical(packet):
    results=[]
    for path in packet['paths']:
        steps=[]
        for step in path['steps']:
            a,b=step['dependency_source'],step['dependency_target']
            f,t=step['impact_from'],step['impact_to']
            steps.append({**step, 'dependency_statement':f"{a['name']} --{step['relationship']}--> {b['name']}",
                          'impact_statement':f"{f['name']} -> {t['name']} (impact traversal; {step['direction']})"})
        effect=path.get('effect','CHANGE_REVIEW')
        results.append({'path_id':path['id'],'target':path['target'],'effect':effect,'confidence':path['confidence'],
                        'text':f"{path['target']['name']}: {effect.replace('_',' ').lower()}; {path['confidence'].replace('_',' ').lower()}. Review the cited path and assumptions; actual breakage or outage is not established.",
                        'steps':steps,'status':'GRAPH_DERIVED','runtime_verified':False})
    return {'root':packet['root'],'graph_digest':packet['graph_digest'],'analysis':packet['analysis'],
            'scenario':packet['scenario'],'counts':packet['counts'],'truncated':packet['truncated'],
            'truncation_reasons':packet['truncation_reasons'],'technical_paths':results,'runtime_verified':False,
            'limitations':packet['limitations']}


def validate(packet,response):
    if not isinstance(response,dict) or set(response)!={'claims'} or not isinstance(response['claims'],list) or len(response['claims'])>8:
        raise HybridError('Expected up to eight structured AI hypotheses or recommendations')
    paths={p['id']:p for p in packet['paths']}; accepted=[]; rejected=[]
    for i,c in enumerate(response['claims']):
        def reject(reason):rejected.append({'index':i,'reason':reason})
        if not isinstance(c,dict) or set(c)!=FIELDS:
            reject('Unexpected claim fields; free-text technical explanations are not accepted');continue
        kind,text,ids=c['kind'],c['text'],c['path_ids']
        if (not isinstance(kind,str) or kind not in KINDS or not isinstance(text,str) or
            not 1<=len(text.strip())<=900 or SECRET.search(text) or not isinstance(ids,list) or
            len(ids)!=1 or not isinstance(ids[0],str) or ids[0] not in paths or
            not all(isinstance(c[k],str) for k in ('target_id','edge_id','dependency_source_id','dependency_target_id'))):
            reject('Invalid hypothesis or unknown evidence path');continue
        p=paths[ids[0]]
        matching=[s for s in p['steps'] if s['edge_id']==c['edge_id']]
        if c['target_id']!=p['target']['id'] or len(matching)!=1:
            reject('Target or edge does not match cited impact path');continue
        s=matching[0]
        if (c['dependency_source_id'],c['dependency_target_id'])!=(s['dependency_source']['id'],s['dependency_target']['id']):
            reject('Dependency direction does not match stored graph edge');continue
        accepted.append({**c,'text':text.strip(),'status':'AI_INFERRED','citation_status':'STRUCTURED_ANCHOR_MATCH_ONLY',
                         'semantic_verified':False,'runtime_verified':False,'requires_human_review':True})
    return {'claims':accepted,'rejected':rejected,'status':'AI_HYPOTHESES_ONLY','runtime_verified':False,
            'limitations':['Structured anchors match graph identities and direction; free-text meaning and entailment are NOT verified.',
                           'AI text is optional review material, never a technical fact or evidence of business loss.']}
