from app.architecture18a5 import summarize
from copy import deepcopy

def test_aggregate_stored_edges_only():
    g={'project_id':'fixture','nodes':[{'id':i,'kind':k,'name':i,'status':s} for i,k,s in [('route','endpoint','CANDIDATE'),('handler','function','DECLARED'),('op','database_operation','CANDIDATE'),('table','logical_table','DECLARED'),('file','file','DISCOVERED')]],'relationships':[{'source':a,'target':b,'relationship':r,'status':s} for a,b,r,s in [('route','handler','HANDLED_BY','CANDIDATE'),('handler','op','HAS_DATABASE_OPERATION','CANDIDATE'),('op','table','POSSIBLY_READS_FROM','CANDIDATE'),('file','handler','DECLARES','DECLARED'),('handler','handler','CALLS','STATIC_RESOLVED')]]}
    before=deepcopy(g);r=summarize(g);assert g==before
    assert r['selected_edges']==4 and sum(l['count'] for l in r['links'])==4
    assert {(l['source'],l['target']) for l in r['links']}=={('entry','code'),('code','operations'),('operations','data'),('code','code')}
    assert all(l['count']==l['static']+l['candidate']+l['other'] for l in r['links'])
    r=summarize(g,'static');assert r['selected_edges']==1 and all(l['candidate']==0 for l in r['links'])

def test_bounded_member_inventory():
    g={'project_id':'fixture','nodes':[{'id':str(i),'name':str(i),'kind':'endpoint','status':'DECLARED'} for i in range(100)],'relationships':[]}
    r=summarize(g);assert r['groups'][0]['count']==100 and len(r['groups'][0]['members'])==80 and r['groups'][0]['truncated']
    assert r['selected_edges']==0 and not r['links']
