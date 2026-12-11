"""Read-only, deterministic summary of the persisted graph; no inferred links."""
from collections import Counter, defaultdict

CORE = frozenset('CALLS POTENTIAL_DISPATCH HANDLED_BY POSSIBLE_FASTAPI_DEPENDENCY INCLUDES_ROUTER MOUNTS_APPLICATION MAPS_TO_TABLE HAS_DATABASE_OPERATION POSSIBLY_READS_FROM POSSIBLY_WRITES_TO READS_FROM WRITES_TO MAKES_REQUEST POSSIBLE_HTTP_ROUTE POTENTIALLY_CALLS_API INJECTS DEPENDS_ON PUBLISHES_TO CONSUMES_FROM STARTUP_DEPENDS_ON REFERENCES_TABLE FOREIGN_KEY_TO'.split())
STATIC = frozenset(('STATIC_RESOLVED','DECLARED'))
GROUPS = {'entry':'API endpoints', 'routing':'Applications & routers', 'code':'Code components', 'operations':'Database operations', 'data':'Database schema', 'communication':'HTTP & messaging', 'infra':'Infrastructure', 'other':'Other linked components'}

def group(n):
    k=n['kind']
    if k=='endpoint' or k.endswith('_endpoint'):return 'entry'
    if 'router' in k or 'application' in k:return 'routing'
    if k in {'function','method','class','interface','constructor','field','symbol','model','module','package'}:return 'code'
    if 'operation' in k or 'query' in k:return 'operations'
    if any(x in k for x in ('table','column','schema','database','orm')):return 'data'
    if any(x in k for x in ('http_request','message','topic','queue','broker')):return 'communication'
    if any(x in k for x in ('infrastructure','service','container')):return 'infra'
    return 'other'

def summarize(g, scope='possible'):
    ns={n['id']:n for n in g['nodes']}; es=[e for e in g['relationships'] if e['relationship'] in CORE and e['source'] in ns and e['target'] in ns and (scope!='static' or e['status'] in STATIC)]
    # Only show recognized architecture kinds or nodes participating in the selected evidence scope.
    ids={e[k] for e in es for k in ('source','target')}
    ids.update(n['id'] for n in ns.values() if group(n) in {'entry','routing','operations','data','communication','infra'} and n['status'] in (STATIC if scope=='static' else STATIC|{'CANDIDATE'}))
    members=defaultdict(list); links={}
    for i in sorted(ids):members[group(ns[i])].append(ns[i])
    for e in es:
        a,b=group(ns[e['source']]),group(ns[e['target']]); v=links.setdefault((a,b),{'source':a,'target':b,'count':0,'static':0,'candidate':0,'other':0,'types':Counter(),'examples':[]});v['count']+=1;v['static' if e['status'] in STATIC else 'candidate' if e['status']=='CANDIDATE' else 'other']+=1;v['types'][e['relationship']]+=1
        if len(v['examples'])<3:v['examples'].append({'source':ns[e['source']]['name'],'target':ns[e['target']]['name'],'relationship':e['relationship'],'status':e['status'],'evidence':e.get('evidence')})
    groups=[]
    for k,label in GROUPS.items():
        rows=sorted(members[k],key=lambda n:(n['kind'],n['name'],n['id']))
        if rows:groups.append({'id':k,'label':label,'count':len(rows),'kinds':dict(Counter(n['kind'] for n in rows)),'members':[{x:n.get(x) for x in ('id','name','kind','status','layer','evidence')} for n in rows[:80]],'truncated':len(rows)>80})
    modules=[{'name':n['name'],'root':n.get('fact',{}).get('root',n['name']),'file_count':n.get('fact',{}).get('file_count',0),'languages':n.get('fact',{}).get('languages',{}),'status':n['status']} for n in ns.values() if n['kind']=='module' and n.get('fact',{}).get('file_count',0)>0]
    return {'project_name':next((n['name'] for n in ns.values() if n['kind']=='project'),g['project_id']),'modules':sorted(modules,key=lambda n:n['root'])[:80],'module_count':len(modules),'groups':groups,'links':[links[k] for k in sorted(links)],'selected_edges':len(es),'total_nodes':len(ns),'total_edges':len(g['relationships']),'scope':scope,'interpretation':'Grouped stored relationships, not a deployment diagram. Aggregation does not establish a path between arbitrary members.'}
