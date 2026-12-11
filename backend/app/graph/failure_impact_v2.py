"""Hypothetical operational exposure, not observed failures or execution simulation.
Read one Relate snapshot; use scenario-specific, typed directional rules.
"""
from collections import Counter, defaultdict, deque
from app.graph import project_graph_v2 as graph
from app.graph.change_impact_v2 import brief
from app.engine.semantic.audit import digest

VERSION = '8.1.0-failure-exposure'
MAX_WORK = 100000
MAX_STATES = 8000
CALLABLE = {'function', 'method', 'constructor'}
TABLE = {'logical_table', 'physical_table', 'migration_table'}
PRODUCER = {'CLIENT_SEND', 'SERVER_SEND', 'SERVER_USER_SEND', 'EVENT_PUBLISH'}
RECEIVER = {'HANDLER', 'EVENT_LISTENER', 'CLIENT_SUBSCRIBE'}
SCENARIOS = ('component_error', 'database_unavailable', 'endpoint_unavailable', 'message_delivery_failure')
BLOCKED = {'AMBIGUOUS', 'UNRESOLVED', 'AI_INFERRED', 'EXTERNAL'}
LIMITATIONS = [
    'Hypothetical failure exposure only. No code execution, fault injection, availability monitoring or observed outage.',
    'Calls may be conditional, asynchronous, never executed, retried or caught. Exception handling, timeouts, circuit breakers, caches, transaction rollback and fallbacks are not resolved.',
    'Even a statically bound call is only evidence of a dependency, not proof of error propagation. Every result is conditional on the stated scenario and mitigation assumptions.',
    'Database scope is a selected table, not an entire database server. Logical access and physical-name mappings are candidates; foreign keys alone do not imply operational failure of another table.',
    'Messaging means missed delivery/invocation, not receiver failure. Receiving registration owners are reported as context and not traversed into their callers. Recipient identity, broker connectivity and alternate producers are unknown.',
    'No type, import, containment, role, arbitrary AI or schema-change edges are traversed. One bounded witness per evidence state; not a complete outage or business-impact prediction.',
    'Source freshness checked on Relate load; external registrations reflect last build.'
]


def role(n): return n['fact'].get('role')


def executable_declaration(node):
    return node['kind'] in CALLABLE and node['fact'].get('has_implementation') is not False


def root_allowed(n, scenario):
    if n['status'] in BLOCKED or n['layer'] == 'hybrid': return False
    k=n['kind']
    if scenario=='component_error': return n['layer']=='semantic' and executable_declaration(n)
    if scenario=='database_unavailable': return k in TABLE
    if scenario=='endpoint_unavailable': return k=='endpoint' and n['layer'] in {'spring_routes','fastapi_architecture','javascript_architecture'}
    if scenario=='message_delivery_failure': return k=='message_site' and n['layer']=='message_communication' and role(n) in PRODUCER
    return False


def arc(e,nodes,scenario):
    """Return source of hypothetical failure, exposed node, effect, assumption, candidate evidence."""
    layer,k,st=e['layer'],e['relationship'],e['status']; a,b=e['source'],e['target']; x,y=nodes[a],nodes[b]
    if layer=='hybrid' or st not in {'DECLARED','STATIC_RESOLVED','CANDIDATE'} or any(n['status'] in BLOCKED or n['layer']=='hybrid' for n in (x,y)):return None
    cond=st=='CANDIDATE' or any(n['status']=='CANDIDATE' for n in (x,y))
    def rev(effect,assumption,force=False):return b,a,effect,assumption,cond or force
    def fwd(effect,assumption):return a,b,effect,assumption,True
    if scenario=='message_delivery_failure':
        if layer=='message_communication' and x['kind']==y['kind']=='message_site':
            valid=(k=='POSSIBLE_STOMP_HANDLER' and role(x)=='CLIENT_SEND' and role(y)=='HANDLER') or (k=='POSSIBLE_STOMP_DELIVERY' and role(x) in {'SERVER_SEND','SERVER_USER_SEND'} and role(y)=='CLIENT_SUBSCRIBE') or (k=='POSSIBLE_APPLICATION_EVENT_DELIVERY' and role(x)=='EVENT_PUBLISH' and role(y)=='EVENT_LISTENER')
            if valid:return fwd('POSSIBLE_MISSED_DELIVERY','The reviewed destination or event matches and this publication would otherwise be delivered; no alternate delivery is assumed.')
        if layer=='inventory' and k=='MESSAGE_SITE_OWNER' and x['kind']=='message_site' and role(x) in RECEIVER and y['layer']=='semantic':
            return fwd('RECEIVER_CONTEXT_REVIEW','This symbol owns the receiving declaration or subscription; callback execution and receiver health are unknown.')
        return None
    # Synchronous-looking call edges are not proven synchronous. This is a
    # conditional exposure even when the compiler resolves the target.
    if layer=='semantic' and k=='CALLS' and executable_declaration(x) and executable_declaration(y):
        return rev('POSSIBLE_CALLER_ERROR','The call is reached in the affected request and the error is not fully handled, retried successfully or masked.')
    if (scenario == 'component_error' and layer == 'fastapi_dependencies'
            and k == 'POSSIBLE_FASTAPI_DEPENDENCY' and st == 'CANDIDATE'
            and x['kind'] == y['kind'] == 'function'):
        return rev('POSSIBLE_FASTAPI_DEPENDENCY_ERROR',
                   'FastAPI invokes the declared provider for this consumer without an override or successful recovery.')
    if layer == 'fastapi_architecture' and st == 'CANDIDATE' and scenario in {'component_error', 'database_unavailable'}:
        if k == 'POSSIBLE_FASTAPI_DEPENDENCY' and x['kind'] in CALLABLE | {'endpoint'} and y['kind'] in CALLABLE:
            return rev('POSSIBLE_FASTAPI_DEPENDENCY_ERROR',
                       'FastAPI reaches the declared provider body and no override, cache hit or recovery avoids the failure.')
        if k == 'HANDLED_BY' and x['kind'] == 'endpoint' and y['kind'] in CALLABLE:
            return rev('POSSIBLE_ENDPOINT_ERROR',
                       'The candidate route is mounted and invokes this handler without containing the error.')
    if layer=='spring_routes' and k=='HANDLED_BY' and x['kind']=='endpoint' and y['kind'] in CALLABLE:
        return rev('POSSIBLE_ENDPOINT_ERROR','The handler is invoked by this route and the error affects its response rather than being contained.')
    if (layer == 'javascript_architecture' and k == 'HANDLED_BY' and st == 'CANDIDATE'
            and x['kind'] == 'endpoint' and executable_declaration(y)
            and scenario in {'component_error', 'database_unavailable'}):
        return rev('POSSIBLE_ENDPOINT_ERROR',
                   'The candidate endpoint is mounted and invokes this handler without containing the error.')
    if layer=='http_communication' and k=='POSSIBLE_HTTP_ROUTE' and x['kind']=='http_request' and y['kind']=='endpoint':
        return rev('POSSIBLE_HTTP_REQUEST_FAILURE','The candidate route is the deployed target and no successful fallback or alternate route serves the request.',True)
    if layer=='http_communication' and k=='DECLARES_HTTP_REQUEST' and x['kind'] in CALLABLE and y['kind']=='http_request':
        return rev('POSSIBLE_CLIENT_ERROR','The request is attempted and the client does not recover from the failure.',True)
    if scenario=='database_unavailable':
        if layer == 'python_database' and st == 'CANDIDATE':
            if k in {'POSSIBLY_READS_FROM', 'POSSIBLY_WRITES_TO'} and x['kind'] == 'database_operation' and y['kind'] == 'logical_table':
                return rev('POSSIBLE_DATABASE_OPERATION_FAILURE',
                           'The session operation reaches a deployment of this logical table and the error is not recovered.')
            if k == 'HAS_DATABASE_OPERATION' and x['kind'] in CALLABLE and y['kind'] == 'database_operation':
                return rev('POSSIBLE_CALLER_ERROR',
                           'The session operation is reached and its error is not recovered or contained.')
        if layer=='physical_schema' and k in {'POSSIBLE_PHYSICAL_TABLE','POSSIBLE_MIGRATION_PHYSICAL_TABLE'} and x['kind'] in {'logical_table','migration_table'} and y['kind']=='physical_table':
            return rev('POSSIBLE_LOGICAL_TABLE_UNAVAILABLE','The source-to-catalog mapping describes the affected deployed table.',True)
        if ((layer=='database_operations' and k in {'POSSIBLY_READS_FROM','POSSIBLY_WRITES_TO','POSSIBLY_DELETES_FROM'}) or (layer=='query_dependencies' and k=='POSSIBLE_QUERY_TABLE_DEPENDENCY')) and x['kind']=='database_operation' and y['kind'] in TABLE:
            return rev('POSSIBLE_DATABASE_OPERATION_FAILURE','The operation actually accesses this unavailable table and cannot succeed via a cache, retry or fallback.',True)
        if layer=='database_operations' and k=='HAS_REPOSITORY_OPERATION' and x['kind'] in CALLABLE and y['kind']=='database_operation':
            return rev('POSSIBLE_CALLER_ERROR','The repository operation is executed and its failure is not contained or recovered.')
    return None


def analyze(snapshot,node_id,scenario,depth=6,limit=100):
    if scenario not in SCENARIOS or type(depth) is not int or not 1<=depth<=8 or type(limit) is not int or not 1<=limit<=500:raise graph.GraphProblem('Invalid failure scenario, depth or limit')
    nodes={n['id']:n for n in snapshot['nodes']}
    if node_id not in nodes:raise graph.NodeNotFound(node_id)
    root=nodes[node_id]
    if not root_allowed(root,scenario):raise graph.GraphProblem('Selected node is not supported by this failure scenario')
    adj=defaultdict(list); excluded=0
    for e in snapshot['relationships']:
        direction=arc(e,nodes,scenario)
        if direction is None:excluded+=1;continue
        a,b,effect,assumption,cond=direction
        adj[a].append((b,effect,assumption,cond,e))
    for items in adj.values():items.sort(key=lambda x:(x[0],x[3],x[4]['id']))
    initial=(node_id,root['status']=='CANDIDATE'); parents={initial:None}; distances={initial:0}; queue=deque([initial]);work=0;reasons=set()
    while queue:
        current=queue.popleft();a,inherited=current;hops=distances[current]
        for b,effect,assumption,cond,e in adj[a]:
            work+=1
            if work>MAX_WORK:reasons.add('work_budget');queue.clear();break
            state=(b,inherited or cond)
            if b==node_id or state in parents or hops>=depth:continue
            if len(parents)>=MAX_STATES:reasons.add('state_budget');queue.clear();break
            parents[state]=(current,effect,assumption,cond,e);distances[state]=hops+1;queue.append(state)
    if any(h==depth and any(b!=node_id and (b,s[1] or c) not in parents for b,_,_,c,_ in adj[s[0]]) for s,h in distances.items()):reasons.add('depth_limit')
    best={}
    for s in parents:
        if s[0]!=node_id and (s[0] not in best or not s[1]):best[s[0]]=s
    ordered=sorted(best.values(),key=lambda s:(s[1],distances[s],s[0]))
    if len(ordered)>limit:reasons.add('result_limit')
    exposures=[]
    for s in ordered[:limit]:
        path=[];cursor=s
        while parents[cursor] is not None:
            prev,effect,assumption,cond,e=parents[cursor]
            path.append(dict(from_node=brief(nodes[prev[0]]),to_node=brief(nodes[cursor[0]]),edge_id=e['id'],relationship=e['relationship'],layer=e['layer'],status=e['status'],stored_source=e['source'],stored_target=e['target'],direction='forward' if prev[0]==e['source'] else 'reverse',effect=effect,assumption=assumption,candidate_evidence=cond,evidence=e['evidence'],support_fact_ids=e['fact'].get('support_fact_ids',[]),runtime_verified=False,verified_impact_allowed=False));cursor=prev
        path.reverse()
        exposures.append(dict(node=brief(nodes[s[0]]),effect=path[-1]['effect'],evidence_basis='INCLUDES_CANDIDATE' if s[1] else 'STATIC_OR_DECLARED_DEPENDENCY',confidence='HYPOTHETICAL_EXPOSURE',hops=distances[s],path=path,runtime_verified=False,verified_impact_allowed=False))
    meta=nodes.get('@v2-project:'+snapshot['project_id'],{}).get('fact',{})
    return dict(version=VERSION,project_id=snapshot['project_id'],graph_digest=digest(snapshot),source_snapshot=meta.get('source_snapshot'),analysis_stages=meta.get('integration',{}).get('stages',{}),scenario=scenario,root=brief(root),depth=depth,limit=limit,exposures=exposures,counts=dict(discovered=len(ordered),returned=len(exposures),static_dependency=sum(not s[1] for s in ordered),candidate_dependency=sum(s[1] for s in ordered),by_returned_effect=dict(Counter(x['effect'] for x in exposures))),truncated=bool(reasons),truncation_reasons=sorted(reasons),graph_wide_excluded_edges=excluded,examined_arcs=work,mitigation_status='UNKNOWN',runtime_verified=False,limitations=LIMITATIONS)


def from_relate(pid,node_id,scenario,depth=6,limit=100):
    return {**analyze(graph.load(pid),node_id,scenario,depth,limit),'storage':'Relate','traversal':'bounded_scenario_bfs_over_persisted_snapshot'}
