"""Local-only ASGI release candidate, separate from frozen app.main."""
from pathlib import Path
from typing import Literal
from fastapi import FastAPI,HTTPException,Query
from fastapi.responses import FileResponse,RedirectResponse
from pydantic import BaseModel,Field,ConfigDict
from app.routes.projects import router as projects
from app.routes.integrated_v2 import ExplainOptions,preflight,run
from app.engine.release18a5 import pipeline as p, explanation, demo, featured
from app.engine.adaptive17d2 import traversal
from app.graph import project_graph_v2 as graph

app=FastAPI(title='RippleGraph AI · Unified local release',version='18A5')
app.include_router(projects)
P='/api/v2/projects';UI=Path(__file__).parent/'workbench18a5'
class Options(BaseModel):
    model_config=ConfigDict(extra='forbid')
    registered_dependencies:bool=False
    origins:dict[str,str]=Field(default_factory=dict,max_length=128)

@app.get('/',include_in_schema=False)
def home():return RedirectResponse(P+'/workbench')
@app.get(P+'/workbench',include_in_schema=False)
def workbench():return FileResponse(UI/'index.html',headers={'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})
@app.get(P+'/workbench/assets/{asset}',include_in_schema=False)
def asset(asset:Literal['workbench.js','workbench.css']):
    path=UI/asset
    return FileResponse(path,media_type='text/javascript' if asset.endswith('.js') else 'text/css',headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})
@app.get(P+'/workbench/demo')
def demo_status():return demo.read()
@app.get(P+'/workbench/featured')
def featured_status():return featured.read()
@app.get(P+'/{pid}/preflight')
def inspect(pid:str):return preflight(pid)
@app.post(P+'/{pid}/graph/build')
def build(pid:str,options:Options|None=None):
    if demo.read().get('project_id')==pid or featured.read().get('project_id')==pid:raise HTTPException(422,'Demo is read-only')
    o=options or Options()
    def execute():
        try:return p.build(pid,o.registered_dependencies,o.origins)
        except ValueError as exc:raise HTTPException(422,str(exc)) from exc
    # Preserve explicit HTTP errors, while reusing the established graph error mapper.
    try:return execute()
    except HTTPException:raise
    except (graph.GraphProblem,FileNotFoundError,graph.GraphNotBuilt) as exc:raise HTTPException(422,'Build could not complete; check source and backend logs') from exc
@app.get(P+'/{pid}/graph/stats')
def stats(pid:str):return run(lambda:p.stats(p.load(pid)))
@app.get(P+'/{pid}/graph')
def page(pid:str,kind:str|None=None,search:str|None=None,limit:int=Query(200,ge=1,le=1000),offset:int=Query(0,ge=0)):return run(lambda:graph.filtered(p.load(pid),kind,search,limit,offset))
@app.get(P+'/{pid}/graph/neighbors')
def neighbors(pid:str,node_id:str=Query(...,min_length=1,max_length=512),direction:Literal['incoming','outgoing']='outgoing',limit:int=Query(100,ge=1,le=500)):return run(lambda:p.neighbors(p.load(pid),node_id,direction,limit))
@app.get(P+'/{pid}/graph/impact')
def impact(pid:str,node_id:str=Query(...,min_length=1,max_length=512),mode:Literal['static','possible']='possible',depth:int=Query(5,ge=1,le=8),limit:int=Query(100,ge=1,le=500)):return run(lambda:traversal.change_analyze(p.load(pid),node_id,mode,depth,limit))
@app.get(P+'/{pid}/graph/failure')
def failure(pid:str,node_id:str=Query(...,min_length=1,max_length=512),scenario:Literal['component_error','database_unavailable','endpoint_unavailable','message_delivery_failure']='component_error',depth:int=Query(6,ge=1,le=8),limit:int=Query(100,ge=1,le=500)):return run(lambda:traversal.failure_analyze(p.load(pid),node_id,scenario,depth,limit))
@app.post(P+'/{pid}/graph/explain')
def local(pid:str,o:ExplainOptions):return run(explanation.explain,pid,**o.model_dump(),local=True)
@app.post(P+'/{pid}/ai/explain')
def ai(pid:str,o:ExplainOptions):return run(explanation.explain,pid,**o.model_dump())


@app.get(P+'/{pid}/graph/visual')
def visual(pid:str,view:Literal['architecture','calls','all']='architecture',scope:Literal['possible','static']='possible',focus:str|None=Query(None,max_length=512),offset:int=Query(0,ge=0),limit:int=Query(120,ge=1,le=180)):
    def project():
        g=p.load(pid); nodes={n['id']:n for n in g['nodes']}
        if focus is not None and focus not in nodes:raise graph.NodeNotFound(focus)
        core={'CALLS','POTENTIAL_DISPATCH','HANDLED_BY','POSSIBLE_FASTAPI_DEPENDENCY','INCLUDES_ROUTER','MOUNTS_APPLICATION','MAPS_TO_TABLE','HAS_DATABASE_OPERATION','POSSIBLY_READS_FROM','POSSIBLY_WRITES_TO','READS_FROM','WRITES_TO','MAKES_REQUEST','POSSIBLE_HTTP_ROUTE','POTENTIALLY_CALLS_API','INJECTS','DEPENDS_ON','PUBLISHES_TO','CONSUMES_FROM','STARTUP_DEPENDS_ON','REFERENCES_TABLE','FOREIGN_KEY_TO'}
        calls={'CALLS','POTENTIAL_DISPATCH'}
        allowed=None if view=='all' else calls if view=='calls' else core
        edges=[e for e in g['relationships'] if e['source'] in nodes and e['target'] in nodes and (allowed is None or e['relationship'] in allowed) and (scope!='static' or e['status'] in {'STATIC_RESOLVED','DECLARED'}) and (focus is None or focus in (e['source'],e['target']))]
        edges.sort(key=lambda e:(e['relationship'],e['source'],e['target'],e['id']))
        page=edges[offset:offset+limit]; ids={e[k] for e in page for k in ('source','target')}
        if focus is not None:ids.add(focus)
        return {'nodes':[nodes[k] for k in sorted(ids)],'relationships':page,'matched_edges':len(edges),'total_nodes':len(nodes),'total_edges':len(g['relationships']),'offset':offset,'limit':limit,'focus':focus,'graph_digest':graph.stats(g)['graph_digest'],'truncated':offset+len(page)<len(edges)}
    return run(project)


@app.get(P+'/{pid}/graph/architecture')
def architecture(pid:str,scope:Literal['possible','static']='possible'):
    from app.architecture18a5 import summarize
    def project():
        g=p.load(pid)
        return {**summarize(g,scope),'graph_digest':graph.stats(g)['graph_digest']}
    return run(project)
