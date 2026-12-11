"""New product API, leaving all existing routes intact."""
from typing import Literal
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, ConfigDict
from app.engine.contracts import ContractError
from app.engine.hybrid import HybridError
from app.graph import project_graph_v2 as graph
import logging

router=APIRouter(prefix='/api/v2/projects',tags=['V2 Integrated Relate Graph'])
log=logging.getLogger(__name__)

class FastAPIPrefixBinding(BaseModel):
    model_config=ConfigDict(extra='forbid')
    file:str=Field(min_length=1,max_length=512)
    line:int=Field(ge=1)
    column:int=Field(ge=1)
    sha256:str=Field(pattern=r'^[a-f0-9]{64}$')
    prefix:str=Field(max_length=512)

class BuildOptions(BaseModel):
    model_config=ConfigDict(extra="forbid")
    registered_dependencies:bool=True
    generated_code:bool=False
    python_refined:bool=False
    fastapi_dependencies:bool=False
    fastapi_architecture:bool=False
    python_database:bool=False
    javascript_architecture:bool=False
    cross_framework_http:bool=False
    fastapi_prefixes:list[FastAPIPrefixBinding]=Field(default_factory=list,max_length=50)
    wrappers:list[dict]=Field(default_factory=list,max_length=1000)
    messages:list[dict]=Field(default_factory=list,max_length=1000)
    ai_files:list[str]|None=Field(default=None,max_length=6)
    ai_proposals:dict|None=None
    ai_review_digest:str|None=Field(default=None,pattern=r"^[a-f0-9]{64}$")

def run(fn,*a,**kw):
    try:return fn(*a,**kw)
    except (graph.GraphNotBuilt,FileNotFoundError,graph.NodeNotFound) as exc:raise HTTPException(404,'Project, V2 graph or node not found') from exc
    except (graph.GraphProblem,ContractError,HybridError) as exc:raise HTTPException(422,str(exc)) from exc
    except Exception as exc:
        log.exception('Integrated V2 operation failed')
        raise HTTPException(500,'V2 graph operation failed; check backend logs') from exc

@router.post('/{project_id}/graph/build')
def build(project_id:str,options:BuildOptions|None=None):
    return run(graph.build,project_id,**(options or BuildOptions()).model_dump())

@router.get('/{project_id}/graph/stats')
def stats(project_id:str):return run(lambda:graph.stats(graph.load(project_id)))

@router.get('/{project_id}/graph')
def page(project_id:str,kind:str|None=None,search:str|None=None,limit:int=Query(200,ge=1,le=1000),offset:int=Query(0,ge=0)):
    return run(lambda:graph.filtered(graph.load(project_id),kind,search,limit,offset))

@router.get('/{project_id}/graph/neighbors')
def neighbors(project_id:str,node_id:str=Query(...,min_length=1,max_length=512),direction:Literal['incoming','outgoing']='outgoing',limit:int=Query(100,ge=1,le=500)):
    return run(graph.neighbors,project_id,node_id,direction,limit)

@router.get('/{project_id}/graph/impact')
def change_impact(project_id:str,node_id:str=Query(...,min_length=1,max_length=512),mode:Literal['static','possible']='possible',depth:int=Query(5,ge=1,le=8),limit:int=Query(100,ge=1,le=500)):
    from app.graph.change_impact_v2 import from_relate
    return run(from_relate,project_id,node_id,mode,depth,limit)

@router.get('/{project_id}/graph/failure')
def failure_impact(project_id:str,node_id:str=Query(...,min_length=1,max_length=512),scenario:Literal['component_error','database_unavailable','endpoint_unavailable','message_delivery_failure']='component_error',depth:int=Query(6,ge=1,le=8),limit:int=Query(100,ge=1,le=500)):
    from app.graph.failure_impact_v2 import from_relate
    return run(from_relate,project_id,node_id,scenario,depth,limit)


@router.post('/{project_id}/ai/discovery/preview')
def discovery_preview(project_id:str,options:BuildOptions):
    from app.engine.integrated import analyze_project
    from app.engine import hybrid, ai_runtime
    from app.ingestion import importer
    def prepare():
        if not options.ai_files or options.ai_proposals is not None or options.ai_review_digest is not None:
            raise HybridError('Preview requires selected files only, not proposals or approval')
        r=analyze_project(project_id,**options.model_dump(exclude={'ai_files','ai_proposals','ai_review_digest'}))
        packet=hybrid.prepare(r,importer.ROOT/project_id/'source',options.ai_files)
        return ai_runtime.review(packet,'discovery')
    return run(prepare)

class ExplainOptions(BaseModel):
    model_config=ConfigDict(extra='forbid')
    node_id:str=Field(min_length=1,max_length=512)
    analysis:Literal['change','failure']='change'
    scenario:Literal['component_error','database_unavailable','endpoint_unavailable','message_delivery_failure']='component_error'
    depth:int=Field(default=5,ge=1,le=8)
    limit:int=Field(default=6,ge=1,le=12)
    question:str=Field(default='',max_length=1000)
    review_digest:str|None=Field(default=None,pattern=r"^[a-f0-9]{64}$")

@router.post('/{project_id}/ai/explain')
def ai_explain(project_id:str,options:ExplainOptions):
    from app.engine.ai_runtime import explain
    return run(explain,project_id,**options.model_dump())

@router.post('/{project_id}/graph/explain')
def graph_explain(project_id:str,options:ExplainOptions):
    """No-key technical explanation. Never contacts a provider."""
    from app.engine.ai_runtime import explain_local
    if options.review_digest is not None:
        raise HTTPException(422,'Local explanation does not accept provider approval')
    return run(explain_local,project_id,**options.model_dump(exclude={'review_digest'}))

@router.get('/{project_id}/preflight')
def preflight(project_id:str):
    from app.engine.preflight import inspect
    return run(inspect,project_id)

@router.get('/workbench',include_in_schema=False)
def workbench():
    from pathlib import Path
    from fastapi.responses import FileResponse
    path=Path(__file__).resolve().parents[1]/'workbench'/'index.html'
    return FileResponse(path,media_type='text/html',headers={'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})

@router.get('/workbench/assets/{asset}',include_in_schema=False)
def workbench_asset(asset:Literal['workbench.js','workbench.css']):
    from pathlib import Path
    from fastapi.responses import FileResponse
    return FileResponse(Path(__file__).resolve().parents[1]/'workbench'/asset,media_type='text/javascript' if asset.endswith('.js') else 'text/css',headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})

@router.get('/workbench/demo')
def workbench_demo():
    from app.engine.demo_workbench import read
    try:return read(graph.load)
    except (graph.GraphNotBuilt,graph.GraphProblem,FileNotFoundError):
        return {'status':'STALE','notice':'Demo graph unavailable or stale; prepare a fresh demo.'}
