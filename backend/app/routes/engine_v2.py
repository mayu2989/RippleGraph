from fastapi import APIRouter, HTTPException
from app.engine.orchestrator import analyze
from app.engine.contracts import ContractError

router=APIRouter(prefix='/api/v2/projects',tags=['V2 Analysis Foundation'])

@router.post('/{project_id}/analysis')
def analysis(project_id:str,include_facts:bool=False):
    try: return analyze(project_id,include_facts=include_facts)
    except FileNotFoundError as exc: raise HTTPException(404,'Project or source not found') from exc
    except ContractError as exc: raise HTTPException(422,str(exc)) from exc
