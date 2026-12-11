from fastapi import APIRouter, HTTPException
from app.analyzers.architecture_analysis import analyze_architecture

router = APIRouter(prefix='/api/projects', tags=['Architecture Analysis'])

@router.post('/{project_id}/architecture')
def architecture(project_id: str):
    try:
        return analyze_architecture(project_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, 'Project not found') from exc
