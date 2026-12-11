from fastapi import APIRouter, HTTPException
from app.analyzers.source_analysis import analyze_project

router=APIRouter(prefix='/api/projects',tags=['Source Analysis'])

@router.post('/{project_id}/analyze')
def analyze(project_id: str):
    try:
        return analyze_project(project_id)
    except FileNotFoundError as exc:
        raise HTTPException(404,'Project not found') from exc
