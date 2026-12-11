from fastapi import APIRouter, File, Form, UploadFile, HTTPException
from pydantic import BaseModel
from urllib.error import URLError, HTTPError
from app.ingestion import importer
from pathlib import Path

router=APIRouter(prefix='/api/projects',tags=['Project Discovery'])

class GithubRequest(BaseModel):
    url: str

@router.post('/import/zip')
def upload_zip(file: UploadFile=File(...)):
    try:
        return importer.from_zip(file.file,Path(file.filename or 'project.zip').stem)
    except importer.ImportProblem as exc: raise HTTPException(400,str(exc)) from exc

@router.post('/import/github')
def import_github(request: GithubRequest):
    try: return importer.from_github(request.url)
    except importer.ImportProblem as exc: raise HTTPException(400,str(exc)) from exc
    except HTTPError as exc: raise HTTPException(502,f'GitHub returned HTTP {exc.code}') from exc
    except (URLError,TimeoutError) as exc: raise HTTPException(502,'GitHub download failed') from exc

@router.post('/import/folder')
def import_folder(files: list[UploadFile]=File(...),paths: list[str]=Form(...),name: str=Form('local-project')):
    try: return importer.from_folder([f.file for f in files],paths,name)
    except importer.ImportProblem as exc: raise HTTPException(400,str(exc)) from exc

@router.get('/{project_id}')
def project_report(project_id: str):
    try: return importer.get_report(project_id)
    except FileNotFoundError as exc: raise HTTPException(404,'Project not found') from exc
