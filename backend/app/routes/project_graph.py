from typing import Literal
from fastapi import APIRouter, HTTPException, Query
from app.graph import project_graph as pg
import logging

router=APIRouter(prefix='/api/projects',tags=['Relate Knowledge Graph'])
log=logging.getLogger(__name__)

def run(fn,*args,**kwargs):
    try: return fn(*args,**kwargs)
    except pg.GraphNotBuilt as e: raise HTTPException(404,str(e)) from e
    except FileNotFoundError as e: raise HTTPException(404,'Project not found') from e
    except pg.NodeNotFound as e: raise HTTPException(404,'Graph node not found') from e
    except pg.GraphProblem as e: raise HTTPException(422,str(e)) from e
    except Exception as e:
        log.exception('Relate graph operation failed')
        raise HTTPException(500,'Graph operation failed; check backend logs') from e

@router.post('/{project_id}/graph/build')
def build(project_id:str): return run(pg.build,project_id)

@router.get('/{project_id}/graph')
def graph(project_id:str,kind:str|None=None,search:str|None=None,limit:int=Query(500,ge=1,le=2000),offset:int=Query(0,ge=0)):
    return run(lambda:pg.filtered(pg.load(project_id),kind,search,limit,offset))

@router.get('/{project_id}/graph/stats')
def stats(project_id:str): return run(lambda:pg.stats(pg.load(project_id)))

@router.get('/{project_id}/graph/node')
def node(project_id:str,node_id:str=Query(...,min_length=1)):
    def find():
        g=pg.load(project_id)
        for n in g['nodes']:
            if n['id']==node_id:
                return {'node':n,'incoming':[e for e in g['relationships'] if e['target']==node_id], 'outgoing':[e for e in g['relationships'] if e['source']==node_id]}
        raise pg.NodeNotFound(node_id)
    return run(find)

@router.get('/{project_id}/graph/neighborhood')
def neighborhood(project_id:str,node_id:str=Query(...,min_length=1),direction:Literal['outgoing','incoming','both']='outgoing',depth:int=Query(3,ge=1,le=8),limit:int=Query(200,ge=1,le=1000),dependency_only:bool=True):
    return run(lambda:pg.neighborhood(pg.load(project_id),node_id,direction,depth,limit,dependency_only))
