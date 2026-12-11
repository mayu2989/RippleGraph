from fastapi import APIRouter, HTTPException
from app.engine.semantic.profile import analyze_semantic
from app.engine.contracts import ContractError
router=APIRouter(prefix='/api/v2/projects',tags=['V2 Java Semantic Prototype'])

@router.post('/{project_id}/semantic')
def semantic(project_id:str,include_facts:bool=False,dependency_aware:bool=False,generated_code:bool=False,typescript_semantic:bool=False,typescript_dependencies:bool=False,python_semantic:bool=False,validate_facts:bool=False,python_refined:bool=False,classify_code:bool=False,classify_refined:bool=False,spring_routes:bool=False,spring_repositories:bool=False,jpa_schema:bool=False,database_operations:bool=False,query_dependencies:bool=False,sql_migrations:bool=False,physical_schema:bool=False,transaction_effects:bool=False,fastapi_dependencies:bool=False,fastapi_architecture:bool=False,python_database:bool=False,javascript_architecture:bool=False):
    try:
        return analyze_semantic(project_id,include_facts,dependency_aware,generated_code,typescript_semantic,typescript_dependencies,python_semantic,validate_facts,python_refined,classify_code,classify_refined,spring_routes,spring_repositories,jpa_schema,database_operations,query_dependencies,sql_migrations,physical_schema,transaction_effects,fastapi_dependencies=fastapi_dependencies,fastapi_architecture=fastapi_architecture,python_database=python_database,javascript_architecture=javascript_architecture)
    except FileNotFoundError as exc: raise HTTPException(404,'Project or source not found') from exc
    except ContractError as exc: raise HTTPException(422,str(exc)) from exc
