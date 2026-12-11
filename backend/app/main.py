from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.database import query
from app.routes.projects import router as projects_router
from app.routes.analysis import router as analysis_router
from app.routes.architecture import router as architecture_router
from app.routes.project_graph import router as project_graph_router
from app.routes.semantic_v2 import router as semantic_v2_router
from app.routes.engine_v2 import router as engine_v2_router
from app.routes.integrated_v2 import router as integrated_v2_router
app = FastAPI(
    title="RippleGraph AI",
    description="Universal Software Architecture Intelligence",
    version="0.1.0"
)

# Project ingestion routes
app.include_router(projects_router)
app.include_router(analysis_router)
app.include_router(architecture_router)
app.include_router(project_graph_router)
app.include_router(semantic_v2_router)
app.include_router(engine_v2_router)
app.include_router(integrated_v2_router)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"]
)


@app.get("/")
def home():
    return {
        "project": "RippleGraph AI",
        "status": "running"
    }


@app.get("/api/components")
def get_components():
    return query("""
        MATCH (c:Component)
        RETURN c.id AS id,
               c.name AS name,
               c.type AS type
    """)


@app.get("/api/dependencies")
def get_dependencies():
    return query("""
        MATCH (a:Component)-[:DEPENDS_ON]->(b:Component)
        RETURN a.id AS source,
               b.id AS target
    """)


@app.get("/api/graph")
def get_graph():
    return {
        "nodes": get_components(),
        "edges": get_dependencies()
    }