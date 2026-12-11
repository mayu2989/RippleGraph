import importlib.util
import pytest
from test_phase18a1_roots_v2 import fixture
from app.engine.adaptive18a1.revision import prepare as root_prepare
from app.engine.adaptive18a2.revision import prepare
from app.engine.semantic.audit import digest
from app.engine.adaptive17d2.traversal import change_analyze
from app.graph import project_graph_v2 as graph

def setup(tmp_path,monkeypatch,layout='custom',mount='app.mount("/v2", api)',extra=None):
    data={layout+'/web/routes.py':'from fastapi import APIRouter, Depends\nfrom service.work import run\nfrom service.deps import Auth\nrouter=APIRouter(prefix="/items")\n@router.get("/one")\ndef handle(auth: Auth): return run()\n',layout+'/service/deps.py':'from typing import Annotated\nfrom fastapi import Depends\nfrom store.ops import read\ndef provider(): return read()\nAuth=Annotated[int, Depends(provider)]\n',layout+'/main.py':'from fastapi import FastAPI\nfrom web import routes\napp=FastAPI()\napi=FastAPI()\napi.include_router(routes.router)\n'+mount+'\n'}
    data.update(extra or {});pid,root,g=fixture(tmp_path,monkeypatch,layout,extra=data);parent,_=root_prepare(root,g);return pid,root,g,parent

@pytest.mark.parametrize('layout',['custom','nested/source'])
def test_shared_context(tmp_path,monkeypatch,layout):
    _,root,g,parent=setup(tmp_path,monkeypatch,layout);before=digest(parent);out,r=prepare(root,parent)
    assert digest(parent)==before and digest(prepare(root,parent)[0])==digest(out)
    endpoints=[n for n in out['nodes'] if n['kind']=='endpoint'];assert [n['name'] for n in endpoints]==['/v2/items/one']
    ns={n['id']:n for n in out['nodes']};edges=[e for e in out['relationships'] if e['relationship']=='POSSIBLE_FASTAPI_DEPENDENCY'];assert len(edges)==1 and ns[edges[0]['target']]['name'].endswith('.provider')
    assert edges[0]['status']=='CANDIDATE';res=change_analyze(out,edges[0]['target'],'possible',4);assert edges[0]['source'] in {x['node']['id'] for x in res['impacts']}
    assert edges[0]['source'] not in {x['node']['id'] for x in change_analyze(out,edges[0]['target'],'static',4)['impacts']}
    assert {e['id']:e for e in out['relationships'] if e['id'] in {x['id'] for x in parent['relationships']}}=={e['id']:e for e in parent['relationships']}

def test_dynamic_mount(tmp_path,monkeypatch):
    _,root,_,parent=setup(tmp_path,monkeypatch,mount='app.mount(prefix, api)');out,r=prepare(root,parent);assert not [n for n in out['nodes'] if n['kind']=='endpoint'];assert r['fastapi']['counts']['withheld_by_reason']['subapplication_mount_unresolved']==1

def test_direct_router(tmp_path,monkeypatch):
    _,root,_,parent=setup(tmp_path,monkeypatch,mount='app.include_router(routes.router, prefix="/direct")');out,r=prepare(root,parent);assert {n['name'] for n in out['nodes'] if n['kind']=='endpoint'}=={'/direct/items/one','/items/one'}

def test_database_shared_context(tmp_path,monkeypatch):
    layout='custom';extra={layout+'/store/models.py':'from sqlalchemy.orm import declarative_base\nfrom sqlalchemy import Column, Integer\nBase=declarative_base()\nclass Item(Base):\n    __tablename__="items"\n    id=Column(Integer, primary_key=True)\n',layout+'/store/repo.py':'from sqlalchemy.orm import Session\nfrom store.models import Item\ndef read_item(session: Session):\n    return session.get(Item, 1)\n'}
    _,root,_,parent=setup(tmp_path,monkeypatch,layout,extra=extra);out,r=prepare(root,parent);assert any(n['kind']=='logical_table' and n['name']=='items' for n in out['nodes']);assert any(e['relationship']=='POSSIBLY_READS_FROM' for e in out['relationships'])

@pytest.mark.skipif(importlib.util.find_spec('relate') is None,reason='native Relate unavailable')
def test_native(tmp_path,monkeypatch):
    pid,root,g,parent=setup(tmp_path,monkeypatch);path=graph.store_path(pid);graph.persist(path,g,root);out,_=prepare(root,parent);target=path.parent/'test-shared.rl';graph.persist(target,out,root)
    with graph.connection(target,True) as c:assert digest(graph.read_graph(c,pid))==digest(out)
    assert digest(graph.load(pid))==digest(g)

def test_subapp_does_not_inherit_parent_dependencies(tmp_path,monkeypatch):
    layout='custom';extra={layout+'/main.py':'from fastapi import FastAPI, Depends\nfrom web import routes\ndef parent_only(): return 1\napp=FastAPI(dependencies=[Depends(parent_only)])\napi=FastAPI()\napi.include_router(routes.router)\napp.mount("/v2", api)\n'}
    _,root,_,parent=setup(tmp_path,monkeypatch,layout,extra=extra);out,_=prepare(root,parent);ns={n['id']:n for n in out['nodes']}
    assert not any(e['relationship']=='POSSIBLE_FASTAPI_DEPENDENCY' and ns[e['target']]['name'].endswith('.parent_only') for e in out['relationships'])

def test_cycle_not_exposed(tmp_path,monkeypatch):
    _,root,_,parent=setup(tmp_path,monkeypatch,mount='app.mount("/v2", api)\napi.mount("/loop", app)');out,r=prepare(root,parent);assert not [n for n in out['nodes'] if n['kind']=='endpoint']
