import importlib.util
import pytest
from test_phase18a1_roots_v2 import fixture
from test_phase18a2_shared_v2 import setup
from app.engine.adaptive18a1.revision import prepare as roots
from app.engine.adaptive18a2.revision import prepare as shared
from app.engine.adaptive18a3.revision import prepare as database
from app.engine.adaptive18a4.revision import prepare,origin_and_path
from app.engine.semantic.audit import digest
from app.engine.adaptive17d2.traversal import change_analyze,failure_analyze
from app.graph import project_graph_v2 as graph

CLIENT='import requests as rq\nfrom httpx import get as read_url\ndef send(): return rq.get("https://svc.local/v2/items/one")\ndef send2(): return read_url("https://svc.local/v2/items/one", timeout=3)\ndef shadow(rq): return rq.get("https://svc.local/v2/items/one")\ndef dynamic(url): return rq.get(url)\ndef wrong(): return rq.post("https://svc.local/v2/items/one")\ndef outside(): return rq.get("https://other.local/v2/items/one")\n'

def make(tmp_path,monkeypatch,layout='custom',extra=None,mount='app.mount("/v2", api)'):
    data={layout+'/client.py':CLIENT};data.update(extra or {})
    pid,root,base,first=setup(tmp_path,monkeypatch,layout,extra=data,mount=mount)
    second,_=shared(root,first);parent,_=database(root,second);return pid,root,base,parent

def test_declared_root_static(tmp_path,monkeypatch):
    pid,root,base=fixture(tmp_path,monkeypatch,layout='arbitrary/deep',declared=True)
    first,_=roots(root,base);second,_=shared(root,first);parent,_=database(root,second);before=digest(parent);out,detail=prepare(root,parent)
    assert detail['counts']['STATIC_BINDING_VERIFIED']==4
    assert digest(parent)==before
    ids={n['name']:n['id'] for n in out['nodes']};target=ids['arbitrary.deep.store.ops.read'];caller=ids['arbitrary.deep.service.work.run']
    assert caller in {x['node']['id'] for x in change_analyze(out,target,'static',4)['impacts']}
    assert all(e['status']=='STATIC_RESOLVED' and not e['verified_impact_allowed'] and e['fact']['static_binding_proof']['scope']=='DECLARED_BUILD_CONTEXT' for e in out['relationships'] if e['id'].startswith('root-aware-call:'))

def test_http_origin_and_candidate_traversal(tmp_path,monkeypatch):
    _,root,base,parent=make(tmp_path,monkeypatch);before=digest(parent)
    out,d=prepare(root,parent,{'https://svc.local':'.'});print(d['counts'],d['decisions'])
    assert d['counts']['HTTP_REQUEST_ADDED']==4
    assert d['counts']['HTTP_ROUTE_LINK_ADDED']==2
    assert d['counts']['INFERRED_ROOT_RETAINED']>0 and not d['counts'].get('STATIC_BINDING_VERIFIED')
    nodes={n['id']:n for n in out['nodes']};endpoint=next(n for n in nodes.values() if n['kind']=='endpoint');names={n['name'] for n in nodes.values() if n['kind']=='function'}
    reached={x['node']['name'] for x in failure_analyze(out,endpoint['id'],'endpoint_unavailable',5)['exposures']}
    assert 'custom.client.send' in reached and 'custom.client.send2' in reached
    assert not {'custom.client.shadow','custom.client.wrong','custom.client.outside','custom.client.dynamic'}&reached
    static={x['node']['name'] for x in change_analyze(out,endpoint['id'],'static',5)['impacts']}
    assert not {'custom.client.send','custom.client.send2'}&static
    assert digest(parent)==before and digest(prepare(root,parent,{'https://svc.local':'.'})[0])==digest(out)

def test_unmapped_origin(tmp_path,monkeypatch):
    _,root,_,parent=make(tmp_path,monkeypatch);out,d=prepare(root,parent)
    assert d['counts']['HTTP_REQUEST_ADDED']==4 and not d['counts'].get('HTTP_ROUTE_LINK_ADDED')
    assert all(n['fact']['match_status']=='ORIGIN_UNMAPPED' for n in out['nodes'] if n['kind']=='http_request')

def test_invalid_map(tmp_path,monkeypatch):
    _,root,_,parent=make(tmp_path,monkeypatch)
    with pytest.raises(ValueError):prepare(root,parent,{'https://svc.local':'missing'})
    with pytest.raises(ValueError):prepare(root,parent,{'https://svc.local/v2':'.'})

def test_literal_url_safety():
    for url in ['https://a:b@svc.local/x','https://svc.local/x/../y','https://svc.local/%2f','https://svc.local/x#frag','file:///etc/passwd','https://svc.local:abc/x']:
        assert origin_and_path(url) is None
    assert origin_and_path('https://SVC.local:443/x?secret=redacted')==('https://svc.local','/x',True)

def test_overlapping_route_withheld(tmp_path,monkeypatch):
    extra={'custom/main.py':'from fastapi import FastAPI\nfrom web import routes\napp=FastAPI()\napi=FastAPI()\napi.include_router(routes.router)\napp.mount("/v2", api)\n@app.get("/v2/items/{item}")\ndef duplicate(item: str): return item\n'}
    _,root,_,parent=make(tmp_path,monkeypatch,extra=extra);out,d=prepare(root,parent,{'https://svc.local':'.'})
    assert len([n for n in out['nodes'] if n['kind']=='endpoint'])==2
    assert not d['counts'].get('HTTP_ROUTE_LINK_ADDED')
    assert any(n['kind']=='http_request' and n['fact']['match_status']=='AMBIGUOUS' for n in out['nodes'])

@pytest.mark.skipif(importlib.util.find_spec('relate') is None,reason='native Relate unavailable')
def test_native(tmp_path,monkeypatch):
    pid,root,base,parent=make(tmp_path,monkeypatch);path=graph.store_path(pid);graph.persist(path,base,root);out,_=prepare(root,parent,{'https://svc.local':'.'});target=path.parent/'test-binding-http.rl';graph.persist(target,out,root)
    with graph.connection(target,True) as c:assert digest(graph.read_graph(c,pid))==digest(out)
    assert digest(graph.load(pid))==digest(base)

def test_origin_isolates_manifest_modules(tmp_path,monkeypatch):
    extra={}
    for name in ('serviceA','serviceB'):
        extra[name+'/pyproject.toml']='[project]\nname="'+name+'"\nversion="1"\n'
        extra[name+'/main.py']='from fastapi import FastAPI\napp=FastAPI()\n@app.get("/v2/items/one")\ndef handle(): return 1\n'
    _,root,_,parent=make(tmp_path,monkeypatch,extra=extra);out,d=prepare(root,parent,{'https://svc.local':'serviceA'})
    assert d['counts']['HTTP_ROUTE_LINK_ADDED']==2
    ns={n['id']:n for n in out['nodes']}
    assert all(ns[e['target']]['evidence']['file']=='serviceA/main.py' for e in out['relationships'] if e['relationship']=='POSSIBLE_HTTP_ROUTE')
    endpointB=next(n for n in ns.values() if n['kind']=='endpoint' and n['evidence']['file']=='serviceB/main.py')
    assert not failure_analyze(out,endpointB['id'],'endpoint_unavailable',5)['exposures']

def test_known_http_module_mutation(tmp_path,monkeypatch):
    _,root,_,parent=make(tmp_path,monkeypatch,extra={'custom/patch.py':'import requests as r\nr.get=lambda *args: 1\n'});out,d=prepare(root,parent,{'https://svc.local':'.'})
    assert all(n['fact']['transport']!='requests.get' for n in out['nodes'] if n['kind']=='http_request')

from test_java_semantic_v2 import make as project_fixture
from app.engine.semantic.typescript import compiler_path
from app.engine.integrated import analyze_project
from app.ingestion import importer

@pytest.mark.skipif(compiler_path() is None,reason='trusted TypeScript compiler unavailable')
def test_python_to_express(project_fixture):
    pid=project_fixture({'consumer/pyproject.toml':'[project]\nname="consumer"\nversion="1"\n','consumer/client.py':'import httpx\ndef call_service(): return httpx.get("https://svc.local/items/1")\n','server/package.json':'{"dependencies":{"express":"^4.19.0"}}','server/index.js':"const express=require('express'); const app=express(); function read(req,res){res.send('ok')} app.get('/items/:id',read);"})
    root=importer.ROOT/pid/'source';base=graph.assemble(analyze_project(pid,registered_dependencies=False,python_refined=True,javascript_architecture=True));first,_=roots(root,base);second,_=shared(root,first);parent,_=database(root,second);out,d=prepare(root,parent,{'https://svc.local':'server'})
    assert d['counts']['HTTP_ROUTE_LINK_ADDED']==1
    ep=next(n for n in out['nodes'] if n['kind']=='endpoint');assert ep['layer']=='javascript_architecture'
    assert any(x['node']['name']=='client.call_service' for x in failure_analyze(out,ep['id'],'endpoint_unavailable',5)['exposures'])
