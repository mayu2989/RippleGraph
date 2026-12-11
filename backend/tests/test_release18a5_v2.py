import io,zipfile,importlib.util
import pytest
from fastapi.testclient import TestClient
from app.release18a5 import app
from app.engine.release18a5 import pipeline as p, explanation, demo
from app.engine.semantic.audit import digest
from app.engine.adaptive17d2 import traversal
from app.ingestion import importer
from app.graph import project_graph_v2 as graph
from test_phase18a4_binding_http_v2 import make
from app.engine.semantic.typescript import compiler_path


def test_unified_python(tmp_path,monkeypatch):
    pid,root,base,parent=make(tmp_path,monkeypatch)
    g=p.compute(pid,origins={'https://svc.local':'.'})
    stage=p.meta(g)['unified_release']['stages']
    assert all(stage[n]['status']=='COMPLETED' for n in ['python_semantics','dispatch','source_roots','shared_context','database_lineage','binding_http'])
    assert p.meta(g)['unified_release']['provider_called'] is False
    ep=next(n for n in g['nodes'] if n['kind']=='endpoint')
    assert any(x['node']['name']=='custom.client.send' for x in traversal.failure_analyze(g,ep['id'],'endpoint_unavailable',5)['exposures'])
    assert not graph.store_path(pid).exists()
    assert digest(p.compute(pid,origins={'https://svc.local':'.'}))==digest(g)


def test_api_queries_and_ai_preview(tmp_path,monkeypatch):
    pid,_,_,_=make(tmp_path,monkeypatch);g=p.compute(pid,origins={'https://svc.local':'.'})
    # Exercise HTTP contract without pretending memory is Relate.
    monkeypatch.setattr(p,'load',lambda x:g if x==pid else (_ for _ in ()).throw(graph.GraphNotBuilt()))
    client=TestClient(app);url='/api/v2/projects/'+pid
    assert client.get('/').status_code==200
    assert client.get(url+'/graph/stats').json()['graph_digest']==digest(g)
    assert client.get(url+'/graph',params={'limit':1}).status_code==200
    ep=next(n for n in g['nodes'] if n['kind']=='endpoint');q={'node_id':ep['id'],'scenario':'endpoint_unavailable','depth':5}
    assert client.get(url+'/graph/failure',params=q).json()['exposures']
    assert client.get(url+'/graph/neighbors',params={'node_id':ep['id']}).status_code==200
    payload={**q,'analysis':'failure'}
    local=client.post(url+'/graph/explain',json=payload).json();assert local['provider_called'] is False and local['technical_paths']
    monkeypatch.setenv('RIPPLEGRAPH_AI_ENABLED','1');monkeypatch.setenv('RIPPLEGRAPH_AI_ENDPOINT','https://example.invalid/v1/chat/completions');monkeypatch.setenv('RIPPLEGRAPH_AI_MODEL','test')
    called=[]
    def provider(packet,dest):called.append(packet);return {'claims':[]}
    monkeypatch.setattr(explanation.ai,'explanation_provider',provider)
    preview=client.post(url+'/ai/explain',json=payload).json();assert not called and preview['provider_called'] is False
    approved=client.post(url+'/ai/explain',json={**payload,'review_digest':preview['review_digest']});assert approved.status_code==200 and len(called)==1
    assert client.post(url+'/ai/explain',json={**payload,'review_digest':preview['review_digest']}).status_code==422


def test_conflict_rejected(tmp_path,monkeypatch):
    _,_,base,_=make(tmp_path,monkeypatch);from copy import deepcopy
    a=deepcopy(base);b=deepcopy(base);n=next(n for n in a['nodes'] if n['kind']=='function');m=next(x for x in b['nodes'] if x['id']==n['id']);n['name']='A';m['name']='B'
    with pytest.raises(ValueError,match='conflict'):p.merge(base,[('a',a),('b',b)])


@pytest.mark.skipif(compiler_path() is None,reason='trusted TypeScript compiler unavailable')
def test_mixed(tmp_path,monkeypatch):
    monkeypatch.setattr(importer,'ROOT',tmp_path/'projects');buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        z.writestr('consumer/pyproject.toml','[project]\nname="consumer"\nversion="1"\n');z.writestr('consumer/client.py','import httpx\ndef call_service(): return httpx.get("https://svc.local/items/1")\n');z.writestr('server/package.json','{"dependencies":{"express":"^4.19.0"}}');z.writestr('server/index.js',"const express=require('express'); const app=express(); function read(req,res){res.send('ok')} app.get('/items/:id',read);")
    buf.seek(0);pid=importer.from_zip(buf,'mixed')['project_id'];g=p.compute(pid,origins={'https://svc.local':'server'});st=p.meta(g)['unified_release']['stages'];assert st['typescript_declarations']['status']=='COMPLETED' and st['binding_http']['status']=='COMPLETED'
    ep=next(n for n in g['nodes'] if n['kind']=='endpoint');assert any(x['node']['name']=='client.call_service' for x in traversal.failure_analyze(g,ep['id'],'endpoint_unavailable',5)['exposures'])


@pytest.mark.skipif(importlib.util.find_spec('relate') is None,reason='native Relate unavailable')
def test_native_upload_to_graph(tmp_path,monkeypatch):
    monkeypatch.setattr(importer,'ROOT',tmp_path/'projects');buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:z.writestr('ledger.py','def balance():return 1\ndef summary():return balance()\n')
    client=TestClient(app);r=client.post('/api/projects/import/zip',files={'file':('ledger.zip',buf.getvalue(),'application/zip')});assert r.status_code==200;pid=r.json()['project_id'];url='/api/v2/projects/'+pid
    r=client.post(url+'/graph/build',json={});assert r.status_code==200 and r.json()['readback_verified'];g=p.load(pid);assert digest(g)==r.json()['graph_digest'];assert not graph.store_path(pid).exists()
    root=next(n['id'] for n in g['nodes'] if n['name']=='ledger.balance');assert client.get(url+'/graph/impact',params={'node_id':root}).json()['impacts']
    assert client.post(url+'/graph/explain',json={'node_id':root}).json()['technical_paths'];assert client.post(url+'/graph/build',json={}).status_code==200
    assert len(list((importer.ROOT/pid).glob('unified-18a5-*/graph.rl')))==2
