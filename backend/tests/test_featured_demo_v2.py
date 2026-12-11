import importlib.util
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.release18a5 import app
from app.engine.release18a5 import featured, pipeline
from app.engine.semantic.audit import digest
from app.engine.adaptive17d2.traversal import failure_analyze
from app.ingestion import importer
from app.graph import project_graph_v2 as graph
SOURCE = Path(__file__).resolve().parents[2] / 'docs/v2/demo/fulfillment'


def test_featured_api(tmp_path, monkeypatch):
    monkeypatch.setattr(importer, 'ROOT', tmp_path/'projects')
    graphs = {}
    def build(pid):
        graphs[pid] = pipeline.compute(pid)
        return {'persisted': True, 'readback_verified': True}  # explicit storage substitute
    monkeypatch.setattr(pipeline, 'build', build)
    monkeypatch.setattr(pipeline, 'load', lambda pid: graphs[pid])
    client = TestClient(app)
    url = '/api/v2/projects/workbench/featured'
    assert client.get(url).json()['status'] == 'NOT_PREPARED'
    row = featured.prepare(SOURCE)
    assert row['status'] == 'READY' and featured.prepare(SOURCE) == row
    assert client.get(url).json() == row
    assert client.post('/api/v2/projects/'+row['project_id']+'/graph/build', json={}).status_code == 422
    g = graphs[row['project_id']]
    db = row['examples']['database']
    exposed = failure_analyze(g, db['node_id'], db['scenario'], 6)['exposures']
    assert {e['node']['name'] for e in exposed if e['node']['kind']=='endpoint'} == {'/orders/{order_id}', '/orders/{order_id}/ship', '/dashboard'}
    assert digest(g) == row['graph_digest']
    g['nodes'][0]['name'] += '-changed'
    assert client.get(url).json()['status'] == 'STALE'


@pytest.mark.skipif(importlib.util.find_spec('relate') is None, reason='native Relate unavailable')
def test_native_featured(tmp_path, monkeypatch):
    monkeypatch.setattr(importer, 'ROOT', tmp_path/'projects')
    row = featured.prepare(SOURCE)
    assert featured.read() == row
    assert digest(pipeline.load(row['project_id'])) == row['graph_digest']
    assert featured.prepare(SOURCE) == row
    assert len(list((importer.ROOT / row['project_id']).glob('unified-18a5-*/graph.rl'))) == 1
