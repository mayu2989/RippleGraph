"""Curated source-only demo. No fabricated graphs or recorded provider output."""
import io
import json
import zipfile
from pathlib import Path
from app.ingestion import importer
from app.graph import project_graph_v2 as graph
from app.engine.semantic.audit import digest
from app.engine.adaptive17d2 import traversal
from . import pipeline

FILES = ('pyproject.toml', 'main.py', 'store/__init__.py', 'store/models.py', 'store/database.py', 'store/repository.py', 'store/service.py')


def path():
    return importer.ROOT.parent / 'featured-fulfillment-18a5.json'


def examples(g):
    def select(kind, name):
        ns = [n for n in g['nodes'] if n['kind'] == kind and n['name'] == name]
        if len(ns) != 1:
            raise ValueError('Featured demo declaration missing: ' + name)
        return ns[0]['id']
    table = select('logical_table', 'orders')
    repo = select('function', 'store.repository.read_order')
    api = select('endpoint', '/orders/{order_id}')
    catalog = select('endpoint', '/catalog/{product_id}')
    expected = {api, select('endpoint', '/orders/{order_id}/ship'), select('endpoint', '/dashboard')}
    failure = traversal.failure_analyze(g, table, 'database_unavailable', 6)
    exposed = {e['node']['id'] for e in failure['exposures']}
    if not expected <= exposed or catalog in exposed:
        raise ValueError('Featured database exposure regression')
    component = traversal.failure_analyze(g, repo, 'component_error', 6)
    change = traversal.change_analyze(g, repo, 'possible', 6)
    if api not in {e['node']['id'] for e in component['exposures']} or api not in {e['node']['id'] for e in change['impacts']}:
        raise ValueError('Featured function impact regression')
    return {'database': {'node_id': table, 'view': 'failure', 'scenario': 'database_unavailable'},
            'component': {'node_id': repo, 'view': 'failure', 'scenario': 'component_error'},
            'change': {'node_id': repo, 'view': 'change'},
            'dependency': {'node_id': api, 'view': 'dependency'},
            'architecture': {'view': 'architecture'}}


def read():
    if not path().is_file():
        return {'status': 'NOT_PREPARED', 'notice': 'Start the launcher with --prepare-demo to prepare the featured source project.'}
    try:
        row = json.loads(path().read_text()); g = pipeline.load(row['project_id'])
        if digest(g) != row['graph_digest'] or examples(g) != row['examples']:
            raise ValueError('Featured demo changed')
        return {**row, 'status': 'READY'}
    except (OSError, ValueError, KeyError, graph.GraphProblem, graph.GraphNotBuilt):
        return {'status': 'STALE', 'notice': 'Prepare the featured demo again with --prepare-demo.'}


def prepare(source):
    old = read()
    if old['status'] == 'READY':
        return old
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name in FILES:
            z.write(Path(source) / name, name)
    buf.seek(0)
    pid = importer.from_zip(buf, 'fulfillment-demo')['project_id']
    result = pipeline.build(pid)
    if not result.get('persisted') or not result.get('readback_verified'):
        raise ValueError('Featured demo persistence was not verified')
    g = pipeline.load(pid)
    row = {'project_id': pid, 'graph_digest': digest(g), 'source_snapshot': pipeline.meta(g)['source_snapshot'],
           'examples': examples(g), 'label': 'Order fulfillment · guided source demo', 'ai_recording_status': 'NOT_BUNDLED'}
    pipeline.atomic_json(path(), row)
    return {**row, 'status': 'READY'}
