import importlib.util
from pathlib import Path
import pytest
from app.engine.inventory import inventory,snapshot
from app.engine.adaptive18a1.roots import discover
from app.engine.adaptive18a1.revision import prepare
from app.engine.semantic.audit import digest
from app.engine.integrated import analyze_project
from app.graph import project_graph_v2 as graph
from app.ingestion import importer
from app.engine.adaptive17d2.traversal import change_analyze,failure_analyze
import zipfile


def fixture(tmp_path,monkeypatch,layout='libarea',extra=None,declared=False):
    monkeypatch.setattr(importer,'ROOT',tmp_path/'projects');archive=tmp_path/'fixture.zip'
    data={'pyproject.toml':'[project]\nname="demo"\nversion="1"\n'+('[tool.setuptools.package-dir]\n""="'+layout+'"\n' if declared else ''),layout+'/store/ops.py':'def read(): return 1\ndef other(): return 2\n',layout+'/service/work.py':'from store import ops\ndef run(): return ops.read()\ndef shadow(ops): return ops.read()\n',layout+'/web/routes.py':'from service.work import run\nfrom store.ops import other\ndef handle(): return run()\ndef not_run(): return other()\n',layout+'/web/check.py':'import store.ops\ndef probe(): return store.ops.read()\n'}
    data.update(extra or {})
    with zipfile.ZipFile(archive,'w') as z:
        for k,v in data.items():z.writestr('repo/'+k,v)
    with archive.open('rb') as f:pid=importer.from_zip(f,'fixture',source='github')['project_id']
    root=importer.ROOT/pid/'source';g=graph.assemble(analyze_project(pid,registered_dependencies=False,python_refined=True))
    return pid,root,g

def pairs(g):
    names={n['id']:n['name'] for n in g['nodes']};return {(names[e['source']],names[e['target']]) for e in g['relationships'] if e['id'].startswith('root-aware-call:')}

@pytest.mark.parametrize('layout',['libarea','backend_code','custom/deep'])
def test_discovery_generalization(tmp_path,monkeypatch,layout):
    pid,root,g=fixture(tmp_path,monkeypatch,layout);old=digest(g);out,r=prepare(root,g);prefix=layout.replace('/','.')+'.'
    assert r['counts']['ADDED_ROOT_AWARE_CALL']==4
    assert (prefix+'service.work.run',prefix+'store.ops.read') in pairs(out)
    assert not any('shadow' in a for a,b in pairs(out))
    assert digest(g)==old and digest(prepare(root,g)[0])==digest(out)
    assert all(e['status']=='CANDIDATE' and not e['verified_impact_allowed'] for e in out['relationships'] if e['id'].startswith('root-aware-call:'))
    ids={n['name']:n['id'] for n in out['nodes']};target=ids[prefix+'store.ops.read'];caller=ids[prefix+'web.routes.handle']
    assert caller in {x['node']['id'] for x in change_analyze(out,target,'possible',5)['impacts']}
    assert caller not in {x['node']['id'] for x in change_analyze(out,target,'static',5)['impacts']}
    assert caller in {x['node']['id'] for x in failure_analyze(out,target,'component_error',5)['exposures']}

def test_manifest_root(tmp_path,monkeypatch):
    _,root,g=fixture(tmp_path,monkeypatch,declared=True);_,r=prepare(root,g);assert next(iter(r['roots'].values()))['status']=='DECLARED_ROOT'

def test_collision_with_canonical(tmp_path,monkeypatch):
    _,root,g=fixture(tmp_path,monkeypatch,extra={'store/ops.py':'def read():return 9\n'});out,r=prepare(root,g);assert not pairs(out)

def test_ambiguous_alternate_root(tmp_path,monkeypatch):
    _,root,g=fixture(tmp_path,monkeypatch,extra={'alternate/store/ops.py':'def read():return 9\n'});out,r=prepare(root,g);assert not pairs(out)

def test_single_unconfirmed_import(tmp_path,monkeypatch):
    _,root,g=fixture(tmp_path,monkeypatch,extra={'libarea/web/routes.py':'def handle(): pass\n','libarea/web/check.py':'def probe(): pass\n'});out,r=prepare(root,g);assert not pairs(out)

@pytest.mark.skipif(importlib.util.find_spec('relate') is None,reason='native Relate unavailable')
def test_native_candidate(tmp_path,monkeypatch):
    pid,root,g=fixture(tmp_path,monkeypatch);path=graph.store_path(pid);graph.persist(path,g,root);out,_=prepare(root,graph.load(pid));target=path.parent/'test-root-graph.rl';graph.persist(target,out,root)
    with graph.connection(target,True) as c:assert digest(graph.read_graph(c,pid))==digest(out)
    assert digest(graph.load(pid))==digest(g)
