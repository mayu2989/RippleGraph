import importlib.util
import pytest
from test_phase18a2_shared_v2 import setup
from app.engine.adaptive18a2.revision import prepare as shared_prepare
from app.engine.adaptive18a3.revision import prepare
from app.engine.semantic.audit import digest
from app.engine.adaptive17d2.traversal import failure_analyze
from app.graph import project_graph_v2 as graph

MODELS='from sqlalchemy.orm import declarative_base\nfrom sqlalchemy import Column, Integer\nBase=declarative_base()\nclass Item(Base):\n    __tablename__="items"\n    id=Column(Integer, primary_key=True)\nclass Other(Base):\n    __tablename__="others"\n    id=Column(Integer, primary_key=True)\n'
FACTORY='from sqlalchemy.orm import sessionmaker as maker\nFactory=maker(bind=None)\n'
REPO='from store.models import Item, Other\nfrom store.factory import Factory as sessions\ndef read_item():\n    with sessions() as s:\n        return s.query(Item).filter(Item.id==1).first()\ndef update_item():\n    with sessions.begin() as s:\n        s.query(Item).filter_by(id=1).update({Item.id:2})\ndef delete_item():\n    with sessions.begin() as s:\n        s.query(Item).filter_by(id=1).delete()\ndef add_item(item: Item):\n    with sessions.begin() as s:\n        s.add(item)\n'

def build(tmp_path,monkeypatch,layout='custom',factory=FACTORY,repo=REPO):
    data={layout+'/store/models.py':MODELS,layout+'/store/factory.py':factory,layout+'/store/repo.py':repo,layout+'/store/ops.py':'from store.repo import read_item\ndef read(): return read_item()\n'}
    pid,root,g,p=setup(tmp_path,monkeypatch,layout,extra=data);shared,_=shared_prepare(root,p);return pid,root,g,shared

@pytest.mark.parametrize('layout',['custom','arbitrary/nested'])
def test_factory_and_query(tmp_path,monkeypatch,layout):
    _,root,g,parent=build(tmp_path,monkeypatch,layout);before=digest(parent);out,detail=prepare(root,parent)
    assert detail['counts']['ADDED_OPERATION']==4
    assert detail['counts']['ADDED_EDGE']==8
    ops=[n for n in out['nodes'] if n['kind']=='database_operation'];assert sorted(n['fact']['operation'] for n in ops)==['DELETE','READ','SAVE','UPDATE']
    assert all(n['status']=='CANDIDATE' and n['fact']['session_lineage']['factory']['file'].endswith('/factory.py') for n in ops)
    ns={n['name']:n['id'] for n in out['nodes']};prefix=layout.replace('/','.')+'.'
    reached={r['node']['id'] for r in failure_analyze(out,ns['items'],'database_unavailable',6)['exposures']}
    assert ns[prefix+'store.repo.read_item'] in reached and ns[prefix+'service.work.run'] in reached
    assert not failure_analyze(out,ns['others'],'database_unavailable',6)['exposures']
    assert digest(parent)==before and digest(prepare(root,parent)[0])==digest(out)
    assert {e['id']:e for e in out['relationships'] if e['id'] in {x['id'] for x in parent['relationships']}}=={e['id']:e for e in parent['relationships']}

@pytest.mark.parametrize('factory',[FACTORY+'Factory=object()\n','def maker(**kw): return object()\nFactory=maker(bind=None)\n','from sqlalchemy.orm import sessionmaker\nFactory=sessionmaker(class_=Custom)\n',FACTORY+'Factory.configure(class_=Custom)\n'])
def test_factory_not_unique_or_builtin(tmp_path,monkeypatch,factory):
    _,root,_,parent=build(tmp_path,monkeypatch,factory=factory);out,r=prepare(root,parent);assert not [n for n in out['nodes'] if n['kind']=='database_operation']

def test_shadow_and_dynamic_query(tmp_path,monkeypatch):
    repo='from store.models import Item, Other\nfrom store.factory import Factory\ndef read_item(Factory):\n    with Factory() as s: return s.query(Item).all()\ndef dynamic(model):\n    with Factory() as s: return s.query(model).all()\ndef joined():\n    with Factory() as s: return s.query(Item).join(Other).all()\ndef rebind():\n    with Factory() as s:\n        s=object()\n        return s.query(Item).all()\ndef not_executed():\n    with Factory() as s: return s.query(Item)\n'
    _,root,_,parent=build(tmp_path,monkeypatch,repo=repo);out,r=prepare(root,parent);assert not [n for n in out['nodes'] if n['kind']=='database_operation']

@pytest.mark.skipif(importlib.util.find_spec('relate') is None,reason='native Relate unavailable')
def test_native(tmp_path,monkeypatch):
    pid,root,g,parent=build(tmp_path,monkeypatch);path=graph.store_path(pid);graph.persist(path,g,root);out,_=prepare(root,parent);target=path.parent/'test-db-lineage.rl';graph.persist(target,out,root)
    with graph.connection(target,True) as c:assert digest(graph.read_graph(c,pid))==digest(out)
    assert digest(graph.load(pid))==digest(g)
