import io, json, shutil, zipfile
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.ingestion import importer
from app.engine.inventory import classify
from app.engine.semantic import java
from app.engine.semantic.profile import analyze_semantic
from app.routes.semantic_v2 import router

@pytest.fixture
def make(tmp_path,monkeypatch):
    monkeypatch.setattr(importer,'ROOT',tmp_path/'projects')
    def create(items):
        data=io.BytesIO()
        with zipfile.ZipFile(data,'w') as z:
            for path,src in items.items():z.writestr(path,src)
        data.seek(0); return importer.from_zip(data,'fixture')['project_id']
    return create

@pytest.fixture(scope='module')
def require_jdk():
    if not shutil.which('java') or not shutil.which('javac'):pytest.skip('JDK unavailable')


def test_package_path_is_not_example_or_test():
    assert classify('src/main/java/com/example/test/A.java','Java')==('PRODUCTION','UNKNOWN')
    assert classify('src/test/java/com/example/A.java','Java')==('TEST','TEST')
    assert classify('examples/A.java','Java')[0]=='EXAMPLE'


def test_java_bindings_and_negative_cases(make,require_jdk):
    pid=make({
        'src/main/java/p/Base.java':'package p; public class Base { public int save(int x){return x;} public int save(String x){return 0;} }',
        'src/main/java/p/Child.java':'package p; public class Child extends Base {}',
        'src/main/java/q/Base.java':'package q; public class Base { public int save(int x){return 0;} }',
        'src/main/java/p/Run.java':'''package p; import java.util.List;
public class Run { Child service; int first=1, second=2;
 int run(){ return service.save(1); }
 int other(){ return service.save("x"); }
 int shadow(q.Base service){return service.save(1);}
 int chain(){return List.of("x").get(0).length();}
 int field(){return first;}
 int inherited(){return new Child().save(2);}
 int methodRef(){java.util.function.IntUnaryOperator fn=service::save; return fn.applyAsInt(1);}
 static { if (true) throw new RuntimeException("MUST_NOT_EXECUTE"); }
}''',
        'src/main/java/p/Event.java':'package p; public record Event(String email, boolean online) {}',
        'src/main/java/p/Bad.java':'''package p; public class Bad {
 void f(String s){} void f(Integer i){} void f2(){f(null);}
 void missing(){Unknown missing=null; missing.save(1);}
 void wrong(){new Base().save(true);}
}''',
        'src/main/java/p/UsesTest.java':'package p; class UsesTest {void f(){TestOnly.go();}}',
        'src/test/java/p/TestOnly.java':'package p; class TestOnly {static void go(){}}',
        'frontend/package.json':'{}','frontend/src/a.ts':'const a=1;'
    })
    r=analyze_semantic(pid,True); symbols={s['id']:s for s in r['symbols']}; refs=r['references'];
    assert r['java_semantic']['references']>0, r['warnings']
    def calls(file,name):return [x for x in refs if x['evidence']['file'].endswith('/'+file) and x['kind']=='CALL' and x['spelling']==name]
    saves=calls('Run.java','save'); assert len(saves)==4
    assert all(x['status']=='STATIC_RESOLVED' for x in saves)
    assert [(x['target_qualified_name'],x['target_signature']) for x in saves]==[('p.Base.save','(int)'),('p.Base.save','(java.lang.String)'),('q.Base.save','(int)'),('p.Base.save','(int)')]
    assert all(x['status']=='UNRESOLVED' for x in calls('Bad.java','f')+calls('Bad.java','save'))
    assert calls('UsesTest.java','go')[0]['status']=='UNRESOLVED'
    assert any(x['ownership']=='STANDARD_LIBRARY' and x['status']=='EXTERNAL' and x['target_qualified_name']=='java.lang.String.length' for x in refs)
    assert any(x['kind']=='METHOD_REFERENCE' and x['status']=='STATIC_RESOLVED' and x['target_qualified_name']=='p.Base.save' for x in refs)
    assert {'first','second'}<={s['name'] for s in symbols.values() if s['kind']=='field'}
    assert {'email','online'}<={s['name'] for s in symbols.values() if s['evidence']['file'].endswith('/Event.java')}
    assert all(e['source'] in symbols and e['target'] in symbols for e in r['relationships'])
    assert 'MUST_NOT_EXECUTE' not in json.dumps(r)
    assert not (importer.ROOT/pid/'graph.rl').exists()


def test_module_isolation_and_missing_dependencies(make,require_jdk):
    pid=make({'a/pom.xml':'<project/>','a/p/A.java':'package p; public class A { void f(){} void run(){f();} }','b/pom.xml':'<project/>','b/p/A.java':'package p; public class A { void f(){} void run(){f();} }','b/p/UnknownUse.java':'package p; class UnknownUse { Missing dependency; void run(){dependency.f();}}'})
    r=analyze_semantic(pid,True); s={x['id']:x for x in r['symbols']}
    calls=[x for x in r['references'] if x['kind']=='CALL' and x['spelling']=='f']; assert len(calls)==3
    assert sum(x['status']=='STATIC_RESOLVED' for x in calls)==2
    for x in calls:
        if x['status']=='STATIC_RESOLVED': assert s[x['target_ids'][0]]['module_id']==x['module_id']
    assert next(x for x in calls if x['evidence']['file'].endswith('UnknownUse.java'))['status']=='UNRESOLVED'


def test_parse_error_and_api(make,require_jdk):
    pid=make({'Bad.java':'class Bad { void x( }','Good.java':'class Good {void f(){} void g(){f();}}'})
    app=FastAPI();app.include_router(router); c=TestClient(app)
    a=c.post(f'/api/v2/projects/{pid}/semantic?include_facts=true'); assert a.status_code==200
    r=a.json(); assert any(x['file']=='Bad.java' and x['status']=='parse_error' for x in r['coverage']['file_details'])
    assert not any(s['evidence']['file']=='Bad.java' for s in r['symbols'])
    assert c.post('/api/v2/projects/invalid/semantic').status_code==404


def test_unavailable_worker_is_explicit(make,monkeypatch):
    pid=make({'A.java':'class A {}'});monkeypatch.setattr(java.shutil,'which',lambda _:None)
    r=analyze_semantic(pid,True);assert r['coverage']['files']=={'parser_unavailable':1} and not r['relationships']


def test_worker_protocol_rejects_bad_rows():
    with pytest.raises(ValueError):java.decode_rows(b'not valid base64!')
