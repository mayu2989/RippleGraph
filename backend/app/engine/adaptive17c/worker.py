"""Isolated subprocess; full declaration universe, assigned call sites only."""
import json,sys,resource,signal,hashlib
from pathlib import Path
from collections import Counter,defaultdict
# -I excludes script directory, only add trusted installed backend explicitly.
sys.path.insert(0,str(Path(__file__).resolve().parents[3]))
from app.engine.adaptive17c.index import source_index
from app.engine.adaptive.provider import observation,digest,key

def collect(root,files,snap,assigned):
    import jedi
    if jedi.__version__!='0.20.0':raise ValueError('Jedi 0.20.0 required')
    jedi.settings.allow_unsafe_interpreter_executions=False;jedi.settings.auto_import_modules=[]
    project=jedi.Project(root,smart_sys_path=False,load_unsafe_extensions=False,sys_path=[str(root)])
    defs,calls,texts,failures=source_index(root,files);hashes={f:h for f,_,h in files}
    pkg=Path(jedi.__file__).parent;fingerprint=hashlib.sha256()
    for p in sorted(p for p in pkg.rglob('*') if p.is_file() and p.suffix in {'.py','.pyi','.json'}):
        fingerprint.update(p.relative_to(pkg).as_posix().encode()+b'\0'+hashlib.sha256(p.read_bytes()).digest())
    info={'name':'jedi','version':jedi.__version__,'python':sys.version.split()[0],'package_sha256':fingerprint.hexdigest(),'config_sha256':digest({'smart_sys_path':False,'unsafe_extensions':False,'auto_import_modules':[],'sys_path':'snapshot-only','goto':True,'batch_policy':'17C1'})}
    name_index=defaultdict(list)
    for k,d in defs.items():name_index[(k[0],k[1],d['name_column'],d['name'])].append(k)
    rows=[];counts=Counter();byfile=defaultdict(list)
    for k in assigned:
        c=calls[tuple(k)];byfile[c['site']['file']].append(c)
    def alarm(*_):raise TimeoutError('file timeout')
    signal.signal(signal.SIGALRM,alarm)
    file_errors={}
    for f,sites in sorted(byfile.items()):
        signal.alarm(12)
        try:
            script=jedi.Script(code=texts[f],path=root/f,project=project)
            lines=texts[f].splitlines()
            for c in sites:
                s=c['callee'];line=s['end_line'];col=len(lines[line-1].encode()[:s['end_column']-1].decode());targets=set();other=0
                try:
                    for n in script.goto(line,col,follow_imports=True,follow_builtin_imports=False):
                        if n.module_path is None:other+=1;continue
                        try:p=Path(n.module_path).resolve().relative_to(root).as_posix()
                        except ValueError:other+=1;continue
                        ks=name_index.get((p,n.line,n.column,n.name),[])
                        if n.type=='function' and len(ks)==1:targets.add(ks[0])
                        else:other+=1
                    reason='UNIQUE_LOCAL_DECLARATION' if len(targets)==1 and not other else 'AMBIGUOUS_OR_UNMAPPED' if targets or other else 'NO_RESULT'
                except TimeoutError:raise
                except Exception:reason='RESOLVER_ERROR';targets=set()
                counts[reason]+=1
                declarations=[dict(span=defs[k]['span'],file_sha256=hashes[k[0]],name=defs[k]['name'],qualname=defs[k]['qualname'],decorated=defs[k]['decorated']) for k in sorted(targets)]
                rows.append(observation(info,snap,hashes,'DECL_REF',c['site'],owner=defs[c['owner']]['span'],callee=c['callee'],targets=declarations,resolution=reason,assumptions=['static declaration, not runtime dispatch'],runtime_verified=False))
        except TimeoutError:file_errors[f]='FILE_TIMEOUT'
        except Exception:file_errors[f]='FILE_ERROR'
        finally:signal.alarm(0)
    return dict(provider=info,observations=rows,counts=dict(counts),file_errors=file_errors,index_failed_files=failures)

if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CPU,(60,65));resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3));resource.setrlimit(resource.RLIMIT_FSIZE,(24*1024**2,24*1024**2))
    data=json.load(sys.stdin);result=collect(Path(data['root']).resolve(strict=True),data['files'],data['snapshot'],data['assigned']);json.dump(result,sys.stdout,ensure_ascii=False)
