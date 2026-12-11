"""Bounded, isolated-process Jedi declaration observations. Local trusted operator only."""
import ast, hashlib, json, os, sys, signal, re
from pathlib import Path
from collections import Counter, defaultdict

VERSION='17A-observations-v1'
FUN=(ast.FunctionDef,ast.AsyncFunctionDef)

def span(file,n):
    return dict(file=file,line=n.lineno,column=n.col_offset+1,end_line=n.end_lineno,end_column=n.end_col_offset+1)

def key(s): return (s['file'],s['line'],s['column'],s['end_line'],s['end_column'])
def digest(x): return hashlib.sha256(json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()

def source_index(root, files):
    defs={}; calls={}; texts={}; failures=[]; node_count=0
    class Visitor(ast.NodeVisitor):
        def __init__(self,f):self.file=f;self.owner=None;self.names=[]
        def visit_ClassDef(self,n):
            old=self.owner;self.owner=None;self.names.append(n.name)
            for x in n.body:self.visit(x)
            self.names.pop();self.owner=old
        def visit_FunctionDef(self,n):
            old=self.owner;self.names.append(n.name);self.owner=key(span(self.file,n))
            line=texts[self.file].splitlines()[n.lineno-1];start=len(line.encode()[:n.col_offset].decode())
            match=re.match(r'(?:async\s+)?def\s+([^\s(\[]+)',line[start:])
            if not match or match.group(1)!=n.name:raise ValueError('unsupported declaration coordinates')
            defs[self.owner]={'span':span(self.file,n),'name':n.name,'qualname':'.'.join(self.names),'name_column':start+match.start(1),'decorated':bool(n.decorator_list)}
            for x in n.body:self.visit(x)
            self.names.pop();self.owner=old
        visit_AsyncFunctionDef=visit_FunctionDef
        def visit_Lambda(self,n):pass
        def visit_Call(self,n):
            if self.owner is not None and isinstance(n.func,(ast.Name,ast.Attribute)):
                calls[key(span(self.file,n))]={'site':span(self.file,n),'callee':span(self.file,n.func),'owner':self.owner,'spelling':n.func.id if isinstance(n.func,ast.Name) else n.func.attr}
            self.generic_visit(n)
    if len(files)>250 or sum(f[1] for f in files)>8*1024*1024:raise ValueError('provider source budget exceeded')
    for f,size,h in files:
        p=root/f
        if p.is_symlink() or not p.resolve().is_relative_to(root):raise ValueError('unsafe source')
        raw=p.read_bytes()
        if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=h:raise ValueError('source mismatch')
        try:
            texts[f]=raw.decode('utf-8');tree=ast.parse(texts[f],filename=f)
            node_count+=sum(1 for _ in ast.walk(tree))
            if node_count>200000:raise OverflowError('AST budget')
            Visitor(f).visit(tree)
        except (SyntaxError,UnicodeError,ValueError,RecursionError):
            failures.append(f);texts.pop(f,None)
            defs={k:v for k,v in defs.items() if k[0]!=f};calls={k:v for k,v in calls.items() if k[0]!=f}
    if len(calls)>5000:raise ValueError('call budget exceeded')
    return defs,calls,texts,failures

def observation(provider,snapshot,hashes,kind,site,**details):
    row=dict(version=VERSION,provider=provider,snapshot_sha256=snapshot,file_sha256=hashes[site['file']],kind=kind,site=site,**details)
    return dict(obs_id='observation:'+digest(row),**row)

def collect(root,files,snap):
    import jedi
    if jedi.__version__!='0.20.0':raise ValueError('tested Jedi version 0.20.0 required')
    jedi.settings.allow_unsafe_interpreter_executions=False;jedi.settings.auto_import_modules=[]
    project=jedi.Project(root,smart_sys_path=False,load_unsafe_extensions=False,sys_path=[str(root)])
    defs,calls,texts,failures=source_index(root,files); hashes={f:h for f,_,h in files}
    # Fingerprint package sources including bundled typeshed; do not identify host paths in reports.
    pkg=Path(jedi.__file__).parent
    package_files=sorted(p for p in pkg.rglob('*') if p.is_file() and p.suffix in {'.py','.pyi','.json'})
    fingerprint=hashlib.sha256()
    for p in package_files:fingerprint.update(p.relative_to(pkg).as_posix().encode()+b'\0'+hashlib.sha256(p.read_bytes()).digest())
    info={'name':'jedi','version':jedi.__version__,'python':sys.version.split()[0],'package_sha256':fingerprint.hexdigest(),'config_sha256':digest({'smart_sys_path':False,'unsafe_extensions':False,'auto_import_modules':[],'sys_path':'snapshot-only','goto':True})}
    name_index=defaultdict(list)
    for k,d in defs.items():name_index[(k[0],k[1],d['name_column'],d['name'])].append(k)
    rows=[];counts=Counter();byfile=defaultdict(list)
    for c in calls.values():byfile[c['site']['file']].append(c)
    def alarm(*_):raise TimeoutError('file timeout')
    signal.signal(signal.SIGALRM,alarm)
    for f,sites in sorted(byfile.items()):
        script=None;signal.alarm(12);timed_out=False
        try:
            script=jedi.Script(code=texts[f],path=root/f,project=project)
            for c in sites:
                s=c['callee'];line=s['end_line'];col=len(texts[f].splitlines()[line-1].encode()[:s['end_column']-1].decode())
                targets=set();other=0
                try:
                    names=script.goto(line,col,follow_imports=True,follow_builtin_imports=False)
                    for n in names:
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
        except TimeoutError:timed_out=True;failures.append(f)
        except Exception:failures.append(f)
        finally:signal.alarm(0)
        if timed_out:counts['FILE_TIMEOUT']+=1
    return dict(provider=info,observations=rows,counts=dict(counts),files=len(texts),call_sites=len(calls),failed_files=sorted(set(failures)),runtime_verified=False)

if __name__=='__main__':
    # Input supplied by trusted parent only. No imported application modules.
    import resource
    resource.setrlimit(resource.RLIMIT_CPU,(140,145))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    data=json.load(sys.stdin); result=collect(Path(data['root']).resolve(strict=True),data['files'],data['snapshot']);json.dump(result,sys.stdout,ensure_ascii=False)
