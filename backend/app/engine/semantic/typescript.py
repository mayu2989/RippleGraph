"""Bounded local TS/JS compiler prototype; no project execution or package installation."""
from collections import defaultdict
from dataclasses import dataclass
import json,os,re,shutil,subprocess,tempfile,threading
from pathlib import Path
from ..contracts import Batch, Symbol, Reference, Relationship, Evidence, ident, ContractError
from app.analyzers.source_analysis import MAX_FACTS

WORKER=Path(__file__).resolve().parents[3]/'workers/typescript-analyzer/worker.cjs'
LOCK=threading.Lock()
METHOD='typescript_compiler_binding'
FRAMEWORK_PACKAGES=frozenset({'express','@nestjs/common','@nestjs/core','@nestjs/swagger','react','react-dom'})
@dataclass(frozen=True)
class TSCallableSymbol(Symbol):
    has_implementation:bool=False

@dataclass(frozen=True)
class TSReference(Reference):
    target_qualified_name:str|None=None
    resolution_reason:str|None=None
    start_offset_utf16:int|None=None
    end_offset_utf16:int|None=None
    dependency_artifact:dict|None=None

def compiler_path():
    explicit=os.environ.get('RIPPLEGRAPH_TYPESCRIPT_MODULE')
    if explicit: p=Path(explicit).expanduser().resolve()
    else:
        tsc=shutil.which('tsc')
        if not tsc:return None
        p=Path(tsc).resolve().parent.parent/'lib/typescript.js'
    return p if p.is_file() else None

class TypeScriptSemanticAdapter:
    name='typescript-compiler-semantic';level='L3_SEMANTIC';languages=frozenset({'JavaScript','TypeScript'})
    def __init__(self,dependency_aware=False,architecture=False):
        self.diagnostics={};self.versions=set();self.dependency_aware=dependency_aware;self.dependencies={};self.configurations={};self.config_diagnostics={}
        self.architecture=architecture
        self.architecture_observations=[]
    def analyze_project(self,context,files,read_source):
        node=shutil.which('node'); compiler=compiler_path()
        if not node or not compiler or not WORKER.is_file():return {f.path:Batch('parser_unavailable',reason='Trusted Node and TypeScript compiler required') for f in files}
        groups=defaultdict(list)
        for f in files:groups[f.module_id].append(f)
        if len(groups)>8 or len(files)>500 or sum(f.bytes for f in files)>12*1024*1024:return {f.path:Batch('limit_skipped',reason='TS worker input budget') for f in files}
        if not LOCK.acquire(False):return {f.path:Batch('adapter_error',reason='TS worker busy') for f in files}
        try:
            result={}
            for group in groups.values():
                try:
                    payload={'files':[{'path':f.path,'text':read_source(f).decode('utf-8')} for f in group]}
                    if self.architecture:
                        mid=group[0].module_id
                        module=next(m for m in context.modules if m['id']==mid)
                        root=Path(module['root'])
                        manifest=next((f for f in context.files if f.path==(root/'package.json').as_posix()),None)
                        declared=set()
                        if manifest and manifest.bytes<=1024*1024:
                            try:
                                package=json.loads(read_source(manifest))
                            except (ValueError,UnicodeError):
                                package={}
                            if isinstance(package,dict):
                                for field in ('dependencies','devDependencies','peerDependencies','optionalDependencies'):
                                    deps=package.get(field)
                                    if isinstance(deps,dict):
                                        declared.update(name for name,version in deps.items() if name in FRAMEWORK_PACKAGES
                                                        and isinstance(version,str) and re.fullmatch(r'(?:latest|[~^<>=*|vV0-9.xX +\-]+)',version))
                        payload.update(architecture=True,framework_packages=sorted(declared),
                                       framework_custom_config=any(f.module_id==mid and Path(f.path).name.startswith('tsconfig') for f in context.files))
                    if self.dependency_aware:
                        from .npm_types import load
                        mid=group[0].module_id; mod=next(m for m in context.modules if m['id']==mid)
                        try:deps,packages,meta=load(context,mid)
                        except (OSError,ValueError,KeyError,TypeError):
                            self.dependencies[mid]={"status":"INVALID","reason":"Registered declaration bundle invalid or stale"};raise
                        self.dependencies[mid]=meta
                        configs={f.path:read_source(f).decode('utf-8') for f in context.files if f.module_id==mid and f.path.endswith('.json') and f.bytes<=1024*1024}
                        if sum(len(x) for x in configs.values())>4*1024*1024:raise ValueError('Config input budget')
                        payload.update(configs=configs,dependencies=deps,packages=packages,module_root=mod['root'],configured=True)
                    data=json.dumps(payload).encode()
                    with tempfile.TemporaryDirectory(prefix='rg-ts-') as tmp, tempfile.TemporaryFile() as out:
                        p=subprocess.run([node,'--max-old-space-size=768',str(WORKER),str(compiler)],input=data,cwd=tmp,env={'PATH':os.defpath,'HOME':tmp,'LANG':'C.UTF-8'},stdout=out,stderr=subprocess.DEVNULL,timeout=60)
                        if p.returncode:raise ValueError('worker failed')
                        out.seek(0);raw=out.read(32*1024*1024+1)
                    if len(raw)>32*1024*1024:raise ValueError('output limit')
                    parsed=json.loads(raw)
                    if self.dependency_aware:
                        self.configurations[group[0].module_id]=parsed.get('configurations',[])
                        self.config_diagnostics[group[0].module_id]=parsed.get('config_diagnostics',[])
                    result.update(self.convert(context,group,parsed))
                except ContractError:raise
                except (OSError,ValueError,KeyError,TypeError,UnicodeError,subprocess.TimeoutExpired):result.update({f.path:Batch('adapter_error',reason='TS worker failed or exceeded limits; no facts published') for f in group})
            if sum(len(b.symbols)+len(b.references)+len(b.relationships) for b in result.values())>MAX_FACTS:
                self.architecture_observations.clear()
                return {f.path:Batch('limit_skipped',reason='TS fact budget') for f in files}
            return result
        finally:LOCK.release()
    def convert(self,context,files,raw):
        fm={f.path:f for f in files}; rows=raw['results']; self.versions.add(raw['version'])
        if set(rows)!=set(fm):raise ValueError('Missing coverage')
        batches={}; ids={}
        for p,r in rows.items():
            if r['status'] not in {'parsed','partial','parse_error'}:raise ValueError('Invalid status')
            self.diagnostics[p]=r['diagnostics'];batches[p]=Batch(r['status'],reason=f"{len(r['diagnostics'])} TypeScript diagnostics" if r['status']!='parsed' else None)
            for s in r['symbols']:
                if s['key'] in ids:raise ValueError('Duplicate symbol')
                ids[s['key']]=ident('symbol',context.project_id,fm[p].module_id,fm[p].language,p,s['key'])
        def ev(p,x):return Evidence(p,x['line'],x['column'],x['end_line'],METHOD)
        for p,r in rows.items():
            f=fm[p]; b=batches[p]
            for s in r['symbols']:
                extras={'has_implementation':s['has_implementation']} if 'has_implementation' in s else {}
                symbol_type=TSCallableSymbol if extras else Symbol
                b.symbols.append(symbol_type(ids[s['key']],f.module_id,f.language,s['kind'],s['name'],ev(p,s),ids.get(s['owner']),s['q'],origin='HANDWRITTEN',source_set=f.source_set,**extras))
            for x in r['refs']:
                if x['end']<=x['start'] or x['start']<0:raise ValueError('Invalid source span')
                rid=ident('reference',context.project_id,f.module_id,p,x['start'],x['end'],x['kind']);caller=ids.get(x['caller']);target=ids.get(x['target']);status=x['status'];ownership=x['ownership'];reason=x['reason'];q=x['q']
                if status=='STATIC_RESOLVED' and not target:status='UNRESOLVED';ownership='UNKNOWN';reason='target_not_indexed';q=None
                evidence=ev(p,x)
                b.references.append(TSReference(rid,f.module_id,f.language,x['kind'],x['spelling'],evidence,caller,(target,) if target else (),status,METHOD,ownership,q,reason,x['start'],x['end'],x.get('artifact')))
                if caller and target and status=='STATIC_RESOLVED':
                    kind={'CALL':'CALLS','CONSTRUCT':'CONSTRUCTS','JSX_COMPONENT':'USES_COMPONENT','IMPORT':'IMPORTS'}[x['kind']]
                    b.relationships.append(Relationship(ident('relationship',rid,caller,target),caller,target,kind,evidence,status,METHOD))
        if self.architecture:
            observations=[]
            for p,r in rows.items():
                for row in r.get('architecture',()):
                    if row.get('evidence',{}).get('file')!=p:
                        raise ValueError('Framework observation file mismatch')
                    converted={**row,'module_id':fm[p].module_id}
                    for field in ('identity','owner','target'):
                        if field in converted:
                            converted[field]=ids.get(converted[field])
                    for field in ('controllers','imports'):
                        if field in converted:
                            converted[field]=[ids.get(key) for key in converted[field]]
                    observations.append(converted)
            self.architecture_observations.extend(observations)
        return batches
