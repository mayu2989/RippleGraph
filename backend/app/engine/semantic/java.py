"""JDK compiler worker prototype: no builds, downloads, processors or user code execution."""
import base64
from collections import defaultdict, Counter
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from ..contracts import Batch, Evidence, Symbol, Reference, Relationship, ident, ContractError
from ..structural import safe_spelling
from .classpath import stage, ClasspathError

WORKER = Path(__file__).resolve().parents[3] / 'workers' / 'java-analyzer' / 'RippleJava.java'
MAX_WORKER_BYTES = 16 * 1024 * 1024
MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_MODULES = 12
MAX_JAVA_FILES = 500
MAX_FACTS = 30000
LOCK = threading.BoundedSemaphore(1)
METHOD='javac_tree_binding'

@dataclass(frozen=True)
class SemanticReference(Reference):
    target_qualified_name: str | None = None
    target_signature: str | None = None
    resolution_reason: str | None = None
    dependency_artifact: dict | None = None
    start_offset_utf16: int | None = None
    end_offset_utf16: int | None = None


def clean_type(s):
    return s if s and len(s)<=1024 and re.fullmatch(r'[\w.$,<>?\[\]() &|@:\-]+',s) else None


def decode_rows(data):
    if len(data)>MAX_WORKER_BYTES: raise ValueError('Worker output limit')
    rows=[]
    for line in data.splitlines():
        cells=[base64.b64decode(c,validate=True).decode('utf-8') for c in line.split(b'\t')]
        if not cells or len(cells)!={'FILE':4,'SYM':13,'GENSYM':14,'REF':17,'DIAG':4,'DIAG_SITE':5,'SPRING_ANNOTATION':12,'REPO_BIND':7,'REPO_RECEIVER':6,'INJECTION_DECL':9,'INJECTION_CANDIDATE':5,'BEAN_DECL':6,'JPA_TYPE':6,'JPA_FIELD':7,'JPA_ANNOTATION':7,'JPA_QUERY_METHOD':6,'JPA_QUERY_ANNOTATION':7,'TX_ANNOTATION':7,'TX_FIELD_WRITE':6}.get(cells[0]): raise ValueError('Invalid worker record')
        rows.append(cells)
    if len(rows)>MAX_FACTS: raise ValueError('Worker fact limit')
    return rows


class JavaSemanticAdapter:
    name='jdk-javac-semantic'; level='L3_SEMANTIC'; languages=frozenset({'Java'})
    def __init__(self, use_registered=False, generated_code=False, spring_routes=False,spring_repositories=False,jpa_schema=False):
        self.jpa_schema=jpa_schema
        self.schema_observations=[]
        self.spring_repositories=spring_repositories
        self.repository_observations=[]
        self.spring_routes=spring_routes
        self.spring_annotations=[]
        self.use_registered=use_registered
        self.generated_code=generated_code
        self.classpaths={}
        self.diagnostics={}
        self.diagnostic_sites=[]
    def analyze_project(self,context,files,read_source):
        java=shutil.which('java')
        if not java or not WORKER.is_file(): return {f.path:Batch('parser_unavailable',reason='JDK 21+ and trusted Java worker required') for f in files}
        groups=defaultdict(list)
        for f in files: groups[f.module_id].append(f)
        if len(groups)>MAX_MODULES or len(files)>MAX_JAVA_FILES or sum(f.bytes for f in files)>MAX_INPUT_BYTES:
            return {f.path:Batch('limit_skipped',reason='Java prototype input limit exceeded') for f in files}
        if not LOCK.acquire(blocking=False): return {f.path:Batch('adapter_error',reason='Java semantic worker busy; retry') for f in files}
        try:
            result={}
            deadline=time.monotonic()+90
            for group in groups.values():
                remaining=deadline-time.monotonic()
                if remaining<1:
                    result.update({f.path:Batch('limit_skipped',reason='Project Java time budget exceeded') for f in group})
                else: result.update(self._scoped_group(java,context,group,read_source,min(75,remaining)))
            if sum(len(b.symbols)+len(b.references)+len(b.relationships) for b in result.values())>MAX_FACTS:
                return {f.path:Batch('limit_skipped',reason='Java semantic fact budget exceeded') for f in files}
            return result
        finally: LOCK.release()

    def _scoped_group(self,java,context,files,read_source,timeout):
        main=[f for f in files if f.source_set!='TEST']; tests=[f for f in files if f.source_set=='TEST']
        if not tests: return self._group(java,context,files,read_source,timeout)
        mid=files[0].module_id; deadline=time.monotonic()+timeout
        result=self._group(java,context,main,read_source,min(45,timeout)) if main else {}
        main_meta=self.classpaths.get(mid,{}); old_diags=dict(self.diagnostics); old_sites=list(self.diagnostic_sites); old_annotations=list(self.spring_annotations); old_repos=list(self.repository_observations); old_schema=list(self.schema_observations)
        remaining=deadline-time.monotonic()
        if remaining<1:
            result.update({f.path:Batch('limit_skipped',reason='Test source set time budget exceeded') for f in tests});return result
        # Tests can see main source; main is never analyzed against test libraries or test declarations.
        test_result=self._group(java,context,files,read_source,min(45,remaining),scope='test')
        test_meta=self.classpaths.get(mid,{})
        if main:
            self.classpaths[mid]={**main_meta,'test_analysis':test_meta}
        test_paths={f.path for f in tests}
        self.diagnostics={**old_diags,**{p:v for p,v in self.diagnostics.items() if p in test_paths}}
        self.diagnostic_sites=old_sites+[d for d in self.diagnostic_sites if d['file'] in test_paths]
        self.spring_annotations=old_annotations+[a for a in self.spring_annotations[len(old_annotations):] if a['evidence']['file'] in test_paths]
        self.schema_observations=old_schema
        self.repository_observations=old_repos  # framework analysis is production only
        result.update({p:b for p,b in test_result.items() if p in test_paths})
        # Only publish targets that survive the independent main analysis.
        ids={s.id for b in result.values() for s in b.symbols}
        for f in tests:
            b=result[f.path]
            b.references=[replace(r,target_ids=(),status='UNRESOLVED',ownership='UNKNOWN',target_qualified_name=None,target_signature=None,resolution_reason='main_target_not_published') if any(t not in ids for t in r.target_ids) else r for r in b.references]
            b.relationships=[e for e in b.relationships if e.source in ids and e.target in ids]
        return result

    def _group(self,java,context,files,read_source,timeout,scope='compile'):
        try:
            with tempfile.TemporaryDirectory(prefix='ripple-java-') as tmp:
                base=Path(tmp); root=base/'source'; root.mkdir(); empty=base/'empty'; empty.mkdir()
                for f in files:
                    p=PurePosixPath(f.path)
                    if p.is_absolute() or '..' in p.parts or p.suffix!='.java': raise ContractError('Unsafe Java source path')
                    data=read_source(f)
                    target=root.joinpath(*p.parts); target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(data)
                jars,classes,release,metadata=stage(context,files[0].module_id,base,scope) if self.use_registered else ([],{},None,{'status':'DISABLED','jar_count':0})
                if self.generated_code:
                    from .generated import approved_processor, PROCESSOR
                    processor=approved_processor(jars,classes,metadata)
                    (root/'lombok.config').write_text('config.stopBubbling = true\n')
                    metadata['generated_code']={'status':'APPROVED_PROCESSOR','sha256':classes[PROCESSOR]['sha256'],'processor':'Lombok'}
                    extra=['--approved-lombok',str(processor)]
                else: extra=[]
                self.classpaths[files[0].module_id]=metadata
                # Isolate from CLASSPATH, JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS and uploaded scripts.
                env={'PATH':os.defpath,'HOME':str(base),'TMPDIR':str(base),'LANG':'C.UTF-8'}
                with tempfile.TemporaryFile() as out:
                    p=subprocess.run([java,'-Xmx384m','-XX:ActiveProcessorCount=2','--class-path',str(empty),str(WORKER),str(root),str(release or ""),*(["--spring-routes"] if self.spring_routes else []),*(["--spring-repositories"] if self.spring_repositories else []),*(["--jpa-schema"] if self.jpa_schema else []),*extra,*[str(p) for p in jars]],cwd=base,env=env,stdout=out,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
                    if p.returncode!=0: raise ValueError('Worker failed')
                    out.seek(0); rows=decode_rows(out.read(MAX_WORKER_BYTES+1))
            result=self._convert(context,files,rows,classes)
            if self.generated_code: metadata['generated_code']['status']='ANALYZED'
            return result
        except ClasspathError as exc:
            self.classpaths[files[0].module_id]={'status':'INVALID','reason':str(exc)}
            return {f.path:Batch('adapter_error',reason='Registered Java classpath invalid; re-register dependencies') for f in files}
        except ContractError: raise
        except subprocess.TimeoutExpired: return {f.path:Batch('adapter_error',reason='Java worker timed out') for f in files}
        except (OSError,ValueError,UnicodeError,KeyError,IndexError,TypeError): return {f.path:Batch('adapter_error',reason='Java worker failed or exceeded output limits; no semantic claims published') for f in files}

    def _convert(self,context,files,rows,classes=None):
        classes=classes or {}
        fm={f.path:f for f in files}; batches={}; ids={}; syms={}; symrows=[]; refrows=[]; annotations=[]; repo_rows=[]; schema_rows=[]
        for row in rows:
            kind,path,*fields=row
            if path not in fm: raise ValueError('Unexpected worker path')
            if kind=='FILE':
                status,count=fields
                if path in batches or status not in {'parsed','partial','parse_error'} or int(count)<0: raise ValueError('Invalid coverage')
                batches[path]=Batch(status,reason=f'{count} compiler errors; unresolved/recovered sites withheld' if status!='parsed' else None)
            elif kind=='DIAG':
                code,count=fields
                if not re.fullmatch(r'compiler\.[A-Za-z0-9_.-]{1,240}',code) or int(count)<1: raise ValueError('Invalid diagnostic')
                self.diagnostics.setdefault(path,{})[code]=int(count)
            elif kind=='DIAG_SITE':
                code,line,col=fields
                if not re.fullmatch(r'compiler\.[A-Za-z0-9_.-]{1,240}',code): raise ValueError('Invalid diagnostic site')
                self.diagnostic_sites.append({'file':path,'code':code,'line':int(line) if int(line)>0 else None,'column_utf16':int(col) if int(col)>0 else None})
            elif kind in {'SYM','GENSYM'}: symrows.append(row if kind=='GENSYM' else row+['UNKNOWN'])
            elif kind in {'JPA_TYPE','JPA_FIELD','JPA_ANNOTATION','JPA_QUERY_METHOD','JPA_QUERY_ANNOTATION','TX_ANNOTATION','TX_FIELD_WRITE'}: schema_rows.append(row)
            elif kind=='SPRING_ANNOTATION': annotations.append(row)
            elif kind in {'REPO_BIND','REPO_RECEIVER','INJECTION_DECL','INJECTION_CANDIDATE','BEAN_DECL'}:repo_rows.append(row)
            else: refrows.append(row)
        if set(batches)!=set(fm): raise ValueError('Incomplete worker coverage')
        for _,path,key,owner,kind,name,q,sig,typ,line,col,end,quality,origin in symrows:
            if key in ids or batches[path].status=='parse_error': raise ValueError('Duplicate or invalid declaration')
            qualified=clean_type(q); signature=clean_type(sig)
            if quality=='QUALIFIED' and qualified and (not sig or signature):
                sid=ident('symbol',context.project_id,fm[path].module_id,'Java',kind,qualified,signature)
            else:
                quality='SNAPSHOT_LOCAL'; sid=ident('symbol',context.project_id,fm[path].module_id,path,key)
            ids[key]=sid
        for _,path,key,owner,kind,name,q,sig,typ,line,col,end,quality,origin in symrows:
            f=fm[path];
            if origin not in {'UNKNOWN','GENERATED','HANDWRITTEN','RECORD_ACCESSOR'}: raise ValueError('Invalid symbol origin')
            raw_sig=sig; q=clean_type(q); sig=clean_type(sig); quality=quality if q and (not raw_sig or sig) else 'SNAPSHOT_LOCAL'
            method={'GENERATED':'compiler_generated_owner_anchor','RECORD_ACCESSOR':'compiler_record_accessor_owner_anchor'}.get(origin,METHOD)
            if origin=='RECORD_ACCESSOR': origin='GENERATED'
            symbol=Symbol(ids[key],f.module_id,'Java',kind,safe_spelling(name),Evidence(path,int(line),int(col),int(end),method),ids.get(owner),q,sig,clean_type(typ),origin=origin,source_set=f.source_set,identity_quality=quality)
            if symbol.id in syms: raise ValueError('Duplicate semantic identity')
            syms[symbol.id]=symbol; batches[path].symbols.append(symbol)
        seen=Counter()
        for _,path,kind,spelling,line,col,end,caller,target,status,ownership,q,sig,binary,worker_reason,start,end_offset in refrows:
            if batches[path].status=='parse_error' or status not in {'STATIC_RESOLVED','EXTERNAL','UNRESOLVED'}: raise ValueError('Invalid reference')
            f=fm[path]; evidence=Evidence(path,int(line),int(col),int(end),METHOD)
            start=int(start); end_offset=int(end_offset)
            if start<0 or end_offset<=start: raise ValueError('Invalid source span')
            key=(path,start,end_offset,kind,spelling); seen[key]+=1
            rid=ident('reference',context.project_id,f.module_id,*key,seen[key]); caller_id=ids.get(caller); target_id=ids.get(target)
            if status=='STATIC_RESOLVED' and not target_id: raise ValueError('Missing resolved target')
            artifact=None
            if status=='EXTERNAL' and ownership=='EXTERNAL':
                artifact=classes.get(binary)
                if artifact is None:
                    status='UNRESOLVED'; ownership='UNKNOWN'; q=''; sig=''; worker_reason='unregistered_binary_target'
            if status=='EXTERNAL' and ownership not in {'STANDARD_LIBRARY','EXTERNAL'}: raise ValueError('Unexpected external binding')
            if target_id and f.source_set=='PRODUCTION' and syms[target_id].source_set=='TEST':
                status='UNRESOLVED'; ownership='UNKNOWN'; target_id=None; q=''; sig=''; worker_reason='production_to_test_binding_withheld'
            reason={'STATIC_RESOLVED':'compiler_bound_project_declaration','EXTERNAL':'compiler_bound_jdk_declaration','UNRESOLVED':'no_safe_compiler_binding_or_dependency_missing'}[status]
            if status=='UNRESOLVED': reason=worker_reason or reason
            if artifact is not None: reason='compiler_bound_registered_jar_declaration'
            r=SemanticReference(rid,f.module_id,'Java',kind,safe_spelling(spelling),evidence,caller_id,(target_id,) if target_id else (),status,METHOD,ownership,clean_type(q),clean_type(sig),reason,artifact,start,end_offset)
            batches[path].references.append(r)
            if status=='STATIC_RESOLVED' and caller_id:
                edge_kind={'CALL':'CALLS','CONSTRUCT':'CONSTRUCTS','METHOD_REFERENCE':'REFERENCES_METHOD','TYPE_USE':'USES_TYPE','FIELD_ACCESS':'ACCESSES_FIELD','IMPORT':'IMPORTS'}.get(kind)
                if edge_kind: batches[path].relationships.append(Relationship(ident('edge',rid,edge_kind,caller_id,target_id),caller_id,target_id,edge_kind,evidence,'STATIC_RESOLVED',METHOD))
        # Sidecar metadata, not part of the existing semantic fingerprint.
        added=[]
        for _,path,key,q,binary,state,line,col,end,start,stop,packed in annotations:
            sid=ids.get(key); artifact=classes.get(binary)
            if not sid:continue
            ev=Evidence(path,int(line),int(col),int(end),'javac_annotation_value')
            from dataclasses import asdict
            added.append(dict(subject_id=sid,annotation=q,dependency_artifact=artifact,evidence=asdict(ev),start_offset_utf16=int(start),end_offset_utf16=int(stop),packed=packed,state=state if artifact else "INVALID"))
        self.spring_annotations.extend(added)
        for kind,path,*v in repo_rows:
            if fm[path].source_set!='PRODUCTION':continue
            if kind=='REPO_BIND':
                repo,entity,base,binary,pk=v
                if repo in ids and entity in ids and classes.get(binary):self.repository_observations.append(dict(kind=kind,repo=ids[repo],entity=ids[entity],base=base,artifact=classes[binary],id_type=clean_type(pk)))
            elif kind=='REPO_RECEIVER':
                start,end,spelling,repo=v
                if repo in ids:self.repository_observations.append(dict(kind=kind,file=path,start=int(start),end=int(end),spelling=spelling,repo=ids[repo]))
            elif kind=='INJECTION_DECL':
                subject,mode,name,q,target,binary,annotation=v
                if subject in ids and (target in ids or classes.get(binary)) and (not annotation or classes.get(annotation)):
                    self.repository_observations.append(dict(kind=kind,subject=ids[subject],mode=mode,name=name,declared_type=q,target=ids.get(target),artifact=classes.get(binary),annotation_artifact=classes.get(annotation)))
            elif kind=='INJECTION_CANDIDATE':
                subject,name,candidate=v
                if subject in ids and candidate in ids:self.repository_observations.append(dict(kind=kind,subject=ids[subject],name=name,candidate=ids[candidate]))
            elif kind=='BEAN_DECL':
                subject,annotation,q,target=v
                if subject in ids and classes.get(annotation):self.repository_observations.append(dict(kind=kind,subject=ids[subject],artifact=classes[annotation],return_type=clean_type(q),target=ids.get(target)))
        for kind,path,key,*v in schema_rows:
            if fm[path].source_set!='PRODUCTION' or key not in ids:continue
            sid=ids[key]
            if kind=='JPA_TYPE':
                parent,abstract,complete=v
                self.schema_observations.append(dict(kind=kind,subject=sid,parent=parent,abstract=abstract=='true',complete=complete=='true'))
            elif kind=='JPA_FIELD':
                static,transient,target,valid=v
                self.schema_observations.append(dict(kind=kind,subject=sid,static=static=='true',transient=transient=='true',target=ids.get(target),valid=valid=='true'))
            elif kind=='TX_FIELD_WRITE':
                target,start,end=v
                if target in ids:self.schema_observations.append(dict(kind=kind,subject=sid,target=ids[target],file=path,start=int(start),end=int(end)))
            elif kind=='JPA_QUERY_METHOD':
                abstract,complete,count=v
                self.schema_observations.append(dict(kind=kind,subject=sid,abstract=abstract=='true',complete=complete=='true',annotation_count=int(count)))
            else:
                import json
                q,binary,state,packed=v
                obj=json.loads(packed)
                def registered(x):
                    if isinstance(x,list):return all(registered(i) for i in x)
                    if isinstance(x,dict):
                        return bool(classes.get(x.get('binary'))) and all(registered(i) for i in x.get('values',{}).values())
                    return True
                self.schema_observations.append(dict(kind=kind,subject=sid,annotation=q,artifact=classes.get(binary),state=state if registered(obj) else 'INVALID',values=obj.get('values',{})))
        return batches
