"""V2 read-only analysis; no V1 graph writes and no untrusted builds."""
from collections import Counter, defaultdict
from dataclasses import asdict
from hashlib import sha256
from app.ingestion import importer
from app.analyzers.source_analysis import MAX_PARSE_BYTES, MAX_SOURCE_FILES, MAX_FACTS
from .contracts import Batch, ProjectContext, ContractError, validate, SCHEMA_VERSION, ENGINE_VERSION
from .inventory import inventory, snapshot
from .registry import Registry
from .structural import StructuralAdapter

def default_registry():
    r=Registry(); r.register(StructuralAdapter(python=True)); r.register(StructuralAdapter()); return r

def analyze(project_id, registry=None, include_facts=False):
    report=importer.get_report(project_id)
    root=importer.ROOT/project_id/'source'
    snap,rows=snapshot(root)
    reported={f['path']:f['bytes'] for f in report['files']}
    if reported!={p:size for p,size,_ in rows}: raise ContractError('Imported inventory changed; re-import project')
    files,modules=inventory(project_id,rows); registry=registry or default_registry()
    context=ProjectContext(project_id,snap['sha256'],tuple(files),tuple(modules))
    batches={}; selected={}; groups=defaultdict(list); adapters={}; attempted=0
    for f in files:
        adapter=registry.select(f.language)
        if f.language is None: batches[f.path]=Batch('not_source'); continue
        if adapter is None: batches[f.path]=Batch('unsupported',reason='No registered analyzer'); continue
        selected[f.path]={'adapter':adapter.name,'level':adapter.level}
        if f.bytes>MAX_PARSE_BYTES or attempted>=MAX_SOURCE_FILES: batches[f.path]=Batch('limit_skipped',reason='Source analysis limit'); continue
        attempted+=1; key=id(adapter); adapters[key]=adapter; groups[key].append(f)
    allowed={f.path:f for f in files}
    def read_source(f):
        if allowed.get(f.path)!=f: raise ContractError('Unknown source file')
        p=root/f.path
        if p.is_symlink() or not p.resolve().is_relative_to(root.resolve()): raise ContractError('Unsafe source file')
        with p.open('rb') as stream: data=stream.read(importer.MAX_FILE+1)
        if len(data)!=f.bytes or sha256(data).hexdigest()!=f.sha256: raise ContractError('Source changed during analysis')
        return data
    used=0
    for key,group in groups.items():
        result=adapters[key].analyze_project(context,tuple(group),read_source)
        if set(result)!={f.path for f in group}: raise ContractError('Adapter coverage does not match selected files')
        for f in group:
            b=result[f.path]
            if any(x.evidence.file!=f.path for x in b.symbols+b.references+b.relationships): raise ContractError('Adapter returned facts for incorrect file')
            n=len(b.symbols)+len(b.references)+len(b.relationships)
            if used+n>MAX_FACTS: b=Batch('limit_skipped',reason='Global fact limit'); n=0
            used+=n; batches[f.path]=b
    fact_data=validate([batches[f.path] for f in files],files,modules)
    if snapshot(root)[0]!=snap: raise ContractError('Source changed during analysis')
    coverage=[]
    for f in files:
        b=batches[f.path]; coverage.append({'file':f.path,'language':f.language,'status':b.status,'reason':b.reason,**selected.get(f.path,{'adapter':None,'level':None}),'symbols':len(b.symbols),'references':len(b.references),'relationships':len(b.relationships)})
    statuses=dict(Counter(c['status'] for c in coverage)); languages={}
    for c in coverage:
        if c['language']: languages.setdefault(c['language'],Counter())[c['status']]+=1
    response={'project_id':project_id,'project_name':report.get('project_name'),'schema_version':SCHEMA_VERSION,'engine_version':ENGINE_VERSION,'source_snapshot':snap,'analysis_status':'partial','analysis_level':'structural_foundation','storage':{'v2_persisted':False,'v1_graph_untouched':True,'planned':'Relate'},'modules':modules,'counts':{'files':len(files),'modules':len(modules),**{k:len(v) for k,v in fact_data.items()}},'coverage':{'files':statuses,'by_language':{k:dict(v) for k,v in languages.items()},'reference_statuses':dict(Counter(r['status'] for r in fact_data['references'])),'file_details':coverage},'capabilities':registry.capabilities(),'limitations':['Manifest roots are candidate modules, not verified runtime services.','File source sets are path-based hints; ownership means membership in imported tree, not authorship or absence of vendoring.','Structural observations are not semantic dependencies. No V1 heuristic resolver is used.','No framework, database, communication or impact analysis is implemented in this phase.','Fallback identities are snapshot-local; semantic workers must supply qualified identities and signatures.','V2 is read-only and has not yet persisted a graph; V1 Relate remains available.'],'warnings':[{'file':c['file'],'status':c['status'],'reason':c['reason']} for c in coverage if c['status'] not in {'parsed','not_source'}]}
    if include_facts: response.update(fact_data); response['files']=[asdict(f) for f in files]
    return response
