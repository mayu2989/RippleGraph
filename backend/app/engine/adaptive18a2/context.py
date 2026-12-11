"""One snapshot-bound worker, shared by semantic and framework consumers."""
from hashlib import sha256
from pathlib import Path
from app.engine.inventory import inventory,snapshot
from app.engine.adaptive18a1.roots import discover
from app.engine.adaptive18a1.revision import RootAwareAdapter
from app.engine.orchestrator import analyze
from app.engine.registry import Registry
from app.engine.semantic.audit import audit,digest
from app.ingestion import importer


def build(root,pid,expected_roots):
    root=Path(root).resolve(); snap,rows=snapshot(root)
    if root!=(importer.ROOT/pid/'source').resolve():raise ValueError('imported source required')
    files,modules=inventory(pid,rows); py=[f for f in files if f.language=='Python' and f.source_set=='PRODUCTION']
    if len(py)>500 or sum(f.bytes for f in py)>8*1024**2:raise ValueError('source root budget')
    texts={}
    for f in py:
        raw=(root/f.path).read_bytes()
        if sha256(raw).hexdigest()!=f.sha256:raise ValueError('source changed')
        texts[f.path]=raw
    aliases,roots=discover(root,py,modules,texts)
    if roots!=expected_roots:raise ValueError('root evidence changed since parent')
    worker=RootAwareAdapter(aliases);registry=Registry();registry.register(worker)
    report=analyze(pid,registry,include_facts=True);report['semantic_audit']=audit(report,root)
    if report['semantic_audit']['status']!='PASS':raise ValueError('shared worker semantic audit failed: '+str(report['semantic_audit']))
    if report['source_snapshot']!=snap:raise ValueError('source changed')
    report['integration']={};return report,worker,dict(roots=roots,semantic_fact_digest=report['semantic_audit']['fact_digest'],context_digest=digest({'snapshot':snap,'roots':roots,'facts':report['semantic_audit']['fact_digest']}))
