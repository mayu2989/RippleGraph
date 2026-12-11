"""Operator-created demo pointer; never builds on an HTTP read or fabricates AI output."""
import json
import os
import re
import tempfile
from app.ingestion import importer
from app.engine.contracts import ContractError
from app.engine.inventory import snapshot
from app.engine.semantic.audit import digest


def pointer_path():return importer.ROOT.parent/'workbench-demo.json'


def publish(pid,graph):
    if not re.fullmatch('[a-f0-9]{32}',pid) or graph.get('project_id')!=pid:raise ContractError('Demo identity mismatch')
    meta=next(n['fact'] for n in graph['nodes'] if n['id']=='@v2-project:'+pid)
    snap=snapshot(importer.ROOT/pid/'source')[0]
    if meta['source_snapshot']!=snap:raise ContractError('Demo source mismatch')
    if meta['integration']['stages']['hybrid']['status']!='NOT_CONFIGURED':raise ContractError('Demo seed must be deterministic-only')
    candidates=[n for n in graph['nodes'] if n['kind']=='function' and n['name']=='ledger.available_balance']
    if len(candidates)!=1:raise ContractError('Expected demo balance function')
    pointer={'version':1,'project_id':pid,'graph_digest':digest(graph),'source_snapshot':snap,'recommended_node_id':candidates[0]['id'],'label':'Ledger dependency demo','ai_recording_status':'NOT_BUNDLED'}
    dest=pointer_path();dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w',dir=dest.parent,delete=False) as f:
        tmp=f.name;json.dump(pointer,f,indent=2)
    try:os.replace(tmp,dest)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return pointer


def read(load):
    path=pointer_path()
    if not path.is_file():return {'status':'NOT_PREPARED','notice':'Run the operator-only demo preparation script before opening the packaged demo.'}
    try:
        if path.stat().st_size>8192:raise ValueError()
        data=json.loads(path.read_text())
        pid=data['project_id']
        if not re.fullmatch('[a-f0-9]{32}',pid):raise ValueError()
        graph=load(pid)
        if digest(graph)!=data['graph_digest']:return {'status':'STALE','notice':'Demo graph changed; prepare a fresh demo.'}
        if not any(n['id']==data['recommended_node_id'] for n in graph['nodes']):raise ValueError()
        if data['ai_recording_status']!='NOT_BUNDLED':raise ValueError()
        return {'status':'READY','project_id':pid,'graph_digest':data['graph_digest'],'recommended_node_id':data['recommended_node_id'],'source_snapshot':data['source_snapshot'],'label':'Ledger dependency demo','ai_recording_status':'NOT_BUNDLED'}
    except (OSError,ValueError,KeyError,TypeError):return {'status':'INVALID','notice':'Demo pointer invalid or graph unavailable; prepare a fresh demo.'}
