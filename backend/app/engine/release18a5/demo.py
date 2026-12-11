"""A separately persisted unified demo, not an AI simulation."""
import io, json, zipfile, re
from pathlib import Path
from app.ingestion import importer
from app.graph import project_graph_v2 as graph
from app.engine.semantic.audit import digest
from . import pipeline

def path():return importer.ROOT.parent/'unified-demo-18a5.json'

def read():
    if not path().is_file():return {'status':'NOT_PREPARED','notice':'Run the unified launcher with --prepare-demo.'}
    try:
        row=json.loads(path().read_text());g=pipeline.load(row['project_id'])
        if digest(g)!=row['graph_digest'] or not any(n['id']==row['recommended_node_id'] for n in g['nodes']):raise ValueError('Demo changed')
        return {**row,'status':'READY'}
    except (OSError,ValueError,KeyError,graph.GraphProblem,graph.GraphNotBuilt):return {'status':'STALE','notice':'Prepare the unified demo again.'}

def prepare(source):
    existing=read()
    if existing['status']=='READY':return existing
    data=io.BytesIO()
    with zipfile.ZipFile(data,'w') as z:z.write(source,'ledger.py')
    data.seek(0);pid=importer.from_zip(data,'unified-ledger-demo')['project_id'];pipeline.build(pid);g=pipeline.load(pid)
    nodes=[n for n in g['nodes'] if n['kind']=='function' and n['name']=='ledger.available_balance']
    if len(nodes)!=1:raise ValueError('Demo declaration missing')
    row={'project_id':pid,'graph_digest':digest(g),'source_snapshot':pipeline.meta(g)['source_snapshot'],'recommended_node_id':nodes[0]['id'],'ai_recording_status':'NOT_BUNDLED','label':'Unified ledger demo'}
    pipeline.atomic_json(path(),row);return {**row,'status':'READY'}
