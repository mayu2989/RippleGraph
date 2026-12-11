"""Language-neutral syntax observation envelope. A declaration is not a runtime observation."""
from app.engine.semantic.audit import digest
KINDS={'APPLICATION','DECLARATION','UNRESOLVED','COMPLETENESS'}
FORMS={'annotation','decorator','attribute','registration_call'}
def record(kind,provider,snapshot,site,file_hash,payload,premises=()):
    if kind not in KINDS or not site.get('file') or not file_hash:raise ValueError('invalid observation envelope')
    if kind=='APPLICATION' and payload.get('form') not in FORMS:raise ValueError('invalid application form')
    x=dict(version='17D1-v1',kind=kind,provider=provider,snapshot_sha256=snapshot,site=site,file_sha256=file_hash,payload=payload,premises=sorted(set(premises)),runtime_verified=False)
    return dict(obs_id='observation:'+digest(x),**x)
