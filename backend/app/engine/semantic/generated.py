"""Explicit operator approval, never a trust decision made by an upload/API caller."""
import os,re
from .classpath import ClasspathError

PROCESSOR='lombok.launch.AnnotationProcessorHider$AnnotationProcessor'


def approved_pins():
    legacy=os.environ.get('RIPPLEGRAPH_TRUSTED_LOMBOK_SHA256','')
    allowlist=os.environ.get('RIPPLEGRAPH_TRUSTED_LOMBOK_SHA256_ALLOWLIST','')
    pins=([legacy] if legacy else [])+([v.strip() for v in allowlist.split(',')] if allowlist else [])
    if not pins or len(pins)>32 or any(not re.fullmatch(r'[0-9a-f]{64}',v) for v in pins):
        raise ClasspathError('Generated profile requires an operator-approved Lombok SHA256 (valid explicit allowlist)')
    return set(pins)


def approved_processor(jars,classes,metadata):
    pins=approved_pins()
    if metadata.get('status')!='REGISTERED': raise ClasspathError('Register module dependencies first')
    pin=classes.get(PROCESSOR,{}).get('sha256')
    matches=[p for p,j in zip(jars,metadata['jars']) if j['sha256']==pin]
    if pin not in pins or len(matches)!=1 or len(jars)!=len(metadata['jars']):
        raise ClasspathError('Approved Lombok processor is not in the registered module classpath')
    return matches[0]
