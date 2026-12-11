"""Read-only operator preflight. Registration metadata is not artifact verification."""
import hashlib
import json
import shutil
from pathlib import Path
from app.ingestion import importer
from .inventory import snapshot, inventory
from .contracts import ContractError
from .semantic import classpath, npm_types, generated, typescript


def _manifest(path, limit):
    if not path.exists():
        return None, {'status':'NOT_REGISTERED'}
    try:
        with path.open('rb') as f:
            raw=f.read(limit+1)
        if len(raw)>limit:raise ValueError('manifest budget')
        data=json.loads(raw)
        if not isinstance(data,dict):raise ValueError('manifest object required')
        return data, {'status':'PRESENT', 'manifest_sha256':hashlib.sha256(raw).hexdigest()}
    except (OSError, ValueError, TypeError):
        return None, {'status':'INVALID_METADATA'}


def registration_state(pid, snap, modules):
    """Fingerprint local registration files, without exposing paths or secrets.

    Does not establish the bytes of JARs still match the registration; the actual
    Java/TS adapters validate the registered artifacts when staging/building.
    """
    result=[]
    java_modules=[m for m in modules if m['languages'].get('Java')]
    if java_modules:
        data,meta=_manifest(classpath.config_path(pid),512*1024)
        for m in java_modules:
            row={**meta,'module':m['root'],'kind':'java'}
            if data is not None:
                try:
                    if data['snapshot']!=snap['sha256']:row['status']='STALE_SNAPSHOT'
                    else:
                        entry=data['modules'].get(m['id'])
                        if entry is None:row['status']='NOT_REGISTERED'
                        else:
                            jars=entry['jars']; test=entry.get('test')
                            if not isinstance(jars,list) or not 1<=len(jars)<=classpath.jar_limit('compile'):raise ValueError()
                            if any(not isinstance(j,dict) or not isinstance(j.get('sha256'),str) for j in jars):raise ValueError()
                            if 'test' in entry:
                                test_jars=test['jars']
                                if not isinstance(test_jars,list) or not 1<=len(test_jars)<=classpath.jar_limit('test'):raise ValueError()
                                if any(not isinstance(j,dict) or not isinstance(j.get('sha256'),str) for j in test_jars):raise ValueError()
                                if test['release']!=entry['release'] or not {j['sha256'] for j in jars}<={j['sha256'] for j in test_jars}:raise ValueError()
                            row.update(status='REGISTERED_METADATA',compile_jars=len(jars),test_jars=len(test['jars']) if test else 0,release=entry['release'])
                            try:pins=generated.approved_pins()
                            except classpath.ClasspathError:pins=set()
                            row['approved_processor_pin_present']=any(j['sha256'] in pins for j in jars)
                except (KeyError,ValueError,TypeError,AttributeError):row['status']='INVALID_METADATA'
            result.append(row)
    for m in modules:
        if not (m['languages'].get('JavaScript') or m['languages'].get('TypeScript')):continue
        data,meta=_manifest(npm_types.dest(pid,m['id']),npm_types.MAX*3)
        row={**meta,'module':m['root'],'kind':'typescript'}
        if data is not None:
            try:
                payload=data['payload']
                if payload['snapshot']!=snap['sha256']:row['status']='STALE_SNAPSHOT'
                else:row.update(status='REGISTERED_METADATA',packages=len(payload['packages']),declaration_inputs=len(payload['files']))
            except (KeyError,ValueError,TypeError,AttributeError):row['status']='INVALID_METADATA'
        result.append(row)
    return result


def fingerprint(rows):
    # Configuration hint, not verification of actual dependency bytes or runtime.
    return hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def inspect(pid):
    report=importer.get_report(pid)
    root=importer.ROOT/pid/'source';snap,rows=snapshot(root);files,modules=inventory(pid,rows)
    regs=registration_state(pid,snap,modules)
    counts={}
    for f in files:
        if f.language:counts[f.language]=counts.get(f.language,0)+1
    warnings=[]
    for row in regs:
        if row['status']!='REGISTERED_METADATA':warnings.append(f"{row['kind']} module {row['module']}: {row['status']}; external bindings may be incomplete")
    java_ready=bool(shutil.which('java') and (Path(__file__).resolve().parents[2]/'workers/java-analyzer/RippleJava.java').is_file())
    ts_ready=bool(shutil.which('node') and typescript.compiler_path() and typescript.WORKER.is_file())
    if counts.get('Java') and not java_ready:warnings.append('Java executable or worker missing')
    if (counts.get('JavaScript') or counts.get('TypeScript')) and not ts_ready:warnings.append('Trusted Node/TypeScript compiler or worker missing')
    other=sorted(set(counts)-{'Java','JavaScript','TypeScript','Python','SQL'})
    if other:warnings.append('Other languages may be structural-only or unsupported: '+', '.join(other))
    return {'project_id':pid,'source_snapshot':snap,'languages':counts,'modules':[{'root':m['root'],'ecosystems':m['ecosystems'],'languages':m['languages']} for m in modules],
        'declared_frameworks':report.get('frameworks',[]),'registrations':regs,'registration_fingerprint':fingerprint(regs),
        'tools':{'java_executable_and_worker_present':java_ready,'typescript_executable_and_worker_present':ts_ready},
        'warnings':warnings,'verification':'METADATA_ONLY','limitations':['Read-only: no build, downloads, source execution, or provider calls.','Registration metadata and tool presence do not prove artifact validity, supported versions, compiler success or semantic accuracy.','Actual adapters validate staged inputs. Processor eligibility also requires explicit local operator approval.','Catalog registrations are not tracked by this fingerprint.']}


def require_generated_metadata(registrations):
    """Cheap fail-closed check before invoking any compiler. Stage revalidates bytes."""
    try:generated.approved_pins()
    except classpath.ClasspathError as exc:raise ContractError(str(exc)) from exc
    java=[r for r in registrations if r['kind']=='java']
    if not java or any(r['status']!='REGISTERED_METADATA' or not r.get('approved_processor_pin_present') for r in java):
        raise ContractError('Generated-code preflight failed: register each Java module and configure an approved Lombok hash matching its compile classpath. No build committed.')


def used_inputs(report,modules):
    """Summarize actual adapter metadata, never include filesystem paths or key values."""
    roots={m['id']:m['root'] for m in modules}
    def java_scope(m):
        result={k:m[k] for k in ('status','jar_count','release','scope','verification') if k in m}
        if 'jars' in m:result['artifact_hashes']=[{k:j[k] for k in ('name','sha256','bytes') if k in j} for j in m['jars']]
        if 'generated_code' in m:result['generated_code']={k:m['generated_code'][k] for k in ('status','sha256','processor') if k in m['generated_code']}
        if 'test_analysis' in m:result['test_analysis']=java_scope(m['test_analysis'])
        return result
    ts=report.get('typescript_semantic',{})
    return {'java_modules':[{'module':roots.get(mid,'unknown'),**java_scope(meta)} for mid,meta in sorted(report.get('java_classpaths',{}).items())],
            'java_diagnostics':{k:report.get('java_diagnostics',{}).get(k) for k in ('reported_errors','by_code')},
            'java_generated_symbols':report.get('java_semantic',{}).get('generated_symbols',0),
            'typescript_compiler_versions':ts.get('compiler_versions',[]),
            'typescript_modules':[{'module':roots.get(mid,'unknown'),**{k:meta[k] for k in ('status','packages','declaration_inputs','sha256') if k in meta}} for mid,meta in sorted(ts.get('dependencies',{}).items())],
            'typescript_diagnostics':{k:ts.get('diagnostics',{}).get(k) for k in ('reported_errors','by_code')},
            'scope':'Actual adapter metadata from this build; not a physical or runtime verification.'}
