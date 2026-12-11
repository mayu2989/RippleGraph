"""Opt-in product orchestration. No benchmark fixtures or uploaded build execution."""
from app.ingestion import importer
from .inventory import snapshot, inventory
from .preflight import registration_state, fingerprint, require_generated_metadata, used_inputs
from .contracts import ContractError
from .semantic.profile import analyze_semantic
from .semantic import typescript
from . import http_communication, message_communication, hybrid
import shutil
from collections import Counter


def semantic_stage(report, options):
    files=[f for f in report['coverage']['file_details'] if f['status']!='not_source']
    counts=Counter(f['status'] for f in files)
    usable=counts['parsed']+counts['partial']
    structural=sorted({f['language'] for f in files if f.get('level')=='L2_STRUCTURAL' and f['language']})
    status='NOT_APPLICABLE' if not files else 'FAILED' if not usable else 'PARTIAL' if counts['parsed']!=len(files) or structural else 'COMPLETED'
    # Completed means file processing completed, not whole-project semantic accuracy.
    return {'status':status,'options':options,'file_statuses':dict(counts),'structural_only_languages':structural,'scope':'File processing coverage, not semantic completeness or accuracy'}


def analyze_project(project_id, *, registered_dependencies=True, generated_code=False,
                    python_refined=False, fastapi_dependencies=False,
                    fastapi_architecture=False, python_database=False,
                    javascript_architecture=False, cross_framework_http=False, fastapi_prefixes=(),
                    wrappers=(), messages=None, ai_files=None, ai_proposals=None, ai_review_digest=None):
    discovery=importer.get_report(project_id)
    root=importer.ROOT/project_id/'source'
    snap,rows=snapshot(root)
    files,modules=inventory(project_id,rows)
    registrations=registration_state(project_id,snap,modules)
    registration_fingerprint=fingerprint(registrations)
    langs={f.language for f in files}
    java='Java' in langs
    ts=bool(langs & {'JavaScript','TypeScript'})
    # Explicitly request Spring adapters only when the declared stack or a Java
    # source tree warrants inspection. Their compiler-bound checks decide facts.
    # SQL migration replay is independent of Java, so its prerequisite chain
    # is enabled even for a non-Java project with conventional SQL migrations.
    sql=any(f.path.endswith('.sql') for f in files)
    use_db=java or sql
    if generated_code and (not registered_dependencies or not java):
        raise ContractError('Approved Lombok analysis requires Java and registered dependencies')
    python_options = {
        'python_refined': python_refined, 'fastapi_dependencies': fastapi_dependencies,
        'fastapi_architecture': fastapi_architecture, 'python_database': python_database,
    }
    if any(python_options.values()) and 'Python' not in langs:
        raise ContractError('Python semantic options require Python source files')
    if javascript_architecture and not ts:
        raise ContractError('JavaScript architecture requires JavaScript or TypeScript source files')
    if fastapi_prefixes and not fastapi_architecture:
        raise ContractError('FastAPI prefix bindings require FastAPI architecture analysis')
    if generated_code:require_generated_metadata(registrations)
    if len(wrappers)>1000: raise ContractError('Wrapper contract limit')
    if messages is not None and len(messages)>1000: raise ContractError('Messaging contract limit')
    if ai_proposals is not None and ai_review_digest is not None: raise ContractError('Choose supplied proposals or approved live discovery, not both')
    if (ai_files is None)!= (ai_proposals is None and ai_review_digest is None): raise ContractError('Provide AI source selection and proposals or reviewed digest')
    opts=dict(include_facts=True,dependency_aware=registered_dependencies and java,
              generated_code=generated_code,typescript_semantic=ts,
              typescript_dependencies=registered_dependencies and ts,
              python_semantic='Python' in langs,validate_facts=True,classify_refined=True,
              spring_routes=java or ts or bool(wrappers),transaction_effects=use_db)
    opts.update({key: True for key, enabled in python_options.items() if enabled})
    if javascript_architecture:
        opts['javascript_architecture'] = True
    if fastapi_prefixes:
        opts['fastapi_prefixes'] = list(fastapi_prefixes)
    report=analyze_semantic(project_id,**opts)
    if report['source_snapshot']!=snap or report['semantic_audit']['status']!='PASS':
        raise ContractError('Integrated analysis requires a stable audited snapshot')
    stage=semantic_stage(report,opts)
    if stage['status']=='FAILED':raise ContractError('No usable source analysis; inspect /semantic coverage and adapter diagnostics before rebuilding')
    if generated_code and any(f['language']=='Java' and f['status'] in {'adapter_error','parser_unavailable','limit_skipped','parse_error'} for f in report['coverage']['file_details']):
        raise ContractError('Approved generated-code analysis failed or was incomplete; inspect /semantic Java classpath and coverage diagnostics; previous graph retained')
    stages={'semantic':stage,
            'http':{'status':'NOT_APPLICABLE'},'messaging':{'status':'NOT_CONFIGURED'},
            'hybrid':{'status':'NOT_CONFIGURED'}}
    for layer in ('fastapi_architecture', 'python_database', 'javascript_architecture'):
        if layer in report:
            stages[layer] = {key: report[layer][key] for key in ('status', 'counts', 'limitations')}
    if ts or wrappers:
        if not shutil.which('node') or not typescript.compiler_path():
            if wrappers: raise ContractError('Reviewed HTTP wrappers require Node and TypeScript')
            stages['http']={'status':'UNAVAILABLE','reason':'Trusted Node and TypeScript compiler required'}
        else:
            report['http_communication']=http_communication.extract(report,root,wrappers,cross_framework=cross_framework_http)
            scope = ('Bound fetch and reviewed wrappers over supported framework endpoints'
                     if cross_framework_http else 'bound fetch and supplied reviewed wrappers; Spring route subset')
            stages['http']={'status':'COMPLETED','scope':scope}
    if messages:
        report['message_communication']=message_communication.extract(report,root,messages)
        stages['messaging']={'status':'COMPLETED','scope':'explicit reviewed contracts only'}
    if ai_files is not None:
        packet=hybrid.prepare(report,root,ai_files)
        if ai_review_digest is not None:
            from .ai_runtime import discover
            report['hybrid']=discover(packet,ai_review_digest)
            if hybrid.prepare(report,root,ai_files)!=packet: raise ContractError('Source or packet changed during AI discovery')
            stages['hybrid']={'status':'COMPLETED','scope':'live provider source-anchored hypotheses only','provenance':report['hybrid']['provenance'],'packet_digest':report['hybrid']['packet_digest']}
        else:
            report['hybrid']=hybrid.validate(packet,ai_proposals,{'kind':'OPERATOR_SUPPLIED_PROPOSALS'})
            stages['hybrid']={'status':'COMPLETED','scope':'source-anchored proposals only; no model called'}
    if snapshot(root)[0]!=snap:raise ContractError('Source changed during integrated analysis')
    if fingerprint(registration_state(project_id,snap,modules))!=registration_fingerprint:
        raise ContractError('Dependency registration metadata changed during analysis; retry')
    report['integration']={'version':'7.1.0','registration_fingerprint':registration_fingerprint,'registration_state':registrations,'used_inputs':used_inputs(report,modules),'stages':stages,'detected_languages':sorted(x for x in langs if x),
                           'declared_frameworks':discovery.get('frameworks',[]),
                           'limitations':['No automatic third-party dependency installation or source execution.',
                                          'Architecture and database layers cover their documented framework contracts.',
                                          ('Approved live discovery proposals stay AI_INFERRED.' if ai_review_digest is not None else 'AI provider calls remain separate; submitted proposals stay AI_INFERRED.'),
                                          'Local trusted-operator prototype; not a multi-tenant security sandbox.']}
    return report
