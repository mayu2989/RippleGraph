from collections import Counter
from ..orchestrator import analyze
from ..registry import Registry
from ..structural import StructuralAdapter
from .java import JavaSemanticAdapter


def analyze_semantic(project_id,include_facts=False,dependency_aware=False,generated_code=False,typescript_semantic=False,typescript_dependencies=False,python_semantic=False,validate_facts=False,python_refined=False,classify_code=False,classify_refined=False,spring_routes=False,spring_repositories=False,jpa_schema=False,database_operations=False,query_dependencies=False,sql_migrations=False,physical_schema=False,transaction_effects=False,*,fastapi_dependencies=False,fastapi_architecture=False,python_database=False,javascript_architecture=False,fastapi_prefixes=()):
    if transaction_effects:physical_schema=True
    if physical_schema:sql_migrations=True
    if sql_migrations:query_dependencies=True
    if query_dependencies:database_operations=True
    if database_operations:
        spring_repositories=True
        jpa_schema=True
    if python_refined and not python_semantic:
        from ..contracts import ContractError
        raise ContractError("python_refined requires python_semantic=true")
    if fastapi_dependencies and not python_semantic:
        from ..contracts import ContractError
        raise ContractError('fastapi_dependencies requires python_semantic=true')
    if (fastapi_architecture or python_database) and not python_semantic:
        from ..contracts import ContractError
        raise ContractError('FastAPI architecture and Python database analysis require python_semantic=true')
    if typescript_dependencies and not typescript_semantic:
        from ..contracts import ContractError
        raise ContractError("typescript_dependencies requires typescript_semantic=true")
    if javascript_architecture and not typescript_semantic:
        from ..contracts import ContractError
        raise ContractError('JavaScript architecture requires typescript_semantic=true')
    if fastapi_prefixes and not fastapi_architecture:
        from ..contracts import ContractError
        raise ContractError('FastAPI prefix bindings require fastapi_architecture=true')
    if generated_code and not dependency_aware:
        from ..contracts import ContractError
        raise ContractError('Generated code requires dependency_aware=true')
    worker=JavaSemanticAdapter(use_registered=dependency_aware,generated_code=generated_code,spring_routes=spring_routes,spring_repositories=spring_repositories,jpa_schema=jpa_schema)
    registry=Registry(); registry.register(worker)
    if python_semantic:
        from .python import PythonSemanticAdapter
        if python_refined:
            from .python_refined import RefinedPythonAdapter
            python_worker = RefinedPythonAdapter()
        else:
            python_worker = PythonSemanticAdapter()
        registry.register(python_worker)
    else:registry.register(StructuralAdapter(True))
    fallback=StructuralAdapter(); fallback.languages=fallback.languages-{'Java'}
    if typescript_semantic:
        from .typescript import TypeScriptSemanticAdapter
        ts_worker=TypeScriptSemanticAdapter(typescript_dependencies, architecture=True) if javascript_architecture else TypeScriptSemanticAdapter(typescript_dependencies)
        registry.register(ts_worker);fallback.languages=fallback.languages-ts_worker.languages
    registry.register(fallback)
    report=analyze(project_id,registry,include_facts=True)
    report.update(engine_version='2.2.0-java-prototype',analysis_level='mixed_java_semantic_prototype',profile='java-jdk-no-external-classpath')
    report['limitations']=[
        'Java compiler attribution runs per manifest-root module; production and test attribution are separated; cross-module classpaths and exact custom build layouts remain unsupported.',
        'External classpath is deliberately empty: Spring, JPA, Lombok and other third-party dependencies are not available; unresolved bindings are not inferred by name.',
        'Compiler recovery is conservative but not proof of complete correctness. Static declared targets are not observed runtime dispatch.',
        'No annotation processing, dependency downloads, uploaded builds or application execution. Worker process limits are not a complete security sandbox.',
        'Non-Java languages remain structural; framework, communication, database and impact adapters are pending.',
        'File ownership is imported-tree membership, not authorship or verified business responsibility.',
        'V2 is not yet persisted in Relate; the existing V1 graph remains unchanged.'
    ]
    if dependency_aware:
        report.update(engine_version='2.2.1-java-dependencies',analysis_level='mixed_java_dependency_aware',profile='java-jdk-registered-classpath')
        report['limitations'][1]='Only operator-registered, hash-pinned JARs are used. Exact Maven/Gradle model is not computed by RippleGraph; missing or conflicting libraries remain explicit.'
        report['limitations'].append('Lombok and other annotation processors remain disabled; generated members may be unresolved. Tests use a separately registered test classpath when available, otherwise the compile classpath. Main analysis never sees test sources or test-only JARs.')
    if generated_code:
        report.update(engine_version='2.2.2-java-generated',analysis_level='mixed_java_generated_profile',profile='java-jdk-approved-lombok')
        report['limitations'][3]='Only an explicitly operator-approved hash-pinned Lombok processor may execute. Other processors and uploaded builds remain disabled. This local prototype is NOT a security sandbox; never enable on untrusted uploads or public deployment.'
        report['limitations'][-1]='Generated member anchors identify original owning classes, not exact handwritten declarations. Generated bodies are excluded; compiler-created members may include implicit JDK members. Uploaded Lombok configuration is not modeled. Test analysis uses a separate invocation; custom source roots and cross-module dependencies remain limited.'
    report['java_classpaths']=worker.classpaths
    report['java_diagnostics']={'by_file':worker.diagnostics,'by_code':dict(sum((Counter(x) for x in worker.diagnostics.values()),Counter())),'reported_errors':sum(sum(x.values()) for x in worker.diagnostics.values())}
    java_refs=[r for r in report['references'] if r['language']=='Java']; java_symbols=[s for s in report['symbols'] if s['language']=='Java']; java_ids={s['id'] for s in java_symbols}
    report['java_semantic']={'symbols':len(java_symbols),'references':len(java_refs),'reference_statuses':dict(Counter(r['status'] for r in java_refs)), 'call_statuses':dict(Counter(r['status'] for r in java_refs if r['kind']=='CALL')), 'call_ownership':dict(Counter(r['ownership'] for r in java_refs if r['kind']=='CALL')), 'third_party_calls':sum(r['kind']=='CALL' and r['ownership']=='EXTERNAL' and r['status']=='EXTERNAL' for r in java_refs), 'reference_kinds':dict(Counter(r['kind'] for r in java_refs)), 'relationships':dict(Counter(e['kind'] for e in report['relationships'] if e['source'] in java_ids))}
    report['java_diagnostics']['sites']=worker.diagnostic_sites
    report['java_semantic']['generated_symbols']=sum(s['origin']=='GENERATED' for s in java_symbols)
    generated_ids={s['id'] for s in java_symbols if s['origin']=='GENERATED'}
    report['java_semantic']['calls_to_generated_symbols']=sum(r['kind']=='CALL' and any(t in generated_ids for t in r['target_ids']) for r in java_refs)
    report['java_semantic']['unresolved_call_spellings']=dict(Counter(r['spelling'] for r in java_refs if r['kind']=='CALL' and r['status']=='UNRESOLVED').most_common(30))
    report['java_semantic']['unresolved_call_reasons']=dict(Counter(r['resolution_reason'] for r in java_refs if r['kind']=='CALL' and r['status']=='UNRESOLVED'))
    calls=[r for r in java_refs if r['kind']=='CALL']
    groups=Counter((r['evidence']['file'],r['start_offset_utf16'],r['end_offset_utf16'],r['spelling']) for r in calls)
    starts=Counter((r['evidence']['file'],r['evidence']['line'],r['evidence']['column'],r['spelling']) for r in calls)
    report['java_semantic']['call_site_audit']={'observations':len(calls),'unique_full_spans':len(groups),'duplicate_full_span_observations':sum(n-1 for n in groups.values()),'shared_start_observations':sum(n-1 for n in starts.values())}
    report['java_semantic']['symbol_origins']=dict(Counter(s['origin'] for s in java_symbols))
    report['engine_version']='2.2.3-java-refinement'
    if typescript_semantic:
        ts_refs=[r for r in report['references'] if r['language'] in {'TypeScript','JavaScript'}]
        ts_syms=[s for s in report['symbols'] if s['language'] in {'TypeScript','JavaScript'}]
        calls=[r for r in ts_refs if r['kind']=='CALL']
        report['engine_version']='2.2.4-typescript-prototype'
        report['analysis_level']='mixed_java_typescript_semantic'
        report['typescript_semantic']={'compiler_versions':sorted(ts_worker.versions),'symbols':len(ts_syms),'references':len(ts_refs),'call_statuses':dict(Counter(r['status'] for r in calls)),'reference_kinds':dict(Counter(r['kind'] for r in ts_refs)),'unresolved_call_reasons':dict(Counter(r['resolution_reason'] for r in calls if r['status']=='UNRESOLVED')),'diagnostics':{'by_file':ts_worker.diagnostics,'by_code':dict(Counter(str(d['code']) for ds in ts_worker.diagnostics.values() for d in ds)),'reported_errors':sum(len(ds) for ds in ts_worker.diagnostics.values())}}
        report['limitations']=[x for x in report['limitations'] if not x.startswith('Non-Java languages remain')]
        report['limitations'].extend(['TypeScript/JavaScript compiler runs per manifest-root module with fixed ES2023/ESNext/bundler/strict options; tsconfig inheritance, aliases, npm dependency types, custom source sets and project references are not modeled yet.','Only selected source files and trusted TypeScript standard library declarations are visible to the TS compiler; no npm scripts, project config plugins, application execution or automatic installs. Missing third-party types remain unresolved.','TypeScript signatures are static declarations, not proof of runtime dispatch; anonymous callbacks and top-level expressions may lack a dedicated caller symbol. Framework, communication, database and impact adapters remain pending.'])
    if typescript_dependencies:
        report['engine_version']='2.2.5-typescript-dependencies'
        report['typescript_semantic'].update(dependencies=ts_worker.dependencies,configurations=ts_worker.configurations,config_diagnostics=ts_worker.config_diagnostics,third_party_calls=sum(r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL' for r in calls),unresolved_call_spellings=dict(Counter(r['spelling'] for r in calls if r['status']=='UNRESOLVED')))
        report['limitations']=[x for x in report['limitations'] if not x.startswith(('TypeScript/JavaScript compiler runs','Only selected source files'))]
        report['limitations'].extend(['Opt-in registered npm declarations only; version and lockfile matched, not independent verification of installed package integrity. JS-only dependencies, dynamic calls, custom plugin behavior, cross-module/project-reference build outputs and overlapping configurations remain limited.','Virtual tsconfig and declaration inputs only; no emit, npm commands, plugin loading or project execution. Unmatched source roots use explicitly reported prototype settings.'])
    if python_semantic:
        py_refs=[r for r in report['references'] if r['language']=='Python']; calls=[r for r in py_refs if r['kind']=='CALL']
        report['engine_version']='2.2.6-python-prototype'
        report['analysis_level']='mixed_python_semantic_prototype'
        report['python_semantic']={'symbols':sum(s['language']=='Python' for s in report['symbols']),'references':len(py_refs),'call_statuses':dict(Counter(r['status'] for r in calls)),'unresolved_call_reasons':dict(Counter(r['resolution_reason'] for r in calls if r['status']=='UNRESOLVED')),'reference_kinds':dict(Counter(r['kind'] for r in py_refs))}
        report['limitations']=[x for x in report['limitations'] if not x.startswith('Non-Java languages remain')]
        report['limitations'].append('Python static AST bindings only: per module root (conventional src layout), unique declarations/imports, simple local aliases and constructor assignments, single inheritance. No project execution, installed package inspection, decorator semantics, runtime dispatch, arbitrary data flow, or verified third-party callable declarations. Standard library callable allowlist and host builtins are not target interpreter version verification. Other unselected languages remain structural.')
    if python_refined:
        report["engine_version"]="2.2.8-python-refinement"
        report["limitations"].append("Python refinement adds narrow builtin/stdlib receiver contracts, selected dataclass class bindings and conservative comprehension free-name lookup. No arbitrary runtime type inference, external stubs or execution. Contracts assume ordinary stdlib behavior and do not establish actual dispatch.")
    if (validate_facts or classify_code or classify_refined or spring_routes or spring_repositories
            or jpa_schema or fastapi_dependencies or fastapi_architecture or python_database or javascript_architecture):
        from .audit import audit
        from app.ingestion import importer
        report["semantic_options"]={"dependency_aware":dependency_aware,"generated_code":generated_code,"typescript_semantic":typescript_semantic,"typescript_dependencies":typescript_dependencies,"python_semantic":python_semantic}
        if python_refined:report["semantic_options"]["python_refined"]=True
        report["semantic_audit"]=audit(report,importer.ROOT/project_id/"source")
    if fastapi_dependencies:
        from .fastapi_dependencies import extract
        report['fastapi_dependencies'] = extract(report, python_worker)
        if not include_facts:
            for key in ('relationships', 'withheld'):
                report['fastapi_dependencies'].pop(key)
    if fastapi_architecture:
        from .fastapi_dependencies import extract_architecture
        report['fastapi_architecture'] = extract_architecture(report, python_worker, fastapi_prefixes)
        if not include_facts:
            for key in ('routers', 'endpoints', 'relationships', 'withheld'):
                report['fastapi_architecture'].pop(key)
    if python_database:
        from .python_database import extract
        report['python_database'] = extract(report, python_worker)
        if not include_facts:
            for key in ('tables', 'columns', 'associations', 'queries', 'operations', 'relationships', 'withheld'):
                report['python_database'].pop(key)
    if javascript_architecture:
        from .javascript_architecture import extract
        report['javascript_architecture'] = extract(report, ts_worker.architecture_observations)
        if not include_facts:
            for key in ('routers', 'endpoints', 'react_entries', 'relationships', 'withheld'):
                report['javascript_architecture'].pop(key)
    if classify_code or classify_refined or spring_routes or spring_repositories or jpa_schema:
        from .classification import classify
        report["classification"]=classify(report,importer.ROOT/project_id/"source")
        if classify_refined:
            from .classification_refined import refine
            report["classification_refinement"]=refine(report,importer.ROOT/project_id/"source")
            if not include_facts:
                report["classification_refinement"].pop("claims");report["classification_refinement"].pop("symbols")
        if spring_routes:
            from .spring_routes import extract
            report["spring_routes"]=extract(report,worker.spring_annotations)
            if not include_facts:
                for key in ("routes","relationships","withheld","exact_collisions"):report["spring_routes"].pop(key)
        if spring_repositories:
            from .spring_repositories import extract
            report['spring_repositories']=extract(report,worker.repository_observations)
            if not include_facts and not database_operations:
                for key in ('repositories','withheld_repositories','repository_calls','withheld_repository_calls','injection_points','bean_declarations','relationships'):report['spring_repositories'].pop(key)
        if jpa_schema:
            from .jpa_schema import extract
            report['jpa_schema']=extract(report,[o for o in worker.schema_observations if o['kind'] in {'JPA_TYPE','JPA_FIELD','JPA_ANNOTATION'}])
            if not include_facts and not database_operations:
                for key in ('tables','columns','associations','inverse_associations','constraints','relationships','withheld_entities','withheld_fields','excluded_fields'):report['jpa_schema'].pop(key)
        if database_operations:
            from .database_operations import extract
            report['database_operations']=extract(report,worker.schema_observations)
            if query_dependencies:
                from .query_dependencies import extract
                report['query_dependencies']=extract(report,worker.schema_observations)
                if not include_facts and not transaction_effects:
                    for key in ('queries','relationships'):report['query_dependencies'].pop(key)
            if sql_migrations:
                from .sql_migrations import extract
                report['sql_migrations']=extract(report,worker.schema_observations,importer.ROOT/project_id/'source')
                if physical_schema:
                    from .physical_schema import extract
                    report['physical_schema']=extract(report,importer.ROOT/project_id/'source')
                    if transaction_effects:
                        from .transaction_effects import extract
                        report['transaction_effects']=extract(report,worker.schema_observations)
                        if not include_facts:
                            for key in ('declarations','operation_contexts','orm_cascades','fk_policies','effects','mutations','relationships','notices'):report['transaction_effects'].pop(key)
                            for key in ('queries','relationships'):report['query_dependencies'].pop(key)
                    if not include_facts:
                        for key in ('datasources','metadata_snapshots','observed_tables','observed_columns','observed_constraints','mappings','association_matches','migration_matches','issues','relationships'):report['physical_schema'].pop(key)
                if not include_facts:
                    for key in ('catalogs','migration_files','migration_events','other_sql_files','native_queries','relationships'):report['sql_migrations'].pop(key)
            if not include_facts:
                for key in ('operations','relationships'):report['database_operations'].pop(key)
                for key in ('repositories','withheld_repositories','repository_calls','withheld_repository_calls','injection_points','bean_declarations','relationships'):report['spring_repositories'].pop(key)
                for key in ('tables','columns','associations','inverse_associations','constraints','relationships','withheld_entities','withheld_fields','excluded_fields'):report['jpa_schema'].pop(key)
        if not include_facts:
            report["classification"].pop("claims");report["classification"].pop("symbols")
    if not include_facts:
        for k in ('symbols','references','relationships','files'): report.pop(k,None)
    return report
