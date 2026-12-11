"""4E.3 bounded PostgreSQL catalog correlation. No network or source-derived connections."""
import json,re
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import PurePosixPath
from ..contracts import ident,ContractError
from ..inventory import snapshot,inventory
from .audit import digest

SIMPLE=re.compile(r'[a-z_][a-z0-9_]{0,62}\Z',re.ASCII)
LOGICAL=re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,62}\Z',re.ASCII)
STRATEGIES={'org.hibernate.boot.model.naming.PhysicalNamingStrategyStandardImpl':'STANDARD','org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy':'SNAKE','org.hibernate.boot.model.naming.PhysicalNamingStrategySnakeCaseImpl':'SNAKE'}
KEYS={'spring.datasource.url','spring.datasource.driver-class-name','spring.jpa.database-platform','spring.jpa.hibernate.ddl-auto','spring.jpa.hibernate.naming.physical-strategy','spring.jpa.hibernate.naming.implicit-strategy','spring.jpa.properties.hibernate.default_schema','spring.jpa.properties.hibernate.default_catalog','spring.jpa.properties.hibernate.globally_quoted_identifiers','spring.jpa.properties.hibernate.physical_naming_strategy','spring.jpa.properties.hibernate.implicit_naming_strategy'}
MAX_META=8*1024*1024

def predicted(name,strategy):
    # Restricted unquoted ASCII subset. Avoid acronym/digit boundary ambiguities and truncation.
    if not isinstance(name,str) or not LOGICAL.fullmatch(name):return None
    if strategy=='STANDARD':return name.lower()
    if strategy!='SNAKE' or re.search(r'[A-Z]{2}|[0-9][A-Z]|[a-z][A-Z](?:_|[0-9]|$)',name):return None
    v=re.sub(r'(?<=[a-z])(?=[A-Z][a-z])','_',name).lower()
    return v if SIMPLE.fullmatch(v) else None

def configs(report,root):
    result=[]
    bymod=defaultdict(list)
    for f in report['files']:bymod[f['module_id']].append(f)
    for mod in report['modules']:
        fs=bymod[mod['id']];prefix='' if mod['root']=='.' else mod['root']+'/'
        base=prefix+'src/main/resources/application.properties'
        candidates=[f for f in fs if PurePosixPath(f['path']).name.startswith(('application','bootstrap')) and PurePosixPath(f['path']).suffix in {'.properties','.yaml','.yml'} and '/src/test/' not in '/'+f['path']]
        if not candidates:continue
        reasons=[];v={};evidence=[];seen=set()
        if len(candidates)!=1 or candidates[0]['path']!=base:reasons.append('profile_yaml_or_nonstandard_configuration')
        for f in candidates:
            if f['path']!=base:continue
            raw=(root/base).read_bytes()
            if sha256(raw).hexdigest()!=f['sha256']:raise ContractError('Configuration snapshot changed')
            try:lines=raw.decode('utf-8').splitlines()
            except UnicodeError:reasons.append('unsupported_properties_encoding');continue
            if len(raw)>262144:reasons.append('configuration_size_limit');continue
            for n,line in enumerate(lines,1):
                s=line.strip()
                if not s or s.startswith(('#','!')):continue
                # Reject escapes/continuations, duplicate or noncanonical relevant settings.
                if '\\' in s or '=' not in s:reasons.append('unsupported_properties_syntax');continue
                k,val=map(str.strip,s.split('=',1));kl=k.lower()
                if k!=kl and kl.startswith(('spring.','hibernate.')):reasons.append('noncanonical_property_key')
                if k in seen:reasons.append('duplicate_property_key')
                seen.add(k)
                if k.startswith(('spring.config.','spring.profiles.','spring.jpa.properties.hibernate.connection.','spring.jpa.properties.hibernate.multi','spring.datasource.jndi','spring.datasource.hikari.jdbc','spring.datasource.hikari.schema','spring.datasource.hikari.data-source','spring.jpa.properties.hibernate.default_catalog','spring.jpa.properties.hibernate.globally_quoted_identifiers')) or ('datasource' in kl and not kl.startswith('spring.datasource.')):reasons.append('configuration_override_or_custom_datasource')
                if k.startswith('spring.datasource.') and k not in KEYS and k not in {'spring.datasource.username','spring.datasource.password','spring.datasource.type'} and not k.startswith('spring.datasource.hikari.'):reasons.append('unsupported_datasource_configuration')
                if k=='spring.datasource.type':reasons.append('custom_datasource_type')
                if k in KEYS:v[k]=val;evidence.append({'file':base,'line':n,'column':1,'end_line':n,'method':'properties_key_observation','key':k})
        # Custom configuration types/beans may redirect the datasource or naming strategy.
        for r in report['references']:
            if r['module_id']!=mod['id']:continue
            q=r.get('target_qualified_name') or ''
            if q in {'javax.sql.DataSource','jakarta.persistence.EntityManagerFactory','org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean','org.hibernate.boot.model.naming.PhysicalNamingStrategy','org.hibernate.boot.model.naming.ImplicitNamingStrategy'}:reasons.append('custom_database_configuration_possible')
        url=v.get('spring.datasource.url','');driver=v.get('spring.datasource.driver-class-name','');dialect=v.get('spring.jpa.database-platform','')
        pg=url.startswith('jdbc:postgresql:') or driver=='org.postgresql.Driver' or dialect=='org.hibernate.dialect.PostgreSQLDialect'
        if url and not url.startswith(('jdbc:postgresql:','${')):reasons.append('non_postgresql_or_unsupported_url')
        if driver and driver!='org.postgresql.Driver':reasons.append('unsupported_driver')
        if dialect and dialect!='org.hibernate.dialect.PostgreSQLDialect':reasons.append('unsupported_dialect')
        if not pg:reasons.append('postgresql_not_established')
        strategy=v.get('spring.jpa.hibernate.naming.physical-strategy') or v.get('spring.jpa.properties.hibernate.physical_naming_strategy');basis='EXPLICIT_CONFIG' if strategy else 'UNRESOLVED'
        if 'spring.jpa.hibernate.naming.physical-strategy' in v and 'spring.jpa.properties.hibernate.physical_naming_strategy' in v:reasons.append('conflicting_naming_settings')
        if any(k in v for k in ('spring.jpa.hibernate.naming.implicit-strategy','spring.jpa.properties.hibernate.implicit_naming_strategy')):reasons.append('custom_implicit_strategy')
        mode=STRATEGIES.get(strategy)
        if strategy and not mode:reasons.append('unsupported_physical_strategy')
        if not strategy:
            # Manifest declaration, not effective build or runtime verification.
            p=next((f for f in fs if f['path']==prefix+'pom.xml'),None)
            if p and p['bytes']<=262144:
                import xml.etree.ElementTree as ET
                raw=(root/p['path']).read_bytes()
                if sha256(raw).hexdigest()!=p['sha256']:raise ContractError('Manifest snapshot changed')
                try:
                    if re.search(br'<!\s*(?:DOCTYPE|ENTITY)\b',raw,re.I):raise ValueError()
                    x=ET.fromstring(raw);parent=x.find('{*}parent')
                    if parent is not None and parent.findtext('{*}groupId')=='org.springframework.boot' and parent.findtext('{*}artifactId')=='spring-boot-starter-parent' and re.fullmatch(r'[34]\.\d+\.\d+',parent.findtext('{*}version') or ''):
                        mode='SNAKE';basis='BOOT_PARENT_DEFAULT_CANDIDATE';evidence.append({'file':p['path'],'line':None,'method':'declared_boot_parent'})
                except (ET.ParseError,ValueError):pass
        if not mode:reasons.append('physical_naming_strategy_unknown')
        schema=v.get('spring.jpa.properties.hibernate.default_schema')
        if schema and not SIMPLE.fullmatch(schema):reasons.append('unsupported_default_schema');schema=None
        ddl=v.get('spring.jpa.hibernate.ddl-auto')
        result.append(dict(id=ident('datasource-scope',report['project_id'],mod['id']),module_id=mod['id'],module_root=mod['root'],engine='POSTGRESQL_CANDIDATE' if pg else 'UNKNOWN',url_state='ENVIRONMENT_OR_EXPRESSION' if '${' in url else 'LITERAL_CONFIG' if url else 'ABSENT',database_identity=None,physical_strategy=mode,strategy_basis=basis,default_schema=schema,ddl_auto=ddl if ddl in {'none','validate','update','create','create-drop'} else None,status='WITHHELD' if reasons else 'CANDIDATE',reasons=sorted(set(reasons)),evidence=evidence))
    return sorted(result,key=lambda x:x['id'])

def _metadata_type(value):
    # PostgreSQL format_type places temporal precision before the zone suffix.
    # Preserve exact observed text, with supported precision 0..6.
    if not isinstance(value,str) or len(value)>80:return False
    if re.fullmatch(r'(?:timestamp|time)\([0-6]\) (?:with|without) time zone(?:\[\])?',value):return True
    return re.fullmatch(r'[a-z][a-z0-9_ ]{0,48}(?:\([0-9]+(?:,[0-9]+)?\))?(?:\[\])?',value) is not None

def validate_metadata(data):
    """Strict metadata subset; no arbitrary text, row values, URLs or SQL expressions."""
    def check(ok):
        if not ok:raise ContractError('Unsupported or inconsistent PostgreSQL metadata')
    def name(s):return isinstance(s,str) and SIMPLE.fullmatch(s) is not None
    check(isinstance(data,dict) and set(data)=={'schema','tables'} and name(data['schema']) and isinstance(data['tables'],list) and len(data['tables'])<=1000)
    out=[];seen=set();count=0
    for t in data['tables']:
        check(isinstance(t,dict) and set(t)=={'name','columns','constraints'} and name(t['name']) and t['name'] not in seen and isinstance(t['columns'],list) and isinstance(t['constraints'],list));seen.add(t['name'])
        cs=[];names=set();ks=[];kn=set()
        for c in t['columns']:
            check(isinstance(c,dict) and set(c)=={'name','type','nullable'} and name(c['name']) and c['name'] not in names and isinstance(c['nullable'],bool) and isinstance(c['type'],str) and _metadata_type(c['type']));names.add(c['name']);cs.append(c)
        for k in t['constraints']:
            check(isinstance(k,dict) and set(k)=={'name','kind','columns','target_schema','target_table','target_columns','on_delete','on_update','validated'} and name(k['name']) and k['name'] not in kn and k['kind'] in ('PRIMARY_KEY','UNIQUE','FOREIGN_KEY') and isinstance(k['validated'],bool));kn.add(k['name'])
            check(isinstance(k['columns'],list) and bool(k['columns']) and all(name(x) and x in names for x in k['columns']) and len(set(k['columns']))==len(k['columns']))
            if k['kind']=='FOREIGN_KEY':check(name(k['target_schema']) and name(k['target_table']) and isinstance(k['target_columns'],list) and len(k['target_columns'])==len(k['columns']) and all(name(x) for x in k['target_columns']) and len(set(k['target_columns']))==len(k['target_columns']) and k['on_delete'] in ('a','r','c','n','d') and k['on_update'] in ('a','r','c','n','d'))
            else:check(k['target_schema'] is None and k['target_table'] is None and k['target_columns']==[] and k['on_delete'] is None and k['on_update'] is None)
            ks.append(k)
        count+=len(cs)+len(ks);check(count<=20000);out.append(dict(name=t['name'],columns=sorted(cs,key=lambda c:c['name']),constraints=sorted(ks,key=lambda k:k['name'])))
    tables={t['name']:t for t in out}
    for t in out:
        for k in t['constraints']:
            if k['kind']=='FOREIGN_KEY' and k['target_schema']==data['schema']:
                target=tables.get(k['target_table']);check(target is not None and set(k['target_columns'])<={c['name'] for c in target['columns']})
    return dict(schema=data['schema'],tables=sorted(out,key=lambda t:t['name']))

def register(project_id,module,metadata,origin='OPERATOR_SUPPLIED'):
    from app.ingestion import importer
    from uuid import UUID
    import os,tempfile
    if UUID(project_id).hex!=project_id:raise ContractError('Invalid project ID')
    importer.get_report(project_id);root=importer.ROOT/project_id/'source';snap,rows=snapshot(root);_,mods=inventory(project_id,rows)
    matches=[m for m in mods if m['root']==module]
    if len(matches)!=1 or origin not in {'OPERATOR_SUPPLIED','PSQL_CAPTURE'}:raise ContractError('Invalid module or provenance')
    m=matches[0];data=validate_metadata(metadata);payload=dict(source_snapshot=snap,module_id=m['id'],origin=origin,metadata=data)
    payload['digest']=digest(payload);dest=root.parent/'physical-schema';dest.mkdir(mode=0o700,exist_ok=True)
    if dest.is_symlink():raise ContractError('Unsafe metadata directory')
    with tempfile.NamedTemporaryFile(mode='w',dir=dest,delete=False) as f:json.dump(payload,f);tmp=f.name
    os.replace(tmp,dest/(m['id'].split(':')[-1]+'.json'));return payload['digest']

def extract(report,root):
    if report['semantic_audit']['status']!='PASS' or snapshot(root)[0]!=report['source_snapshot']:raise ContractError('Physical schema requires unchanged audited source')
    ds=configs(report,root);scopes={x['module_id']:x for x in ds};sy={s['id']:s for s in report['symbols']};j=report['jpa_schema'];pid=report['project_id'];meta=[];tables=[];columns=[];constraints=[];edges=[];mappings=[];issues=[];matches={};catalog_maps=[]
    def issue(kind,subject,reason):issues.append(dict(kind=kind,subject_id=subject,reason=reason))
    def edge(src,dst,kind,status,evidence,support):edges.append(dict(id=ident('physical-schema-edge',pid,src,dst,kind,*support),source=src,target=dst,kind=kind,status=status,evidence=evidence,support_fact_ids=support))
    for d in ds:
        p=root.parent/'physical-schema'/(d['module_id'].split(':')[-1]+'.json')
        if not p.exists():continue
        try:
            if p.is_symlink() or p.parent.is_symlink() or p.stat().st_size>MAX_META:raise ValueError()
            obj=json.loads(p.read_text());h=obj.pop('digest')
            if set(obj)!={'source_snapshot','module_id','origin','metadata'} or h!=digest(obj) or obj['source_snapshot']!=report['source_snapshot'] or obj['module_id']!=d['module_id'] or obj['origin'] not in {'OPERATOR_SUPPLIED','PSQL_CAPTURE'}:raise ValueError()
            m=validate_metadata(obj['metadata'])
        except (OSError,ValueError,TypeError,KeyError):issue('METADATA',d['id'],'invalid_or_stale_metadata');continue
        mid=ident('postgresql-catalog-snapshot',d['id'],h);ev={'method':'operator_registered_postgresql_metadata','snapshot_id':mid,'digest':h,'origin':obj['origin']};meta.append(dict(id=mid,datasource_id=d['id'],schema=m['schema'],origin=obj['origin'],digest=h,source_snapshot=report['source_snapshot'],deployment_binding='OPERATOR_ASSERTED_NOT_VERIFIED'))
        names={};colnames={}
        for t in m['tables']:
            tid=ident('postgresql-observed-table',mid,t['name']);names[t['name']]=tid;tables.append(dict(id=tid,snapshot_id=mid,datasource_id=d['id'],schema=m['schema'],name=t['name'],evidence=ev,status='OBSERVED_METADATA'))
            for c in t['columns']:
                cid=ident('postgresql-observed-column',tid,c['name']);colnames[(t['name'],c['name'])]=cid;columns.append(dict(id=cid,table_id=tid,**c,evidence=ev,status='OBSERVED_METADATA'));edge(tid,cid,'OBSERVED_DB_COLUMN','DECLARED',ev,[mid])
        for t in m['tables']:
            for k in t['constraints']:
                tid=names[t['name']];kid=ident('postgresql-observed-constraint',tid,k['name']);target=names.get(k['target_table']) if k['target_schema']==m['schema'] else None;cs=[colnames[(t['name'],c)] for c in k['columns']];ts=[colnames[(k['target_table'],c)] for c in k['target_columns']] if target else []
                constraints.append(dict(id=kid,table_id=tid,**k,column_ids=cs,target_table_id=target,target_column_ids=ts,evidence=ev,status='OBSERVED_METADATA'));edge(tid,kid,'OBSERVED_DB_CONSTRAINT','DECLARED',ev,[mid])
                for cid in cs:edge(kid,cid,'OBSERVED_DB_KEY_COLUMN','DECLARED',ev,[mid,kid])
                if k['kind']=='FOREIGN_KEY' and target:
                    for cid in ts:edge(kid,cid,'OBSERVED_DB_REFERENCED_COLUMN','DECLARED',ev,[mid,kid])
                    edge(tid,target,'OBSERVED_DB_TABLE_DEPENDENCY','DECLARED',ev,[mid,kid])
                    for a,b in zip(cs,ts):edge(a,b,'OBSERVED_DB_FOREIGN_KEY','DECLARED',ev,[mid,kid])
                elif k['kind']=='FOREIGN_KEY':issue('FOREIGN_KEY',kid,'target_outside_captured_schema')
        matches[d['id']]=(mid,m['schema'],names,colnames,ev)
    # Predict names independently of observed metadata. Scope is module datasource, never global name.
    candidates=defaultdict(list);bytable=defaultdict(list)
    for c in j['columns']:bytable[c['table_id']].append(c)
    for t in j['tables']:
        d=scopes.get(sy[t['entity_id']]['module_id']);n=predicted(t['logical_name'],d['physical_strategy']) if d and d['status']=='CANDIDATE' and t['complete'] and not t['catalog'] else None
        schema=predicted(t['schema'],d['physical_strategy']) if n and t['schema'] else d['default_schema'] if d else None
        if t['schema'] and not schema:n=None
        row=dict(logical_id=t['id'],kind='TABLE',datasource_id=d['id'] if d else None,predicted_name=n,predicted_schema=schema,observed_id=None,status='CANDIDATE' if n else 'WITHHELD',evidence=t['evidence'],support_fact_ids=t['support_fact_ids']);mappings.append(row)
        if n:candidates[(d['id'],schema,n)].append(row)
        for c in bytable[t['id']]:mappings.append(dict(logical_id=c['id'],kind='COLUMN',logical_table_id=t['id'],datasource_id=row['datasource_id'],predicted_name=predicted(c['logical_name'],d['physical_strategy']) if n else None,predicted_schema=schema,observed_id=None,status='CANDIDATE' if n and predicted(c['logical_name'],d['physical_strategy']) else 'WITHHELD',evidence=c['evidence'],support_fact_ids=c['support_fact_ids']))
    mp={r['logical_id']:r for r in mappings};bylogical=defaultdict(list)
    for r in mappings:
        if r['kind']=='COLUMN':bylogical[r['logical_table_id']].append(r)
    for cc in bylogical.values():
        duplicates=Counter(c['predicted_name'] for c in cc if c['predicted_name'])
        for c in cc:
            if c['predicted_name'] and duplicates[c['predicted_name']]>1:
                c['status']='WITHHELD';issue('COLUMN',c['logical_id'],'physical_column_name_collision')
    for (did,schema,n),rr in candidates.items():
        # Unknown schema and explicit schema might overlap, so collide by datasource and name regardless.
        if sum(len(v) for (d,s,a),v in candidates.items() if d==did and a==n)>1:
            for r in rr:r['status']='WITHHELD';issue('TABLE',r['logical_id'],'physical_name_collision')
            continue
        r=rr[0];m=matches.get(did)
        if not m:continue
        mid,ms,names,cn,ev=m
        if schema and schema!=ms:issue('TABLE',r['logical_id'],'schema_outside_capture');continue
        if n not in names:issue('TABLE',r['logical_id'],'predicted_table_not_observed');continue
        r.update(observed_id=names[n],status='METADATA_NAME_MATCH_CANDIDATE');edge(r['logical_id'],names[n],'POSSIBLE_PHYSICAL_TABLE','CANDIDATE',r['evidence'],sorted(set(r['support_fact_ids']+[mid])))
        cc=bylogical[r['logical_id']];counts=Counter(x['predicted_name'] for x in cc if x['predicted_name'])
        for c in cc:
            name=c['predicted_name']
            if c['status']=='WITHHELD' or not name or counts[name]>1:continue
            cid=cn.get((n,name))
            if not cid:issue('COLUMN',c['logical_id'],'predicted_column_not_observed');continue
            c.update(observed_id=cid,status='METADATA_NAME_MATCH_CANDIDATE');edge(c['logical_id'],cid,'POSSIBLE_PHYSICAL_COLUMN','CANDIDATE',c['evidence'],sorted(set(c['support_fact_ids']+[mid])))
    observed_cols={c['id']:c for c in columns};fk_matches=[]
    for a in j['associations']:
        l=mp.get(a['column_id']);r=mp.get(a['referenced_column_id']);src=l and l['observed_id'];dst=r and r['observed_id']
        if not src or not dst or l['datasource_id']!=r['datasource_id']:continue
        exact=[k for k in constraints if k['kind']=='FOREIGN_KEY' and k['column_ids']==[src] and k['target_column_ids']==[dst]]
        if not exact:issue('ASSOCIATION',a['id'],'matching_foreign_key_not_observed');continue
        for k in exact:fk_matches.append(dict(association_id=a['id'],constraint_id=k['id'],status='METADATA_PAIR_MATCH_CANDIDATE',validated=k['validated']));edge(a['id'],k['id'],'POSSIBLE_PHYSICAL_FOREIGN_KEY','CANDIDATE',a['evidence'],sorted(set(a['support_fact_ids']+[k['id']])))
    for c in j['columns']:
        r=mp[c['id']];o=observed_cols.get(r['observed_id'])
        if o and c['attributes'].get('nullable') is False and o['nullable']:issue('COLUMN',c['id'],'declared_not_null_differs_from_metadata')
    for k in j['constraints']:
        ids=[mp[x]['observed_id'] for x in k['column_ids']]
        if not all(ids):continue
        if not any(o['kind']==k['kind'] and o['column_ids']==ids for o in constraints):issue('CONSTRAINT',k['id'],'declared_key_not_observed')
    # Source migration scope comparison only with one module-local complete catalog; never merge.
    for cat in report['sql_migrations']['catalogs']:
        d=scopes.get(cat['module_id']);m=matches.get(d['id']) if d else None
        if not m or d['status']!='CANDIDATE' or cat['status']!='REPLAYED_SUBSET' or sum(x['module_id']==cat['module_id'] for x in report['sql_migrations']['catalogs'])!=1:continue
        mid,ms,names,cn,ev=m
        mapped_columns={}
        for t in cat['tables']:
            parts=t['name'].split('.');n=parts[-1]
            if len(parts)==1 and d['default_schema'] and d['default_schema']!=ms:continue
            if len(parts)==2 and parts[0]!=ms:continue
            if n not in names:issue('MIGRATION_TABLE',t['id'],'declared_table_not_observed');continue
            catalog_maps.append(dict(source_id=t['id'],observed_id=names[n],status='CANDIDATE'))
            edge(t['id'],names[n],'POSSIBLE_MIGRATION_PHYSICAL_TABLE','CANDIDATE',t['evidence'],[t['source_event_id'],mid])
            for c in t['columns']:
                cid=cn.get((n,c['name']))
                if cid:
                    mapped_columns[c['id']]=cid;catalog_maps.append(dict(source_id=c['id'],observed_id=cid,status='CANDIDATE'));edge(c['id'],cid,'POSSIBLE_MIGRATION_PHYSICAL_COLUMN','CANDIDATE',c['evidence'],[c['source_event_id'],mid])
                    actual=observed_cols[cid];type_map={'INT':'integer','INTEGER':'integer','BIGINT':'bigint','SMALLINT':'smallint','TEXT':'text','UUID':'uuid','BOOLEAN':'boolean','DATE':'date','TIMESTAMP':'timestamp without time zone','TIMESTAMPTZ':'timestamp with time zone','BYTEA':'bytea','REAL':'real'}
                    expected=type_map.get(c['type'])
                    if expected and expected!=actual['type']:issue('MIGRATION_COLUMN',c['id'],'declared_type_differs_from_metadata')
                    if c['nullable']!=actual['nullable']:issue('MIGRATION_COLUMN',c['id'],'declared_nullability_differs_from_metadata')
                else:issue('MIGRATION_COLUMN',c['id'],'declared_column_not_observed')
        for t in cat['tables']:
            for k in t['constraints']:
                local=[mapped_columns.get(x) for x in k['column_ids']];remote=[mapped_columns.get(x) for x in k['target_column_ids']]
                if not all(local) or not all(remote):continue
                exact=[o for o in constraints if o['kind']==k['kind'] and o['column_ids']==local and o['target_column_ids']==remote]
                if not exact:issue('MIGRATION_CONSTRAINT',k['id'],'declared_constraint_not_observed')
                elif k['kind']=='FOREIGN_KEY':
                    actions={'NO ACTION':'a','RESTRICT':'r','CASCADE':'c','SET NULL':'n','SET DEFAULT':'d'};a=k.get('actions',{})
                    if not any(o['on_delete']==actions[a.get('DELETE','NO ACTION')] and o['on_update']==actions[a.get('UPDATE','NO ACTION')] for o in exact):issue('MIGRATION_CONSTRAINT',k['id'],'declared_fk_action_differs_from_metadata')
    # Explicitly distinguish absence of metadata from a mismatch.
    for r in mappings:
        if r['kind']=='COLUMN' and mp[r['logical_table_id']]['status']=='WITHHELD':r['status']='WITHHELD'
    result=dict(version='4.6.0-physical-schema-correlation',source_snapshot=report['source_snapshot'],semantic_fact_digest=report['semantic_audit']['fact_digest'],schema_digest=j['digest'],sql_digest=report['sql_migrations']['digest'],datasources=ds,metadata_snapshots=meta,observed_tables=tables,observed_columns=columns,observed_constraints=constraints,mappings=mappings,association_matches=fk_matches,migration_matches=catalog_maps,issues=issues,relationships=edges,limitations=['Source properties and restricted naming predictions only; environment overrides, YAML/profiles, custom strategies, quoting, multiple persistence units and effective runtime config not verified.','Metadata is explicitly registered by operator for a module and one schema; no automatic database connection, no row data. Capture is not proof that the uploaded app uses the observed database. Catalog identities are snapshot-local; no cross-module merging.','Name and key matches are candidates, not verified Hibernate mappings or deployed migrations. Missing objects are comparison notices only. No runtime SQL, type compatibility, full constraints, transaction or cascade impact proof.','PostgreSQL metadata subset: ordinary/partitioned tables, simple lowercase identifiers, PK/UNIQUE/FK only; cross-schema targets retained without invented edges. No actual database connection in analysis.'])
    for k in ('metadata_snapshots','observed_tables','observed_columns','observed_constraints','mappings','association_matches','migration_matches','issues','relationships'):result[k].sort(key=lambda x:json.dumps(x,sort_keys=True))
    result['counts']=dict(datasources=len(ds),metadata_snapshots=len(meta),predicted_tables=sum(x['kind']=='TABLE' and x['status']!='WITHHELD' for x in mappings),predicted_columns=sum(x['kind']=='COLUMN' and x['status']!='WITHHELD' for x in mappings),matched_tables=sum(x['kind']=='TABLE' and bool(x['observed_id']) for x in mappings),matched_columns=sum(x['kind']=='COLUMN' and bool(x['observed_id']) for x in mappings),observed_tables=len(tables),observed_columns=len(columns),observed_foreign_keys=sum(x['kind']=='FOREIGN_KEY' for x in constraints),association_matches=len(fk_matches),migration_matches=len(catalog_maps),issues=len(issues),relationships=len(edges),by_relationship=dict(Counter(x['kind'] for x in edges)))
    result['digest']=digest(result);return result
