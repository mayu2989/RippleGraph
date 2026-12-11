"""Conservative JPA field-access source mapping. No physical database introspection."""
from collections import Counter, defaultdict
import re
from ..contracts import ContractError, ident
from .audit import digest

PREFIXES=('jakarta.persistence.','javax.persistence.')
BASIC={'boolean','byte','short','int','long','float','double','char','java.lang.Boolean','java.lang.Byte','java.lang.Short','java.lang.Integer','java.lang.Long','java.lang.Float','java.lang.Double','java.lang.Character','java.lang.String','java.math.BigDecimal','java.math.BigInteger','java.time.LocalDate','java.time.LocalTime','java.time.LocalDateTime','java.time.Instant','java.time.OffsetDateTime','java.time.OffsetTime','java.util.UUID','java.util.Date','java.sql.Date','java.sql.Timestamp','byte[]'}
FIELD_ALLOWED={'Id','GeneratedValue','Column','Basic','ManyToOne','OneToOne','JoinColumn','Transient','Version','Enumerated'}
LIFECYCLE={'PrePersist','PostPersist','PreUpdate','PostUpdate','PreRemove','PostRemove','PostLoad'}

def name(v,default=None):
    if v in ('',None):return default
    if not isinstance(v,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$]{0,127}',v):raise ValueError('unsupported_identifier')
    return v

def extract(report,observations):
    if report['semantic_audit']['status']!='PASS':raise ContractError('JPA schema requires valid semantic facts')
    sy={s['id']:s for s in report['symbols']}; byowner=defaultdict(list); refs=defaultdict(list)
    for s in sy.values():byowner[s['owner_id']].append(s)
    for r in report['references']:
        if r['kind']=='TYPE_USE' and r['status']=='EXTERNAL' and r['ownership']=='EXTERNAL':refs[(r['caller_id'],r['target_qualified_name'])].append(r)
    shapes={}; fields={}; anns=defaultdict(list)
    type_refs=defaultdict(list)
    for r in report['references']:
        if r['kind']=='TYPE_USE' and r['status']=='STATIC_RESOLVED' and len(r['target_ids'])==1:
            type_refs[(r['caller_id'],r['target_ids'][0])].append(r)
    classes=defaultdict(list)
    for item in sy.values():
        if item['kind']=='class':classes[(item['module_id'],item['qualified_name'])].append(item)
    for o in observations:
        sid=o['subject']
        if sid not in sy:continue
        if o['kind']=='JPA_TYPE':shapes[sid]=o
        elif o['kind']=='JPA_FIELD':fields[sid]=o
        elif o['kind']=='JPA_ANNOTATION':anns[sid].append(o)
    def simple(a):return a['annotation'].rsplit('.',1)[-1]
    def annotation_map(sid):
        out={}
        for a in anns[sid]:
            rs=[r for r in refs[(sid,a['annotation'])] if r.get('dependency_artifact')==a['artifact']]
            if a.get('kind')!='JPA_ANNOTATION':continue
            if not a['annotation'].startswith(PREFIXES) or a['state']!='BOUND' or not a['artifact'] or not rs or simple(a) in out:raise ValueError('unverified_or_duplicate_jpa_annotation')
            out[simple(a)]={**a,'support':[r['id'] for r in rs],'evidence':rs[0]['evidence']}
        return out
    def values(a,k,allowed):
        v=a.get(k,{}).get('values',{})
        if set(v)-set(allowed):raise ValueError('unsupported_'+k+'_attributes')
        return v
    def support(a):return sorted({i for x in a.values() for i in x['support']})
    def production(s):return s['source_set']=='PRODUCTION' and s['origin']=='HANDWRITTEN' and s['language']=='Java'
    def attrs(v):
        result={}
        for k in ('nullable','unique','insertable','updatable','length','precision','scale'):
            if k in v:
                x=v[k]
                if (k in ('length','precision','scale') and (type(x)!=int or x<0)) or (k not in ('length','precision','scale') and type(x)!=bool):raise ValueError('invalid_column_attribute')
                result[k]=x
        return result
    def concrete_parent(type_name):
        # Input is javac's attributed TypeMirror string, not parsed source text.
        # Only simple concrete basic reference arguments are accepted; no
        # substitution of type parameters, nested generic types or wildcards.
        if not isinstance(type_name,str):return None, None
        match=re.fullmatch(r'([\w.$]+)<([^<>]+)>',type_name)
        if not match:return type_name, None
        args=tuple(x.strip() for x in match.group(2).split(','))
        if not args or len(args)>8 or any(x not in BASIC or '.' not in x for x in args):
            raise ValueError('unsupported_generic_superclass_arguments')
        return match.group(1),args
    def excluded_field(f):
        sh=fields.get(f['id'],{})
        if not sh.get('valid'):return False
        aa=annotation_map(f['id'])
        # Conflicting persistent annotations cannot make shadowing safe.
        return (sh.get('static') or sh.get('transient') or 'Transient' in aa) and not (set(aa)-{'Transient'})
    tables=[];columns=[];associations=[];inverse_associations=[];pending_inverse=[];constraints=[];edges=[]; withheld_entities=[];withheld_fields=[];excluded=[];table_by_entity={}; class_annotations={}; entity_fields={}
    candidates={c['subject_id'] for c in report['classification']['claims'] if c['subject_kind']=='symbol' and c['role']=='PERSISTENCE_MODEL'}|{sid for sid,aa in anns.items() if any(simple(a)=='Entity' for a in aa)}
    def withhold(dst,s,reason):dst.append(dict(symbol_id=s['id'],symbol=s['qualified_name'],reason=reason,evidence=s['evidence']))
    def add(src,dst,kind,status,ev,sup):
        edges.append(dict(id=ident('jpa-schema-edge',report['project_id'],src,dst,kind),source=src,target=dst,kind=kind,status=status,evidence=ev,support_fact_ids=sorted(set(sup))))
    for sid in sorted(candidates):
        s=sy.get(sid)
        if not s or not production(s):continue
        try:
            shape=shapes.get(sid,{})
            if not shape.get('complete') or shape.get('abstract') or s['kind']!='class':raise ValueError('unsupported_or_unverified_entity_shape')
            inherited_support=[]; members=list(byowner[sid]); parent_id=None
            child_id=sid; child_shape=shape; visited={sid}; ancestor_ids=[]
            while child_shape.get('parent')!='java.lang.Object':
                if len(ancestor_ids)>=16:raise ValueError('mapped_superclass_depth_limit')
                # Resolve the exact compiler-bound parent; concrete generic arguments
                # are allowed only for mapped superclasses with independent basic fields.
                parent_name,args=concrete_parent(child_shape.get('parent'))
                parents=classes[(s['module_id'],parent_name)]
                if len(parents)!=1:raise ValueError('unsupported_or_unverified_entity_shape')
                parent=parents[0]; parent_id=parent['id']; ps=shapes.get(parent_id,{})
                if parent_id in visited:raise ValueError('mapped_superclass_cycle')
                if not production(parent) or not ps.get('complete') or not type_refs[(child_id,parent_id)]:raise ValueError('unsupported_or_unverified_mapped_superclass')
                pa=annotation_map(parent_id)
                if 'MappedSuperclass' not in pa or set(pa)-{'MappedSuperclass','EntityListeners'}:raise ValueError('unsupported_or_unverified_mapped_superclass')
                values(pa,'MappedSuperclass',set())
                listeners=values(pa,'EntityListeners',{'value'})
                if 'EntityListeners' in pa and (not isinstance(listeners.get('value'),list) or not listeners['value'] or any(not isinstance(v,str) or not re.fullmatch(r'[\w.$]+',v) for v in listeners['value'])):raise ValueError('unsupported_entity_listener_declaration')
                inherited_members=list(byowner[parent_id])
                parent_type=parent.get('declared_type')
                if args is not None:
                    # Match the declaration's arity; the actual parent relation
                    # must already have a unique STATIC_RESOLVED TYPE_USE above.
                    declaration=re.fullmatch(re.escape(parent_name)+r'<([\w$]+(?:,\s*[\w$]+)*)>',parent_type or '')
                    if not declaration or len(declaration.group(1).split(','))!=len(args):
                        raise ValueError('unverified_generic_superclass_declaration')
                    for m in inherited_members:
                        if m['kind']!='field' or excluded_field(m):continue
                        fshape=fields.get(m['id'],{})
                        if not fshape.get('valid') or m.get('declared_type') not in BASIC:
                            raise ValueError('generic_superclass_nonbasic_field_not_supported')
                elif parent_type!=parent_name:
                    raise ValueError('raw_or_unverified_generic_superclass')
                child_names=defaultdict(list)
                for m in members:
                    if m['kind']=='field':child_names[m['name']].append(m)
                for m in inherited_members:
                    if m['kind']=='field' and m['name'] in child_names:
                        if not excluded_field(m) or not all(excluded_field(x) for x in child_names[m['name']]):
                            raise ValueError('shadowed_mapped_superclass_field')
                members+=inherited_members
                inherited_support+=support(pa)+[parent_id]+[r['id'] for r in type_refs[(child_id,parent_id)]]
                visited.add(parent_id);ancestor_ids.append(parent_id);child_id=parent_id;child_shape=ps
            parent_id=ancestor_ids[0] if ancestor_ids else None
            a=annotation_map(sid)
            if 'Entity' not in a or set(a)-{'Entity','Table'}:raise ValueError('unsupported_or_unverified_entity_annotations')
            ev=values(a,'Entity',{'name'}); tv=values(a,'Table',{'name','schema','catalog','uniqueConstraints'})
            en=name(ev.get('name'),s['name']); tn=name(tv.get('name'),en); schema=name(tv.get('schema')); catalog=name(tv.get('catalog'))
            # Any JPA method mapping other than lifecycle is unsupported (property/mixed access).
            for m in members:
                if m['kind']!='method':continue
                method_annotations=anns[m['id']]
                if not any(simple(x) not in LIFECYCLE for x in method_annotations):continue
                # A compiler-bound, standalone @Transient method excludes a
                # property; it does not introduce property/mixed access.
                if len(method_annotations)==1 and simple(method_annotations[0])=='Transient':
                    ma=annotation_map(m['id']); values(ma,'Transient',set())
                    inherited_support+=support(ma)
                    continue
                raise ValueError('property_or_mixed_access_not_supported')
            idfields=[f for f in members if f['id'] in fields and any(simple(x)=='Id' for x in anns[f['id']])]
            if len(idfields)!=1:raise ValueError('single_field_id_required')
            ia=annotation_map(idfields[0]['id'])
            if 'Id' not in ia or fields[idfields[0]['id']]['static'] or fields[idfields[0]['id']]['transient'] or 'Transient' in ia:raise ValueError('invalid_field_id')
            tid=ident('jpa-logical-table',report['project_id'],s['module_id'],sid,tn,schema,catalog)
            status='DECLARED' if tv.get('name') else 'CANDIDATE'; evidence=a.get('Table',a['Entity'])['evidence']; sup=sorted(set(support(a)+inherited_support))
            t=dict(id=tid,entity_id=sid,entity=s['qualified_name'],entity_name=en,logical_name=tn,schema=schema,catalog=catalog,physical_name=None,name_basis='EXPLICIT' if tv.get('name') else 'JPA_DEFAULT',status=status,evidence=evidence,support_fact_ids=sup,access='FIELD',complete=False)
            if parent_id:t['mapped_superclass_id']=parent_id
            if len(ancestor_ids)>1:t['mapped_superclass_chain']=ancestor_ids
            tables.append(t);table_by_entity[sid]=t;class_annotations[sid]=a;entity_fields[sid]=members
            add(sid,tid,'MAPS_TO_TABLE',status,evidence,sup)
        except ValueError as e:withhold(withheld_entities,s,str(e))
    for sid,t in sorted(table_by_entity.items()):
        field_start=len(withheld_fields)
        for f in sorted(entity_fields[sid],key=lambda x:x['id']):
            fid=f['id']; shape=fields.get(fid)
            if not shape:
                if f['kind']=='field' and production(f):withhold(withheld_fields,f,'missing_field_observation')
                continue
            try:
                a=annotation_map(fid)
                if shape['static'] or shape['transient'] or 'Transient' in a:
                    withhold(excluded,f,'static' if shape['static'] else 'java_transient' if shape['transient'] else 'jpa_transient');continue
                if not shape['valid'] or set(a)-FIELD_ALLOWED:raise ValueError('unsupported_field_mapping')
                rels=set(a)&{'ManyToOne','OneToOne'}; target=shape['target']; joint=False
                if rels=={'OneToOne'} and a['OneToOne']['values'].get('mappedBy'):
                    # An inverse declaration has no local owning join column. Resolve
                    # only against an independently mapped, exact owning field later.
                    if f['owner_id']!=sid or target not in table_by_entity or set(a)!={'OneToOne'} or not type_refs[(fid,target)]:raise ValueError('unsupported_inverse_association_mapping')
                    rv=values(a,'OneToOne',{'mappedBy','fetch','optional','cascade','orphanRemoval'})
                    owner_field=name(rv['mappedBy']);pending_inverse.append((sid,t,f,target,owner_field,a))
                    continue
                if rels:
                    if f['owner_id']!=sid:raise ValueError('inherited_association_not_supported')
                    if len(rels)!=1 or target not in table_by_entity or 'JoinColumn' not in a or 'Column' in a or 'Id' in a:raise ValueError('unsupported_association_mapping')
                    rel=next(iter(rels)); rv=values(a,rel,{'fetch','optional','cascade','orphanRemoval'})
                    cv=values(a,'JoinColumn',{'name','referencedColumnName','nullable','unique','insertable','updatable','table'})
                    if not cv.get('name'):raise ValueError('implicit_join_name_not_supported')
                    joint=True
                    rs=[r for r in report['references'] if r['caller_id']==fid and r['kind']=='TYPE_USE' and r['status']=='STATIC_RESOLVED' and tuple(r['target_ids'])==(target,)]
                    if not rs:raise ValueError('missing_entity_type_reference')
                else:
                    enum_strategy=None
                    if 'Enumerated' in a:
                        enum=sy.get(target,{})
                        ev=values(a,'Enumerated',{'value'})
                        strategy=ev.get('value')
                        if enum.get('kind')!='enum' or not production(enum) or enum.get('module_id')!=f['module_id'] or not type_refs[(fid,target)] or strategy not in {p+'EnumType.'+v for p in PREFIXES for v in ('STRING','ORDINAL')}:raise ValueError('unsupported_or_unverified_enum_mapping')
                        enum_strategy=strategy.rsplit('.',1)[-1]
                    if 'JoinColumn' in a or (f['declared_type'] not in BASIC and enum_strategy is None):raise ValueError('unsupported_basic_type_or_join')
                    cv=values(a,'Column',{'name','nullable','unique','length','precision','scale','insertable','updatable','table'});rv={}
                    values(a,'Basic',{'fetch','optional'});values(a,'Version',set());values(a,'Id',set())

                if cv.get('table'):raise ValueError('secondary_table_not_supported')
                cn=name(cv.get('name'),f['name']); cp=attrs(cv); primary='Id' in a
                gv=values(a,'GeneratedValue',{'strategy','generator'})
                if gv and not primary:raise ValueError('generated_non_id_not_supported')
                if gv.get('generator'):name(gv['generator'])
                refcol=name(cv.get('referencedColumnName')) if joint else None
                evidence=a.get('JoinColumn',a.get('Column',a.get('Id',{}))).get('evidence',f['evidence']);sup=sorted(set(t['support_fact_ids']+support(a)+[fid])); status='DECLARED' if cv.get('name') else 'CANDIDATE'
                cid=ident('jpa-logical-column',report['project_id'],t['id'],fid,cn)
                c=dict(id=cid,table_id=t['id'],field_id=fid,field=f['qualified_name'],logical_name=cn,physical_name=None,name_basis='EXPLICIT' if cv.get('name') else 'JPA_DEFAULT',java_type=f['declared_type'],primary_key=primary,generated_value='GeneratedValue' in a,generation_strategy=gv.get('strategy'),attributes=cp,join_column=joint,status=status,evidence=evidence,support_fact_ids=sup)
                if not joint and enum_strategy:
                    c['enum_strategy']=enum_strategy
                    c['support_fact_ids']=sup=sorted(set(sup+[r['id'] for r in type_refs[(fid,target)]]+[target]))
                if f['owner_id']!=sid:c['inherited_from']=f['owner_id']
                columns.append(c);add(fid,cid,'MAPS_TO_COLUMN',status,evidence,sup);add(t['id'],cid,'HAS_COLUMN',status,evidence,sup)
                if joint:
                    ts=table_by_entity[target]
                    # Target is independently compiler-bound by the field type, not name matching.
                    asup=sorted(set(sup+ts['support_fact_ids']+[r['id'] for r in rs]+[target]));aid=ident('jpa-association',report['project_id'],fid,target)
                    associations.append(dict(id=aid,field_id=fid,source_entity_id=sid,target_entity_id=target,column_id=cid,kind=rel,referenced_column_name=refcol,referenced_column_id=None,foreign_key_status='NOT_VERIFIED',status='STATIC_RESOLVED',evidence=evidence,support_fact_ids=asup));add(fid,target,'REFERENCES_ENTITY','STATIC_RESOLVED',evidence,asup)
            except ValueError as e:withhold(withheld_fields,f,str(e))
        t['complete']=len(withheld_fields)==field_start
    for sid,t,f,target,owner_field,a in pending_inverse:
        matches=[x for x in associations if x['source_entity_id']==target and x['target_entity_id']==sid and x['kind']=='OneToOne' and sy[x['field_id']]['name']==owner_field]
        if len(matches)!=1:
            withhold(withheld_fields,f,'unverified_inverse_owning_field');t['complete']=False;continue
        owner=matches[0];ev=a['OneToOne']['evidence'];sup=sorted(set(t['support_fact_ids']+support(a)+owner['support_fact_ids']+[f['id']]+[r['id'] for r in type_refs[(f['id'],target)]]))
        inverse_associations.append(dict(id=ident('jpa-inverse-association',report['project_id'],f['id'],owner['id']),subject_id=f['id'],field_id=f['id'],source_entity_id=sid,target_entity_id=target,owning_association_id=owner['id'],mapped_by=owner_field,local_column=False,status='DECLARED',evidence=ev,support_fact_ids=sup))
        withhold(excluded,f,'inverse_one_to_one_no_local_column')
        add(f['id'],target,'REFERENCES_ENTITY','STATIC_RESOLVED',ev,sup)
    bytable=defaultdict(list)
    for c in columns:bytable[c['table_id']].append(c)
    for t in tables:
        cs=bytable[t['id']]; a=class_annotations[t['entity_id']]; tv=a.get('Table',{}).get('values',{}); byname=defaultdict(list)
        for c in cs:byname[c['logical_name']].append(c)
        t['schema_notices']=[]
        if any(len(x)>1 for x in byname.values()):
            t['complete']=False;t['schema_notices'].append('duplicate_logical_column_name')
        specs=[]
        pk=[c for c in cs if c['primary_key']]
        if len(pk)==1:specs.append(('PRIMARY_KEY',None,pk,pk[0]['support_fact_ids'],pk[0]['evidence']))
        else:
            t['complete']=False;t['schema_notices'].append('primary_key_not_mapped')
        for c in cs:
            if c['attributes'].get('unique') is True:specs.append(('UNIQUE',None,[c],c['support_fact_ids'],c['evidence']))
        for uc in tv.get('uniqueConstraints',[]):
            try:
                if uc['annotation'] not in {p+'UniqueConstraint' for p in PREFIXES}:raise ValueError()
                v=uc['values']; names=v.get('columnNames',[])
                if set(v)-{'name','columnNames'} or not names or len(set(names))!=len(names) or any(len(byname[n])!=1 for n in names):raise ValueError()
                # Nested mirror provenance was checked by the worker bridge.
                cs2=[byname[n][0] for n in names];specs.append(('UNIQUE',name(v.get('name')),cs2,t['support_fact_ids']+[i for c in cs2 for i in c['support_fact_ids']],t['evidence']))
            except (ValueError,KeyError,TypeError):
                t['complete']=False;t['schema_notices'].append('unsupported_or_unmapped_unique_constraint')
        for kind,n,cc,sup,ev in specs:
            kid=ident('jpa-constraint',report['project_id'],t['id'],kind,n,*[c['id'] for c in cc]); constraints.append(dict(id=kid,table_id=t['id'],kind=kind,name=n,column_ids=[c['id'] for c in cc],columns=[c['logical_name'] for c in cc],status='DECLARED',evidence=ev,support_fact_ids=sorted(set(sup))))
    names=defaultdict(list)
    for t in tables:names[(sy[t['entity_id']]['module_id'],t['schema'],t['catalog'],t['logical_name'])].append(t)
    for tt in names.values():
        if len(tt)>1:
            for t in tt:t['complete']=False;t['schema_notices'].append('shared_logical_table_name_not_merged')
    for a in associations:
        ts=table_by_entity[a['target_entity_id']]; matches=[c for c in bytable[ts['id']] if (c['logical_name']==a['referenced_column_name'] if a['referenced_column_name'] else c['primary_key'])]
        if len(matches)==1 and ts['complete']:
            c=matches[0];a['referenced_column_id']=c['id'];add(a['column_id'],c['id'],'POSSIBLE_FOREIGN_KEY','CANDIDATE',a['evidence'],a['support_fact_ids']+c['support_fact_ids'])
    # Deduplicate identical constraints/edges without inventing physical constraint identities.
    constraints=list({x['id']:x for x in constraints}.values()); edges=list({x['id']:x for x in edges}.values())
    result=dict(version='4.2.3-jpa-logical-schema',semantic_fact_digest=report['semantic_audit']['fact_digest'],tables=tables,columns=columns,associations=associations,inverse_associations=inverse_associations,constraints=constraints,relationships=edges,withheld_entities=withheld_entities,withheld_fields=withheld_fields,excluded_fields=excluded,counts=dict(entity_observations=len(candidates),tables=len(tables),columns=len(columns),primary_keys=sum(c['primary_key'] for c in columns),associations=len(associations),inverse_associations=len(inverse_associations),constraints=len(constraints),unique_constraints=sum(c['kind']=='UNIQUE' for c in constraints),withheld_entities=len(withheld_entities),withheld_fields=len(withheld_fields),excluded_fields=len(excluded),complete_tables=sum(t['complete'] for t in tables),relationships=len(edges),by_relationship=dict(Counter(e['kind'] for e in edges))),limitations=['Compiler-bound field access: direct entities and up to 16 uniquely bound same-module mapped superclasses, basic inherited fields and explicit project enum STRING/ORDINAL mappings. Standalone compiler-bound transient methods do not introduce property access. Concrete basic reference type arguments on mapped superclasses are accepted only when inherited persistent fields are independently basic; raw types, type substitution and conflicting shadowing remain unsupported. Duplicate names are allowed only for independently excluded fields. Other inheritance, property/mixed access, inherited associations, embedded/composite ids, secondary tables, collections and custom converters remain unsupported. Entity listener declarations are not runtime effects.','Logical table/column descriptors are entity/field scoped, not physical database identities. Explicit names are declarations; default names are candidates. Naming strategy, schema defaults, migrations, DDL and actual database state are not verified.','Only explicit owning ManyToOne/OneToOne join columns are mapped. Direct inverse OneToOne requires the exact independently mapped owning field; no inverse column or query navigation is inferred. Foreign key edges are candidates; no proof of actual constraints, cascades or runtime operations.','Only explicitly supplied column attributes, simple primary keys and explicit unique constraints are reported. Unmodeled annotations/attributes are withheld; completeness refers to supported observed fields, not whole JPA behavior.'])
    for k in ('tables','columns','associations','inverse_associations','constraints','relationships'):result[k].sort(key=lambda x:x['id'])
    for k in ('withheld_entities','withheld_fields','excluded_fields'):result[k].sort(key=lambda x:x['symbol_id'])
    result['digest']=digest(result);return result
