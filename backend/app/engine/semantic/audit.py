"""Read-only semantic integrity gate; not an accuracy or runtime reachability proof."""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import io
import json
import tokenize
from app.ingestion import importer
from ..inventory import snapshot, inventory
from ..contracts import ContractError, COVERAGE, STATUSES, OWNERSHIP

AUDIT_VERSION='2.2.7-integrity-v1'
FACTS=('symbols','references','relationships')
EDGE_KINDS={'CALL':'CALLS','CONSTRUCT':'CONSTRUCTS','IMPORT':'IMPORTS','JSX_COMPONENT':'USES_COMPONENT','TYPE_USE':'USES_TYPE','FIELD_ACCESS':'ACCESSES_FIELD','METHOD_REFERENCE':'REFERENCES_METHOD'}

def canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'))

def digest(value):return sha256(canonical(value).encode('utf-8')).hexdigest()

def edge_key(source,target,kind,evidence,method):return (source,target,kind,canonical(evidence),method)

class Coordinates:
    def __init__(self,data,language):
        encoding=tokenize.detect_encoding(io.BytesIO(data).readline)[0] if language=='Python' else 'utf-8'
        self.text=data.decode(encoding)
        # Python AST normalizes physical line endings. Java/TS offsets address original text.
        if language=='Python':self.text=self.text.replace('\r\n','\n').replace('\r','\n')
        self.lines=self.text.split('\n');self.utf16=self.text.encode('utf-16-le');self.starts=[0]
        for line in self.lines[:-1]:self.starts.append(self.starts[-1]+len(line.encode('utf-16-le'))//2+1)
        self.lengths=[len(line.encode('utf-8')) for line in self.lines]
    def position(self,offset):
        if not isinstance(offset,int) or not 0<=offset<=len(self.utf16)//2:raise ValueError('offset range')
        i=bisect_right(self.starts,offset)-1
        prefix=self.utf16[2*self.starts[i]:2*offset].decode('utf-16-le')
        return i+1,len(prefix.encode('utf-8'))+1
    def valid(self,e):
        line,col,end=e.get('line'),e.get('column'),e.get('end_line')
        return (isinstance(line,int) and 1<=line<=len(self.lines) and (col is None or isinstance(col,int) and 1<=col<=self.lengths[line-1]+1) and (end is None or isinstance(end,int) and line<=end<=len(self.lines)))

def audit(report,root):
    """Validate full facts against current imported bytes. Report bounded error examples."""
    errors=Counter();examples=[];notices=Counter();checked=Counter()
    def fail(code,item=None):
        errors[code]+=1
        if len(examples)<40:examples.append({'code':code,'fact_id':item.get('id') if item else None,'file':(item.get('evidence') or {}).get('file') if item else None})
    snap,rows=snapshot(root)
    if snap!=report['source_snapshot']:raise ContractError('Source changed before semantic audit')
    expected_files,expected_modules=inventory(report['project_id'],rows)
    from dataclasses import asdict
    files={f['path']:f for f in report['files']};modules={m['id']:m for m in report['modules']}
    if len(files)!=len(report['files']) or files!={f.path:asdict(f) for f in expected_files}:fail('file_inventory_mismatch')
    if len(modules)!=len(report['modules']) or modules!={m['id']:m for m in expected_modules}:fail('module_inventory_mismatch')
    symbols={s['id']:s for s in report['symbols']};ids=set();counts=Counter();coords={}
    expected_edges=Counter();observed_edges=Counter();spans=Counter();calls=Counter();origins=Counter();ownerships=Counter()
    for key in FACTS:
        for item in report[key]:
            if item['id'] in ids:fail('duplicate_identity',item)
            ids.add(item['id']);checked[key]+=1
            e=item['evidence'];p=e['file'];counts[(p,key)]+=1
            f=files.get(p)
            if f is None:fail('unknown_evidence_file',item);continue
            if p not in coords:
                try:
                    data=(root/p).read_bytes()
                    if sha256(data).hexdigest()!=f['sha256']:raise ContractError('Source changed during semantic audit')
                    coords[p]=Coordinates(data,f['language'])
                except (UnicodeError,SyntaxError,LookupError):coords[p]=None
            c=coords[p]
            if not c or not c.valid(e):fail('invalid_evidence_bounds',item)
            else:checked['evidence_locations']+=1
            if key!='relationships':
                if item['module_id']!=f['module_id'] or item['language']!=f['language']:fail('fact_file_scope_mismatch',item)
                if item['status'] not in STATUSES or item['ownership'] not in OWNERSHIP:fail('invalid_classification',item)
            if key=='symbols':
                origins[(item['language'],item['origin'])]+=1
                if item['source_set']!=f['source_set']:fail('source_set_mismatch',item)
                owner=item.get('owner_id')
                if owner and (owner not in symbols or owner==item['id'] or symbols[owner]['evidence']['file']!=p):fail('invalid_symbol_owner',item)
                if item['origin']=='GENERATED' and 'owner_anchor' not in e['method']:fail('generated_origin_without_anchor',item)
                continue
            if key=='relationships':
                a,b=symbols.get(item['source']),symbols.get(item['target'])
                if not a or not b or a['evidence']['file']!=p:fail('invalid_relationship_endpoints',item)
                if item['status']!='STATIC_RESOLVED':fail('unexpected_semantic_edge_status',item)
                observed_edges[edge_key(item['source'],item['target'],item['kind'],e,item['resolution_method'])]+=1
                continue
            status=item['status'];targets=item['target_ids'];caller=item.get('caller_id');lang=item['language']
            if caller and (caller not in symbols or symbols[caller]['evidence']['file']!=p):fail('invalid_reference_caller',item)
            if any(t not in symbols for t in targets):fail('missing_reference_target',item)
            if status=='STATIC_RESOLVED':
                if len(targets)!=1 or item['ownership']!='PROJECT':fail('invalid_static_binding',item)
                elif targets[0] in symbols:
                    t=symbols[targets[0]]
                    if t['module_id']!=item['module_id']:fail('unexpected_cross_module_binding',item)
                    if f['source_set']=='PRODUCTION' and t['source_set']=='TEST':fail('production_to_test_binding',item)
                    if caller:
                        kind=EDGE_KINDS.get(item['kind'])
                        if lang=='Python' and item['kind']=='CALL' and t['kind']=='class':kind='CONSTRUCTS'
                        if kind:expected_edges[edge_key(caller,t['id'],kind,e,item['resolution_method'])]+=1
                    else:notices['resolved_reference_without_caller']+=1
            elif status in {'EXTERNAL','UNRESOLVED'} and targets:fail('noninternal_reference_has_target',item)
            if status=='EXTERNAL':
                if item['ownership'] not in {'STANDARD_LIBRARY','EXTERNAL'}:fail('invalid_external_ownership',item)
                if item['ownership']=='EXTERNAL' and lang in {'Java','JavaScript','TypeScript'} and not item.get('dependency_artifact'):fail('missing_external_provenance',item)
                if not item.get('target_qualified_name'):notices['external_name_not_published']+=1
            if item['kind']!='CALL':continue
            calls[(lang,status)]+=1;ownerships[(lang,item['ownership'])]+=1
            if status=='UNRESOLVED' and not item.get('resolution_reason'):notices['unresolved_without_semantic_reason']+=1
            if not c:continue
            try:
                if item.get('start_offset_utf16') is not None:
                    a,b=item['start_offset_utf16'],item['end_offset_utf16'];start=c.position(a);end=c.position(b)
                    endline=bisect_right(c.starts,b-1) if lang=='Java' and b>0 else end[0]
                    if a>=b or start!=(e['line'],e['column']) or endline!=e['end_line']:raise ValueError('span mismatch')
                    span=(p,a,b)
                elif item.get('end_column') is not None:
                    end=item['end_column'];el=e['end_line'];start=(e['line'],e['column'])
                    if not 1<=end<=c.lengths[el-1]+1 or start>=(el,end):raise ValueError('span mismatch')
                    span=(p,*start,el,end)
                else:notices['call_without_full_span']+=1;continue
                spans[span]+=1;checked['full_call_spans']+=1
            except (ValueError,UnicodeError,IndexError,TypeError,KeyError):fail('invalid_call_span',item)
    # Detect containment cycles separately from legal recursive CALLS edges.
    done=set()
    for sid in symbols:
        chain=set();cur=sid
        while cur in symbols and cur not in done:
            if cur in chain:fail('symbol_owner_cycle',symbols[cur]);break
            chain.add(cur);cur=symbols[cur].get('owner_id')
        done.update(chain)
    for n in spans.values():
        if n>1:errors['duplicate_call_span']+=n-1
    errors.update({'missing_reference_relationship':sum((expected_edges-observed_edges).values()),'relationship_without_reference':sum((observed_edges-expected_edges).values())})
    errors=+errors
    details=report['coverage']['file_details'];by_path={d['file']:d for d in details}
    if len(by_path)!=len(details) or set(by_path)!=set(files):fail('coverage_inventory_mismatch')
    for p,d in by_path.items():
        if d['status'] not in {'parsed','not_source'}:notices['coverage_'+d['status']]+=1
        if d['status'] not in COVERAGE or d['language']!=files.get(p,{}).get('language'):fail('coverage_classification_mismatch')
        for k in FACTS:
            if d[k]!=counts[p,k]:fail('coverage_fact_count_mismatch')
            if counts[p,k] and d['status'] not in {'parsed','partial'}:fail('facts_from_failed_file')
    if report['counts']!={'files':len(files),'modules':len(modules),**{k:len(report[k]) for k in FACTS}}:fail('report_count_mismatch')
    if report['coverage']['files']!=dict(Counter(d['status'] for d in details)):fail('coverage_summary_mismatch')
    by_lang={l:dict(Counter(d['status'] for d in details if d['language']==l)) for l in {d['language'] for d in details if d['language']}}
    if report['coverage']['by_language']!=by_lang:fail('language_coverage_summary_mismatch')
    if report['coverage']['reference_statuses']!=dict(Counter(r['status'] for r in report['references'])):fail('reference_status_summary_mismatch')
    if snapshot(root)[0]!=snap:raise ContractError('Source changed during semantic audit')
    def nested(counter):return {l:{s:n for (lang,s),n in sorted(counter.items()) if lang==l} for l in sorted({k[0] for k in counter})}
    fingerprints={k:digest(sorted(report[k],key=lambda v:v['id'])) for k in FACTS}
    # Include dependency provenance, coverage and explicit profile switches; ignore presentation order only.
    profile=report.get('semantic_options',{})
    fingerprints['context']=digest({'project_id':report['project_id'],'snapshot':snap,'schema':report['schema_version'],'engine':report['engine_version'],'options':profile,'files':sorted(report['files'],key=lambda f:f['path']),'modules':sorted(report['modules'],key=lambda m:m['id']),'coverage':sorted(details,key=lambda d:d['file']),'java_classpaths':report.get('java_classpaths',{}),'typescript_dependencies':report.get('typescript_semantic',{}).get('dependencies',{}),'compiler_versions':report.get('typescript_semantic',{}).get('compiler_versions',[])})
    return {'audit_version':AUDIT_VERSION,'status':'PASS' if not errors else 'FAIL','snapshot':snap,'fingerprints':fingerprints,'fact_digest':digest(fingerprints),'checked':dict(checked),'errors':dict(errors),'error_examples':examples,'notices':dict(notices),'calls_by_language':nested(calls),'symbol_origins':nested(origins),'call_ownership':nested(ownerships),'coverage':by_lang,'unresolved_calls':sum(n for (l,s),n in calls.items() if s=='UNRESOLVED'),'limitations':['Integrity checks do not establish complete extraction, correct runtime targets or whole-project accuracy.','Full spans are audited for calls only; structural fallback may lack complete spans.','No V2 graph persistence or runtime execution; deterministic repeatability requires a second run on the same project and profile.']}
