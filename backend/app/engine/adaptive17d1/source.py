"""Bounded Java syntax observations; no compiler attribution, dependencies, or user code execution."""
import base64,hashlib,json,os,shutil,subprocess,tempfile,time
from collections import defaultdict
from pathlib import Path
from app.engine.inventory import inventory
from app.engine.semantic.audit import digest
from app.engine.adaptive17c3b.java_declarations import span
from .contract import record
WORKER=Path(__file__).resolve().parents[3]/'workers/adaptive17d1/Applications.java'
MODELS=json.loads(Path(__file__).with_name('models.json').read_text())
KNOWN={q for m in MODELS['models'] for v in m['roles'].values() for q in v}
MAX_FILES=500; MAX_BYTES=12*1024**2; MAX_WALL=180; MAX_OUTPUT=16*1024**2

def decode_value(s,raw):
    if s.startswith('L:'):return {'op':'literal','value':base64.b64decode(s[2:],validate=True).decode(),'source':raw}
    if s.startswith('R:'):return {'op':'name_ref','name':base64.b64decode(s[2:],validate=True).decode(),'source':raw}
    if s.startswith('A:'):return {'op':'array','items':[decode_value(x,None) for x in s[2:].split(',')] if s[2:] else [],'source':raw}
    return {'op':'unresolved','source':raw}

def identity(name,imports,types,package):
    # Deliberate over-abstention: any in-snapshot type or type parameter with the same
    # simple name can shadow an import. No bare simple-name recognition.
    simple=name.rsplit('.',1)[-1]
    if simple in types:return {'state':'SHADOW_POSSIBLE','candidates':[],'imports':[]}
    if '.' in name:
        # Dotted names may begin with a locally declared/imported type, not a package.
        first=name.split('.',1)[0]
        if first in types or any(i['name'].rsplit('.',1)[-1]==first for i in imports if not i['name'].endswith('.*')):return {'state':'SHADOW_POSSIBLE','candidates':[],'imports':[]}
        return {'state':'QUALIFIED_SYNTAX','candidates':[name],'imports':[]}
    if any(i['kind']=='STATIC' and i['name'].rsplit('.',1)[-1]==simple for i in imports):return {'state':'AMBIGUOUS','candidates':[],'imports':imports}
    direct=[i for i in imports if i['kind']=='TYPE' and i['name'].rsplit('.',1)[-1]==simple]
    if len(direct)==1:return {'state':'EXPLICIT_IMPORT','candidates':[direct[0]['name']],'imports':direct}
    if direct:return {'state':'AMBIGUOUS','candidates':sorted({i['name'] for i in direct}),'imports':direct}
    wild=[i for i in imports if i['name'].endswith('.*')]
    matches=[i['name'][:-1]+simple for i in wild if i['kind']=='TYPE' and i['name'][:-1]+simple in KNOWN]
    if len(wild)==1 and len(matches)==1:return {'state':'SINGLE_WILDCARD_IMPORT','candidates':matches,'imports':wild}
    return {'state':'AMBIGUOUS' if matches else 'UNRESOLVED','candidates':sorted(matches),'imports':wild}

def run(root,files,hashes,timeout):
    java=shutil.which('java')
    if not java:return None,'JDK_UNAVAILABLE'
    with tempfile.TemporaryDirectory(prefix='rg17d1-') as wd,tempfile.TemporaryFile() as out:
        work=Path(wd);src=work/'source';src.mkdir();empty=work/'empty';empty.mkdir()
        for f in files:
            b=(root/f.path).read_bytes()
            if hashlib.sha256(b).hexdigest()!=hashes[f.path]:raise ValueError('stale source')
            p=src/f.path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
        try:r=subprocess.run([java,'-Xmx384m','-XX:ActiveProcessorCount=2','--class-path',str(empty),str(WORKER),str(src),str(empty)],cwd=wd,env={'PATH':os.defpath,'HOME':wd,'TMPDIR':wd,'LANG':'C.UTF-8'},stdout=out,stderr=subprocess.DEVNULL,timeout=timeout)
        except subprocess.TimeoutExpired:return None,'TIMEOUT'
        if r.returncode or out.tell()>MAX_OUTPUT:return None,'WORKER_FAILURE_OR_LIMIT'
        out.seek(0);return [[base64.b64decode(v,validate=True).decode() for v in line.split(b'\t')] for line in out.read(MAX_OUTPUT+1).splitlines()],None

def collect(root,pid,snap,rows):
    files,_=inventory(pid,rows);groups=defaultdict(list);hashes={p:h for p,_,h in rows};obs=[];coverage=[];started=time.monotonic()
    for f in files:
        if f.language=='Java':groups[f.module_id].append(f)
    # All source-set declarations in the snapshot are conservative shadow blockers.
    global_types=set(); parsed=[]; global_incomplete=False
    for index,(module,group) in enumerate(sorted(groups.items())):
        remaining=MAX_WALL-(time.monotonic()-started);error=None;raw=None
        if index>=12 or len(group)>MAX_FILES or sum(f.bytes for f in group)>MAX_BYTES or remaining<=0:error='SOURCE_OR_WALL_LIMIT'
        else:
            try:raw,error=run(root,group,hashes,min(60,remaining))
            except UnicodeError:error='SOURCE_ENCODING'
        texts={};metadata={};imports=defaultdict(list);apps={};args=defaultdict(list);errors=set();allowed={f.path:f for f in group}
        if not error:
            for r in raw:
                tag,file,*v=r
                if file not in allowed:raise ValueError('unexpected file')
                if file not in texts:texts[file]=(root/file).read_bytes().decode('utf-8')
                if tag=='FILE' and len(v)==1:metadata[file]=v[0]
                elif tag=='TYPE' and len(v)==1:global_types.add(v[0])
                elif tag=='IMPORT' and len(v)==4:imports[file].append(dict(name=v[0],kind=v[1],site=span(file,texts[file],int(v[2]),int(v[3]))))
                elif tag=='ERROR' and len(v)==2:errors.add(file)
                elif tag=='APPLICATION' and len(v)==9:
                    a,b,name,kind,owner,oa,ob,parent,shape=v;k=(file,int(a))
                    if k in apps:raise ValueError('duplicate application site')
                    apps[k]=dict(site=span(file,texts[file],int(a),int(b)),name=name,owner_kind=kind,owner_name=owner,owner_start=int(oa),owner_end=int(ob),parent_start=int(parent),shape=shape)
                elif tag=='ARG' and len(v)==5:
                    a,key,sa,sb,encoded=v;sa,sb=int(sa),int(sb);s=span(file,texts[file],sa,sb);raw_text=texts[file].encode('utf-16-le')[2*sa:2*sb].decode('utf-16-le');args[(file,int(a))].append(dict(name=key,site=s,expr=decode_value(encoded,raw_text[:2048]),source_truncated=len(raw_text)>2048))
                else:raise ValueError('invalid application protocol')
            if set(args)-set(apps):raise ValueError('argument without application')
        complete=not error and not errors and set(metadata)==set(allowed)
        if not complete:global_incomplete=True
        coverage.append(dict(module_id=module,syntax='COMPLETE' if complete else 'PARTIAL',attribution='NOT_ATTEMPTED',reason=error or ('PARSE_ERRORS_OR_MISSING_FILES' if not complete else 'SOURCE_ONLY'),files=len(group),parsed_files=len(metadata),failed_files=sorted(set(allowed)-set(metadata)|errors)))
        parsed.append((module,allowed,metadata,imports,apps,args,complete))
    provider=dict(name='javac-application-syntax',family='javac',version='17D1-v1',worker_sha256=hashlib.sha256(WORKER.read_bytes()).hexdigest(),model_sha256=digest(MODELS),config='parse-only-no-processors')
    for module,allowed,metadata,imports,apps,args,complete in parsed:
        for file,f in sorted(allowed.items()):
            obs.append(record('COMPLETENESS',provider,snap['sha256'],{'file':file},hashes[file],dict(module_id=module,capability='application_syntax',state='COMPLETE' if complete else 'PARTIAL',attribution='NOT_ATTEMPTED',framework_coverage='PARTIAL',reason='SOURCE_ONLY' if complete else 'PARSE_OR_BUDGET_LIMIT')))
        for k,a in sorted(apps.items()):
            file=k[0];p={**a,'form':'annotation','language':'Java','module_id':module,'source_set':allowed[file].source_set,'arguments':args[k],'resolution':identity(a['name'],imports[file],global_types,metadata[file]) if complete and not global_incomplete else {'state':'UNRESOLVED','candidates':[],'imports':[]},'attribution':'NOT_ATTEMPTED','syntax_complete':complete,'package':metadata[file]}
            p.pop('site');obs.append(record('APPLICATION',provider,snap['sha256'],a['site'],hashes[file],p))
    return obs,coverage
