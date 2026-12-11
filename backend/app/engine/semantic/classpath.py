"""Operator-only dependency registration. No Maven, downloads or uploaded JAR execution.
Only explicitly registered JARs, pinned to project snapshot and SHA256, are staged.
"""
from hashlib import sha256
from pathlib import Path
import json, os, re, shutil, tempfile, zipfile
from app.ingestion import importer
from ..inventory import snapshot, inventory
from ..contracts import ContractError
MAX_JARS=250  # compile scope
MAX_TEST_JARS=500
MAX_JAR=100*1024*1024
MAX_TOTAL=600*1024*1024
MAX_ENTRIES=200000
MAX_MANIFEST=1024*1024
MAX_EXPANDED=2*1024*1024*1024

class ClasspathError(ValueError): pass

def config_path(pid):
    if not re.fullmatch(r'[a-f0-9]{32}',pid): raise ClasspathError('Invalid project ID')
    return importer.ROOT.parent/'java-classpaths'/f'{pid}.json'

def digest(path):
    h=sha256(); size=0
    with path.open('rb') as f:
        while chunk:=f.read(1024*1024):
            size+=len(chunk)
            if size>MAX_JAR: raise ClasspathError('JAR size limit exceeded')
            h.update(chunk)
    return h.hexdigest(),size

def inspect_jar(path):
    with zipfile.ZipFile(path) as z:
        entries=z.infolist()
        if len(entries)>MAX_ENTRIES or sum(x.file_size for x in entries)>MAX_EXPANDED: raise ClasspathError('JAR expansion limit exceeded')
        names=[x.filename for x in entries]
        if len(names)!=len(set(names)): raise ClasspathError('Duplicate JAR entries')
        for entry in entries:
            if entry.filename.upper()=='META-INF/MANIFEST.MF':
                if entry.file_size>MAX_MANIFEST: raise ClasspathError(f'Oversize JAR manifest ({entry.file_size} bytes; limit {MAX_MANIFEST})')
                # The compiler file manager can follow manifest Class-Path entries.
                manifest=z.read(entry).replace(b'\r\n',b'\n').replace(b'\r',b'\n').replace(b'\n ',b'')
                if re.search(rb'(?im)^class-path\s*:',manifest): raise ClasspathError('JAR manifest Class-Path is unsupported; use a trusted explicit dependency bundle')
        classes=set()
        for name in names:
            if name.startswith('META-INF/versions/'):
                m=re.fullmatch(r'META-INF/versions/\d+/(.+)',name)
                if not m: continue
                name=m.group(1)
            if name.startswith('META-INF/') or not name.endswith('.class') or name.rsplit('/',1)[-1] in {'module-info.class','package-info.class'}: continue
            classes.add(name[:-6].replace('/','.'))
        return classes

def _context(pid,module_root,release):
    importer.get_report(pid)
    dest=config_path(pid); snap,rows=snapshot(importer.ROOT/pid/'source'); _,mods=inventory(pid,rows)
    mod=next((m for m in mods if m['root']==module_root and m['languages'].get('Java')),None)
    if not mod: raise ClasspathError('Unknown Java module root')
    if release is not None and (type(release)!=int or not 8<=release<=30): raise ClasspathError('Invalid Java release')
    return dest,snap,mod


def jar_limit(scope):
    if scope=='compile': return MAX_JARS
    if scope=='test': return MAX_TEST_JARS
    raise ClasspathError('Invalid classpath scope')


def _check_count(items,scope):
    limit=jar_limit(scope)
    if not 1<=len(items)<=limit:
        raise ClasspathError(f'{scope} JAR count {len(items)} outside allowed range 1..{limit}')


def _validated_jars(paths,scope='compile'):
    _check_count(paths,scope)
    jars=[]; total=0; seen=set(); classes=set()
    for p in paths:
        p=Path(p).expanduser().resolve(strict=True)
        if not p.is_file() or p.suffix.lower()!='.jar' or p in seen: raise ClasspathError('Expected distinct regular JAR files')
        if p.is_relative_to(importer.ROOT.resolve()): raise ClasspathError('Uploaded project JARs are not trusted dependency inputs')
        seen.add(p); h,size=digest(p); total+=size
        if total>MAX_TOTAL: raise ClasspathError('Classpath byte limit exceeded')
        try: names=inspect_jar(p)
        except (ClasspathError,zipfile.BadZipFile) as exc:
            raise ClasspathError(f'{p.name}: {exc}') from None
        if classes&names: raise ClasspathError(f'{p.name}: Duplicate binary class across JARs; resolve dependency conflict first')
        classes.update(names); jars.append({'path':str(p),'name':p.name,'sha256':h,'bytes':size})
    return jars,total


def _current(dest,snap):
    data={'snapshot':snap['sha256'],'modules':{}}
    if dest.exists():
        if dest.stat().st_size>512*1024:raise ClasspathError('Classpath manifest limit')
        previous=json.loads(dest.read_text())
        if previous.get('snapshot')==snap['sha256']:data=previous
    return data


def _write(dest,data):
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w',dir=dest.parent,delete=False) as f:
        tmp=Path(f.name); json.dump(data,f,indent=2)
    try:os.replace(tmp,dest)
    finally:tmp.unlink(missing_ok=True)


def register(pid,module_root,paths,release=None,scope="compile"):
    """Legacy local operator CLI; preserves individual-scope behavior."""
    if scope not in {"compile","test"}:raise ClasspathError('Invalid classpath scope')
    dest,snap,mod=_context(pid,module_root,release);jars,total=_validated_jars(paths,scope)
    data=_current(dest,snap);entry={'root':module_root,'release':release,'jars':jars}
    if scope=='compile':data['modules'][mod['id']]=entry
    else:
        main=data['modules'].get(mod['id'])
        if not main or main['release']!=release:raise ClasspathError('Register compile classpath with the same release first')
        if not {j['sha256'] for j in main['jars']} <= {j['sha256'] for j in jars}:raise ClasspathError('Test classpath must contain the registered compile dependencies')
        main['test']=entry
    _write(dest,data)
    return {'module':module_root,'snapshot':snap['sha256'],'jars':len(jars),'bytes':total,'release':release,'scope':scope}


def bundle_preview(pid,module_root,compile_paths,test_paths,release):
    """Local review of both exact scopes. No registration or executable JAR loading."""
    dest,snap,mod=_context(pid,module_root,release)
    main,main_bytes=_validated_jars(compile_paths);test,test_bytes=_validated_jars(test_paths,'test')
    if not {j['sha256'] for j in main}<={j['sha256'] for j in test}:raise ClasspathError('Test classpath must contain all compile dependencies')
    payload={'project_id':pid,'snapshot':snap['sha256'],'module_id':mod['id'],'module':module_root,'release':release,'compile':main,'test':test,'compile_bytes':main_bytes,'test_bytes':test_bytes}
    payload['review_digest']=sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return payload


def register_reviewed_bundle(pid,module_root,compile_paths,test_paths,release,review_digest):
    """Recompute the reviewed exact bundle and replace both scopes together.

    Local operator only; stop backend and other registration commands first.
    Stage still checks artifact bytes on every analysis; digest is not provenance.
    """
    payload=bundle_preview(pid,module_root,compile_paths,test_paths,release)
    if payload['review_digest']!=review_digest:raise ClasspathError('Dependency bundle changed; review again')
    dest,snap,mod=_context(pid,module_root,release)
    if snap['sha256']!=payload['snapshot'] or mod['id']!=payload['module_id']:raise ClasspathError('Source snapshot changed; review again')
    data=_current(dest,snap)
    data['modules'][mod['id']]={'root':module_root,'release':release,'jars':payload['compile'],'test':{'root':module_root,'release':release,'jars':payload['test']}}
    _write(dest,data)
    return {'status':'REGISTERED','project_id':pid,'module':module_root,'snapshot':snap['sha256'],'release':release,'compile_jars':len(payload['compile']),'test_jars':len(payload['test']),'review_digest':review_digest}

def stage(context,module_id,base,scope="compile"):
    dest=config_path(context.project_id)
    if not dest.exists(): return [],{},None,{'status':'NOT_REGISTERED','jar_count':0}
    try:
        if dest.stat().st_size>512*1024: raise ClasspathError('Classpath manifest limit')
        data=json.loads(dest.read_text())
        if data['snapshot']!=context.snapshot_sha256: raise ClasspathError('Registered classpath belongs to a different source snapshot')
        mod=data['modules'].get(module_id)
        if mod is None: return [],{},None,{'status':'NOT_REGISTERED','jar_count':0}
        effective_scope='test' if scope=='test' and 'test' in mod else 'compile'
        if effective_scope=='test':
            test=mod['test']
            if test['release']!=mod['release'] or not {j['sha256'] for j in mod['jars']} <= {j['sha256'] for j in test['jars']}: raise ClasspathError('Test classpath no longer matches compile registration')
            mod=test
        release=mod['release']; jars=mod['jars']
        if release is not None and (type(release)!=int or not 8<=release<=30): raise ClasspathError('Invalid Java release')
        _check_count(jars,effective_scope)
        directory=base/'dependencies'; directory.mkdir(); paths=[]; classes={}; total=0; public=[]
        for i,j in enumerate(jars):
            p=Path(j['path']).resolve(strict=True)
            if not p.is_file() or p.suffix.lower()!='.jar' or p.is_relative_to(importer.ROOT.resolve()): raise ClasspathError('Invalid registered JAR')
            out=directory/f'{i}.jar'; size=0; h=sha256()
            with p.open('rb') as src,out.open('xb') as dst:
                while chunk:=src.read(1024*1024):
                    size+=len(chunk); total+=len(chunk)
                    if size>MAX_JAR or total>MAX_TOTAL: raise ClasspathError('Classpath byte limit exceeded')
                    h.update(chunk); dst.write(chunk)
            if h.hexdigest()!=j['sha256'] or size!=j['bytes']: raise ClasspathError('Registered JAR changed; register again')
            record={'name':p.name,'sha256':h.hexdigest(),'bytes':size}
            names=inspect_jar(out)
            if classes.keys()&names: raise ClasspathError('Duplicate binary classes in registered JARs')
            classes.update({c:record for c in names}); paths.append(out); public.append(record)
        return paths,classes,release,{'status':'REGISTERED','jar_count':len(paths),'release':release,'jars':public,'verification':'operator_supplied_snapshot_and_sha256','scope':effective_scope}
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile,RuntimeError) as exc:
        # Never echo local paths or untrusted diagnostic text into the API.
        raise ClasspathError(str(exc) if isinstance(exc,ClasspathError) else 'Invalid or unavailable registered classpath') from None
