"""Local operator registration of lockfile-matched declaration inputs, never executable packages."""
import json, os, re, tempfile
from pathlib import Path
from hashlib import sha256
from urllib.parse import urlsplit
from app.ingestion import importer
from ..inventory import snapshot, inventory
MAX=40*1024*1024
MAX_FILES=16000

def digest(b):return sha256(b).hexdigest()
def dest(pid,mid):
    if not re.fullmatch('[a-f0-9]{32}',pid) or not re.fullmatch('module:[a-f0-9]{64}',mid):raise ValueError('Invalid identity')
    return importer.ROOT.parent/'npm-types'/pid/(mid.split(':')[1]+'.json')
def lock_packages(lock):
    if lock.get('lockfileVersion') not in (2,3) or not isinstance(lock.get('packages'),dict):raise ValueError('npm lockfile v2/v3 required')
    packages={}
    for p,x in lock['packages'].items():
        if not p:continue
        if not re.fullmatch(r'node_modules/(?:@[\w.-]+/)?[\w.-]+(?:/node_modules/(?:@[\w.-]+/)?[\w.-]+)*',p) or any(a in ('.','..') for a in p.split('/')):raise ValueError('Unsupported package location')
        url=urlsplit(x.get('resolved',''))
        if x.get('link') or url.scheme!='https' or url.netloc!='registry.npmjs.org' or not x.get('integrity','').startswith(('sha512-','sha256-','sha1-')):raise ValueError('Only registry.npmjs.org integrity-pinned packages supported')
        packages[p]=x
    return packages

def register(pid,module_root,install):
    importer.get_report(pid); root=importer.ROOT/pid/'source'; snap,rows=snapshot(root);_,mods=inventory(pid,rows)
    m=next((m for m in mods if m['root']==module_root and 'npm' in m['ecosystems']),None)
    if not m:raise ValueError('Unknown npm module')
    install=Path(install).resolve(strict=True)
    if install.is_relative_to(importer.ROOT.resolve()):raise ValueError('Installation must be outside imported projects')
    source=root/module_root
    for name in ('package.json','package-lock.json'):
        if (source/name).read_bytes()!=(install/name).read_bytes():raise ValueError(f'{name} differs from imported snapshot')
    lock=lock_packages(json.loads((source/'package-lock.json').read_bytes())); files={}; packages={}; total=0; prefix='' if module_root=='.' else module_root+'/'
    for rel,entry in sorted(lock.items()):
        pkg=install/rel
        if not pkg.exists():
            if entry.get('optional'):continue
            raise ValueError('Missing locked package: '+rel)
        if pkg.resolve()!=pkg or not pkg.is_dir():raise ValueError('Symlink or non-directory package: '+rel)
        manifest=json.loads((pkg/'package.json').read_bytes()); name=rel.split('node_modules/')[-1]
        if manifest.get('name')!=name or manifest.get('version')!=entry.get('version'):raise ValueError('Package identity mismatch: '+rel)
        packages[prefix+rel]={'name':name,'version':entry['version'],'integrity':entry['integrity']}
        for directory,dirs,names in os.walk(pkg,followlinks=False):
            dirs[:]=[d for d in dirs if d!='node_modules' and not (Path(directory)/d).is_symlink()]
            for n in names:
                if n!='package.json' and not n.endswith(('.d.ts','.d.mts','.d.cts')):continue
                p=Path(directory)/n
                if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(pkg):raise ValueError('Unsafe declaration input')
                with p.open('rb') as f:b=f.read(5*1024*1024+1)
                total+=len(b)
                if len(b)>5*1024*1024 or total>MAX or len(files)>=MAX_FILES:raise ValueError('Declaration budget exceeded')
                files[prefix+p.relative_to(install).as_posix()]={'text':b.decode('utf-8-sig'),'sha256':digest(b.decode('utf-8-sig').encode())}
    payload={'snapshot':snap['sha256'],'packages':packages,'files':files}; raw=json.dumps(payload,ensure_ascii=False,separators=(',',':')).encode(); wrapper={'sha256':digest(raw),'payload':payload}
    path=dest(pid,m['id']);path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:tmp=Path(f.name);json.dump(wrapper,f,ensure_ascii=False,separators=(',',':'))
    try:os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)
    return {'module':module_root,'packages':len(packages),'declaration_inputs':len(files),'bytes':total,'sha256':wrapper['sha256']}

def load(context,mid):
    p=dest(context.project_id,mid)
    if not p.exists():return {},{}, {'status':'NOT_REGISTERED'}
    if p.stat().st_size>MAX*3:raise ValueError('Stored declaration bundle exceeds budget')
    w=json.loads(p.read_text());d=w['payload'];raw=json.dumps(d,ensure_ascii=False,separators=(',',':')).encode()
    if digest(raw)!=w['sha256'] or d['snapshot']!=context.snapshot_sha256:raise ValueError('Stale or altered declaration bundle')
    files={p:v['text'] for p,v in d['files'].items()}
    if any(digest(t.encode())!=d['files'][p]['sha256'] for p,t in files.items()):raise ValueError('Declaration hash mismatch')
    return files,d['packages'],{'status':'REGISTERED','packages':len(d['packages']),'declaration_inputs':len(files),'sha256':w['sha256']}
