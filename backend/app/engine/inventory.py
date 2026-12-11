"""Snapshot and conservative manifest-root module inventory; no build execution."""
from hashlib import sha256
from pathlib import PurePosixPath
from collections import Counter
import re
from app.ingestion import importer
from app.discovery.scanner import LANGUAGES, excluded
from .contracts import SourceFile, ident, ContractError

MARKERS = {'pom.xml':'maven','build.gradle':'gradle','build.gradle.kts':'gradle','package.json':'npm','pyproject.toml':'python','requirements.txt':'python','setup.py':'python','setup.cfg':'python','go.mod':'go','cargo.toml':'cargo','composer.json':'composer','gemfile':'ruby','pubspec.yaml':'dart','cmakelists.txt':'cmake'}

def snapshot(root):
    if root.is_symlink() or not root.is_dir(): raise ContractError('Missing or unsafe source root')
    rows=[]; total=0
    for p in root.rglob('*'):
        if p.is_symlink(): raise ContractError('Unexpected symlink in imported snapshot')
        if p.is_dir(): continue
        if not p.is_file(): raise ContractError('Non-regular file in snapshot')
        rel=p.relative_to(root).as_posix()
        if excluded(PurePosixPath(rel).parts): raise ContractError('Excluded file appeared in imported snapshot')
        with p.open('rb') as f: data=f.read(importer.MAX_FILE+1)
        size=len(data); total+=size
        if size>importer.MAX_FILE or total>importer.MAX_TOTAL or len(rows)>=importer.MAX_FILES: raise ContractError('Snapshot limit exceeded')
        rows.append((rel,size,sha256(data).hexdigest()))
    rows.sort(); digest=sha256()
    for rel,_,h in rows: digest.update(rel.encode('utf-8')+b'\0'+bytes.fromhex(h))
    return {'sha256':digest.hexdigest(),'files':len(rows)},rows

def classify(path, language):
    p=PurePosixPath(path); parts=[x.lower() for x in p.parts]; name=parts[-1]; dirs=parts[:-1]
    # Maven/Gradle source roots take precedence over package names like com.example.test.
    if language=='Java':
        for i in range(len(dirs)-2):
            if dirs[i]=='src' and dirs[i+2]=='java':
                if dirs[i+1]=='main': return 'PRODUCTION','UNKNOWN'
                if dirs[i+1]=='test': return 'TEST','TEST'
    if any(x in {'test','tests','__tests__','spec','specs'} for x in dirs) or name.startswith('test_') or name.endswith(('_test.py','_test.go','.test.ts','.test.tsx','.test.js','.spec.ts','.spec.js')): return 'TEST','TEST'
    # Conventional test-runner configuration may legitimately import test helpers.
    # Match conventional runner-prefixed config basenames, not arbitrary files containing 'test' or 'config'.
    if language in {'JavaScript','TypeScript'} and re.fullmatch(r'(?:cypress|playwright|vitest|jest)(?:-[a-z0-9]+)*\.config\.(?:js|ts|cjs|mjs|cts|mts)',name): return 'TEST','TEST'
    if any(x in {'examples','example','samples','sample'} for x in dirs): return 'EXAMPLE','UNKNOWN'
    if name in MARKERS or name.endswith(('.csproj','.sln')) or name in {'package-lock.json','yarn.lock','pnpm-lock.yaml','mvnw','mvnw.cmd'} or name.startswith(('vite.config.','tsconfig.')): return 'BUILD','BUILD_CONFIGURATION'
    if name.startswith('dockerfile') or name.startswith('application.') or name in {'compose.yml','compose.yaml','docker-compose.yml','docker-compose.yaml','appsettings.json'}: return 'UNKNOWN','CONFIGURATION'
    if name.startswith(('readme','license','changelog')) or p.suffix.lower() in {'.md','.rst'}: return 'UNKNOWN','DOCUMENTATION'
    if p.suffix.lower() in {'.png','.jpg','.jpeg','.svg','.ico','.woff','.woff2'}: return 'UNKNOWN','STATIC_ASSET'
    if language: return 'PRODUCTION','UNKNOWN' # path heuristic, not business-role determination
    return 'UNKNOWN','UNKNOWN'

def inventory(project_id, rows):
    roots={'.':[]}
    for path,_,_ in rows:
        p=PurePosixPath(path); marker=MARKERS.get(p.name.lower())
        if p.suffix.lower()=='.csproj': marker='dotnet'
        if marker: roots.setdefault(p.parent.as_posix(),[]).append({'file':path,'ecosystem':marker})
    mods=[]
    for root, markers in sorted(roots.items()):
        mods.append({'id':ident('module',project_id,root),'root':root,'ecosystems':sorted({x['ecosystem'] for x in markers}),'evidence':markers,'status':'DECLARED_MANIFEST_ROOT' if markers else 'FALLBACK_ROOT','runtime_service_identity':'UNKNOWN'})
    files=[]
    for path,size,h in rows:
        p=PurePosixPath(path); language=LANGUAGES.get(p.suffix.lower()); source_set,role=classify(path,language)
        m=max((m for m in mods if m['root']=='.' or path.startswith(m['root']+'/')),key=lambda m:len(PurePosixPath(m['root']).parts))
        files.append(SourceFile(path,language,size,h,m['id'],source_set,role))
    for m in mods:
        members=[f for f in files if f.module_id==m['id']]; m['file_count']=len(members); m['languages']=dict(sorted(Counter(f.language for f in members if f.language).items()))
    return files,mods
