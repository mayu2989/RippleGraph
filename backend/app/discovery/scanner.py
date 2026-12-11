"""Read-only, language-independent inventory. No application execution."""
from collections import Counter
from pathlib import Path
import json
import re
import xml.etree.ElementTree as ET

LANGUAGES = {
    '.java':'Java', '.kt':'Kotlin', '.kts':'Kotlin', '.py':'Python', '.js':'JavaScript',
    '.jsx':'JavaScript', '.mjs':'JavaScript', '.cjs':'JavaScript', '.ts':'TypeScript',
    '.tsx':'TypeScript', '.mts':'TypeScript', '.cts':'TypeScript', '.go':'Go',
    '.cs':'C#', '.rs':'Rust', '.php':'PHP', '.rb':'Ruby', '.c':'C', '.h':'C/C++ header',
    '.cpp':'C++', '.cc':'C++', '.hpp':'C++', '.swift':'Swift', '.scala':'Scala',
    '.dart':'Dart', '.lua':'Lua', '.r':'R', '.sh':'Shell', '.sql':'SQL',
    '.vue':'Vue', '.svelte':'Svelte', '.html':'HTML', '.css':'CSS', '.scss':'SCSS',
    '.ex':'Elixir', '.exs':'Elixir', '.zig':'Zig', '.fs':'F#', '.vb':'Visual Basic',
    '.clj':'Clojure', '.pl':'Perl', '.hs':'Haskell', '.sol':'Solidity'
}
SKIP_DIRS = {'.git','.svn','.hg','node_modules','.venv','venv','__pycache__','target','dist','build','bin','obj','vendor','.next','.idea','.gradle','.cache','coverage'}
SECRET_SUFFIXES = {'.pem','.key','.p12','.pfx','.jks','.keystore'}
SECRET_NAMES = {'.npmrc','.pypirc','.netrc','id_rsa','id_ed25519','credentials.json','secrets.json','secrets.yml','secrets.yaml'}
MANIFESTS = {'pom.xml','build.gradle','build.gradle.kts','package.json','package-lock.json','pnpm-lock.yaml','yarn.lock','requirements.txt','pyproject.toml','pipfile','poetry.lock','go.mod','go.sum','cargo.toml','cargo.lock','composer.json','gemfile','gemfile.lock','pubspec.yaml','makefile','cmakelists.txt'}
CONFIGS = {'dockerfile','compose.yml','compose.yaml','docker-compose.yml','docker-compose.yaml','application.yml','application.yaml','application.properties','appsettings.json','openapi.json','openapi.yaml','swagger.json','swagger.yaml','schema.prisma'}
FRAMEWORKS = {'spring-boot':'Spring Boot','spring-web':'Spring MVC','hibernate':'Hibernate','fastapi':'FastAPI','django':'Django','flask':'Flask','sqlalchemy':'SQLAlchemy','express':'Express','react':'React','next':'Next.js','@nestjs/core':'NestJS','@angular/core':'Angular','vue':'Vue','mongoose':'Mongoose','sequelize':'Sequelize','prisma':'Prisma','@prisma/client':'Prisma','typeorm':'TypeORM','drizzle-orm':'Drizzle','gin-gonic/gin':'Gin','gofiber/fiber':'Fiber','gorm.io/gorm':'GORM','microsoft.aspnetcore':'ASP.NET Core','microsoft.entityframeworkcore':'Entity Framework Core','laravel/framework':'Laravel','symfony/':'Symfony','rails':'Ruby on Rails','axum':'Axum','actix-web':'Actix Web','ktor':'Ktor'}

def excluded(parts):
    if not parts: return True
    dirs = [p.lower() for p in parts[:-1]]
    name = parts[-1].lower()
    return (any(p in SKIP_DIRS for p in dirs) or name in SKIP_DIRS or name in SECRET_NAMES
            or name == '.env' or name.startswith('.env.') or Path(name).suffix in SECRET_SUFFIXES)

def read_text(path):
    if path.stat().st_size > 2_000_000: return ''
    return path.read_text(encoding='utf-8', errors='replace')

def dependencies(path):
    """Declared dependencies only, deliberately not a resolver."""
    name = path.name.lower(); text = read_text(path); out = []
    if name == 'package.json':
        data = json.loads(text)
        for kind in ('dependencies','devDependencies','peerDependencies','optionalDependencies'):
            values = data.get(kind,{})
            if isinstance(values,dict): out += [(str(k),str(v),kind) for k,v in values.items()]
    elif name == 'pom.xml' or name.endswith('.csproj'):
        root = ET.fromstring(text)
        if name == 'pom.xml':
            for dep in root.findall('./{*}dependencies/{*}dependency'):
                group = dep.findtext('{*}groupId',''); artifact = dep.findtext('{*}artifactId','')
                if artifact: out.append((f'{group}:{artifact}',dep.findtext('{*}version','managed/unspecified'),dep.findtext('{*}scope','compile')))
            parent = root.find('./{*}parent')
            if parent is not None:
                out.append((parent.findtext('{*}groupId','')+':'+parent.findtext('{*}artifactId',''),parent.findtext('{*}version',''),'parent'))
        else:
            for dep in root.findall('.//{*}PackageReference'):
                key=dep.get('Include') or dep.get('Update')
                if key: out.append((key,dep.get('Version') or dep.findtext('{*}Version','unspecified'),'package'))
            if 'microsoft.net.sdk.web' in root.get('Sdk','').lower(): out.append(('Microsoft.AspNetCore','SDK','framework'))
    elif name.startswith('requirements') and name.endswith('.txt'):
        for line in text.splitlines():
            line=line.strip()
            m=re.match(r'^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$',line)
            if m and not line.startswith(('#','-')) and not m[2].lstrip().startswith(('@','://')): out.append((m[1],m[2].split('#',1)[0].strip() or 'unspecified','requirement'))
    elif name in {'pyproject.toml','cargo.toml'}:
        import tomllib
        data=tomllib.loads(text)
        if name=='pyproject.toml':
            for line in data.get('project',{}).get('dependencies',[]):
                m=re.match(r'^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$',line)
                if m: out.append((m[1],m[2] or 'unspecified','requirement'))
            values=data.get('tool',{}).get('poetry',{}).get('dependencies',{})
        else: values=data.get('dependencies',{})
        if isinstance(values,dict): out += [(str(k),str(v.get('version','unspecified') if isinstance(v,dict) else v),'dependency') for k,v in values.items()]
    elif name=='go.mod':
        block=False
        for line in text.splitlines():
            line=line.split('//',1)[0].strip()
            if line=='require (': block=True; continue
            if line==')': block=False; continue
            if line.startswith('require '): line=line[8:]
            elif not block: continue
            bits=line.split()
            if len(bits)==2: out.append((bits[0],bits[1],'require'))
    elif name=='composer.json':
        data=json.loads(text)
        for kind in ('require','require-dev'):
            out += [(str(k),str(v),kind) for k,v in data.get(kind,{}).items()]
    return out

def framework_for(dep):
    key=dep.lower().split(':')[-1]
    for pattern, framework in FRAMEWORKS.items():
        if key == pattern or (pattern in {'spring-boot','spring-web','hibernate','microsoft.aspnetcore','microsoft.entityframeworkcore','symfony/','ktor'} and pattern in key) or (pattern in {'gin-gonic/gin','gofiber/fiber','gorm.io/gorm'} and pattern in key):
            yield framework

def scan(root: Path):
    languages=Counter(); files=[]; manifests=[]; configs=[]; deps=[]; frameworks={}; warnings=[]
    for p in sorted(root.rglob('*')):
        if not p.is_file() or p.is_symlink(): continue
        rel=p.relative_to(root); name=p.name.lower()
        if excluded(rel.parts): continue
        lang=LANGUAGES.get(p.suffix.lower()); size=p.stat().st_size
        files.append({'path':rel.as_posix(),'language':lang,'bytes':size})
        if lang: languages[lang]+=1
        if name in CONFIGS or name.startswith('dockerfile.'): configs.append(rel.as_posix())
        if name in MANIFESTS or name.endswith('.csproj') or (name.startswith('requirements') and name.endswith('.txt')):
            manifests.append(rel.as_posix())
            try:
                for dep, version, kind in dependencies(p):
                    # Do not echo URLs or tokens embedded in dependency specifications.
                    version = '[non-version reference redacted]' if any(x in version for x in ('://','@','git+','file:')) else version
                    deps.append({'name':dep,'version':version,'kind':kind,'source':rel.as_posix()})
                    for f in framework_for(dep): frameworks.setdefault(f,set()).add(rel.as_posix())
            except (ValueError, TypeError, AttributeError, OSError, ET.ParseError) as exc:
                warnings.append(f'Could not parse {rel.as_posix()}: {type(exc).__name__}')
    return {'file_count':len(files),'languages':[{'name':k,'files':v} for k,v in languages.most_common()],
            'frameworks':[{'name':k,'evidence':sorted(v),'status':'declared_dependency'} for k,v in sorted(frameworks.items())],
            'manifests':manifests,'configuration_files':configs,'declared_dependencies':deps,'files':files,
            'warnings':warnings,'analysis_level':'discovery_only'}
