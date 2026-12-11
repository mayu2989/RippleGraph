"""Conservative, local static architecture discovery. No project code is executed."""
import ast
import json
import re
from pathlib import Path
from collections import Counter, defaultdict
from urllib.parse import urlsplit
from app.ingestion import importer
from app.analyzers.source_analysis import analyze_project

MAX_BYTES = 500_000
MAX_FILES = 1500
MAX_FACTS = 30000
HTTP = {'GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'}
IDENT = r'[A-Za-z_][\w$]*'
# Preserve strings and line positions while masking comments. This is a lexical
# subset, not a complete Java/JS/SQL parser (template strings are opaque).
LEX = re.compile(r'//[^\n]*|--[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|\'\'|[^\'\\])*\'|`(?:\\.|[^`\\])*`', re.M)

def mask_comments(text, sql=False):
    def sub(m):
        s=m.group()
        if s.startswith(('/*','--' if sql else '//')):
            return ''.join('\n' if c=='\n' else ' ' for c in s)
        return s
    return LEX.sub(sub,text)

def mask_strings(text):
    return LEX.sub(lambda m: ''.join('\n' if c=='\n' else ' ' for c in m.group()), text)

def literal(n):
    return n.value if isinstance(n,ast.Constant) and isinstance(n.value,str) else None

def dotted(n):
    if isinstance(n,ast.Name): return n.id
    if isinstance(n,ast.Attribute): return (dotted(n.value) or '')+'.'+n.attr
    return ''

def arg(n,key,position=None):
    return next((k.value for k in n.keywords if k.arg==key), n.args[position] if position is not None and len(n.args)>position else None)

def safe_path(value):
    # Never export query strings, fragments, credentials, or external URL hosts.
    if not isinstance(value,str) or len(value)>500 or any(c.isspace() for c in value): return None
    try: p=urlsplit(value)
    except ValueError: return None
    if p.scheme and p.scheme not in {'http','https'}: return None
    path=p.path
    if not path.startswith('/') or path.startswith('//') or not re.fullmatch(r'/[\w/{}:.$~%+*\-]*',path): return None
    return path

def join_path(a,b): return (a.rstrip('/')+'/'+b.lstrip('/')) if a else (b or '/')

def route_key(path):
    return re.sub(r'\{[^/{}]+\}|(?<=/):[\w]+','{}',path).rstrip('/') or '/'

def name_ok(x): return isinstance(x,str) and bool(re.fullmatch(r'[\w.$-]{1,160}',x))

class Collector:
    def __init__(self, source):
        self.source=source; self.nodes={}; self.edges=[]; self.warnings=[]; self.file=''; self.seq=0
        self.symbols=defaultdict(list)
        for s in source['symbols']: self.symbols[s['file']].append(s)
    def node(self,kind,name,line,**props):
        if len(self.nodes)>=MAX_FACTS: raise ValueError('architecture fact limit reached')
        self.seq+=1; ident=f'{self.file}:{line}:{kind}:{self.seq}'
        self.nodes[ident]={'id':ident,'kind':kind,'name':name,'evidence':{'file':self.file,'line':line},**props}
        return ident
    def edge(self,a,b,kind,line,status='DECLARED'):
        if a and b: self.edges.append({'source':a,'target':b,'relationship':kind,'status':status,'evidence':{'file':self.file,'line':line}})
    def symbol(self,name,line,kind=None):
        matches=[s for s in self.symbols[self.file] if s['name']==name and (not kind or s['kind']==kind) and s['line']<=line<=s['end_line']]
        return matches[0]['id'] if len(matches)==1 else None
    def endpoint(self,method,path,line,framework,handler=None,scope='declared',prefix_unknown=False):
        path=safe_path(path)
        if not path or method not in HTTP: return
        n=self.node('endpoint',f'{method} {path}',line,method=method,path=path,framework=framework,handler=handler,path_scope=scope,prefix_unknown=prefix_unknown,status='DECLARED_PATTERN')
        if handler: self.edge(n,handler,'HANDLED_BY',line,'CANDIDATE')
        return n
    def request(self,method,url,line,caller=None):
        path=safe_path(url)
        if not path or method not in HTTP: return
        parsed=urlsplit(url)
        n=self.node('http_request',f'{method} {path}',line,method=method,path=path,absolute=bool(parsed.netloc or parsed.scheme),status='DECLARED_PATTERN')
        if caller: self.edge(caller,n,'MAKES_REQUEST',line,'CANDIDATE')
    def caller(self,line):
        syms=[s for s in self.symbols[self.file] if s['kind'] in {'method','function','constructor'} and s['line']<=line<=s['end_line']]
        syms.sort(key=lambda s:s['end_line']-s['line'])
        return syms[0]['id'] if syms and (len(syms)==1 or syms[0]['end_line']-syms[0]['line']<syms[1]['end_line']-syms[1]['line']) else None
    def model(self,name,line,framework,table=None,storage='relational'):
        n=self.node('model',name,line,framework=framework,storage=storage,table=table,status='DECLARED_PATTERN')
        s=self.symbol(name,line,'class')
        if s: self.edge(s,n,'DEFINES_MODEL',line)
        return n
    def column(self,parent,name,typ,line,**props):
        if name_ok(name):
            n=self.node('field',name,line,data_type=typ[:100] if typ else None,model_id=parent,**props); self.edge(parent,n,'HAS_FIELD',line)
    def finish(self):
        # A path match is not proof of routing. Do not match absolute external URLs.
        endpoints=defaultdict(list)
        for n in self.nodes.values():
            if n['kind']=='endpoint': endpoints[(n['method'],route_key(n['path']))].append(n)
        for n in list(self.nodes.values()):
            if n['kind']!='http_request': continue
            matches=[] if n['absolute'] else endpoints[(n['method'],route_key(n['path']))]
            n['candidate_endpoints']=[x['id'] for x in matches]
            n['resolution_status']='EXTERNAL_OR_UNRESOLVED' if n['absolute'] else 'CANDIDATE' if len(matches)==1 and not matches[0]['prefix_unknown'] else 'AMBIGUOUS_OR_PREFIX_UNKNOWN' if matches else 'UNRESOLVED'
            if n['resolution_status']=='CANDIDATE':
                self.file=n['evidence']['file']; self.edge(n['id'],matches[0]['id'],'POTENTIALLY_CALLS_API',n['evidence']['line'],'CANDIDATE')
        tables=defaultdict(list)
        for n in self.nodes.values():
            if n['kind']=='table': tables[n['name'].casefold()].append(n)
        models=defaultdict(list)
        for n in self.nodes.values():
            if n['kind']=='model': models[(n['framework'],n['name'])].append(n)
        for n in list(self.nodes.values()):
            if n['kind']=='field':
                self.file=n['evidence']['file']; line=n['evidence']['line']; parent=self.nodes[n['model_id']]
                if n.get('references') and '.' in n['references']:
                    target=n['references'].rsplit('.',1)[0]
                    candidates=tables[target.casefold()]
                    if len(candidates)==1: self.edge(n['id'],candidates[0]['id'],'REFERENCES_TABLE',line,'CANDIDATE')
                if n.get('association') or n.get('relation'):
                    names=re.findall(r'[A-Za-z_][\w$]*',n.get('data_type') or '')
                    candidates=[m for name in names for m in models[(parent['framework'],name)] if m['id']!=parent['id']]
                    if len(candidates)==1: self.edge(n['id'],candidates[0]['id'],'ASSOCIATED_MODEL',line,'CANDIDATE')
            if n['kind']=='model' and n.get('table') and n['storage']=='relational':
                matches=tables[n['table'].casefold()]
                if len(matches)==1:
                    self.file=n['evidence']['file']; self.edge(n['id'],matches[0]['id'],'MAPS_TO',n['evidence']['line'],'CANDIDATE')
            if n['kind']=='foreign_key':
                matches=tables[n['target_table'].casefold()]
                if len(matches)==1:
                    self.file=n['evidence']['file']; self.edge(n['id'],matches[0]['id'],'REFERENCES_TABLE',n['evidence']['line'],'CANDIDATE')
        return list(self.nodes.values()),self.edges

def python_analysis(text,c):
    tree=ast.parse(text); routers={}; aliases={}
    for n in ast.walk(tree):
        if isinstance(n,ast.ImportFrom):
            for a in n.names: aliases[a.asname or a.name]=(n.module or '')+'.'+a.name
        elif isinstance(n,ast.Import):
            for a in n.names: aliases[a.asname or a.name]=a.name
    def expanded(n):
        d=dotted(n); first,sep,rest=d.partition('.'); return aliases.get(first,first)+(sep+rest if sep else '')
    for n in tree.body:
        if isinstance(n,ast.Assign) and isinstance(n.value,ast.Call):
            typ=expanded(n.value.func)
            for t in n.targets:
                if isinstance(t,ast.Name) and typ in {'fastapi.FastAPI','fastapi.APIRouter','flask.Flask','flask.Blueprint'}:
                    prefix=literal(arg(n.value,'prefix')) or literal(arg(n.value,'url_prefix')) or ''
                    routers[t.id]=(typ,prefix)
    for n in ast.walk(tree):
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
            for d in n.decorator_list:
                if not isinstance(d,ast.Call): continue
                obj,_,method=dotted(d.func).rpartition('.')
                if obj not in routers: continue
                typ,prefix=routers[obj]; path=literal(arg(d,'path',0)) or literal(arg(d,'rule',0))
                if path is None: continue
                methods=[method.upper()]
                if method in {'route','api_route'}:
                    m=arg(d,'methods'); methods=[literal(x) for x in m.elts] if isinstance(m,(ast.List,ast.Tuple)) else ['GET'] if typ.startswith('flask.') and method=='route' and m is None else []
                for m in methods:
                    if m: c.endpoint(m.upper(),join_path(prefix,path),d.lineno,typ.split('.')[0],c.symbol(n.name,n.lineno),prefix_unknown=typ.endswith(('APIRouter','Blueprint')))
        elif isinstance(n,ast.Call):
            d=expanded(n.func); prefix,_,method=d.rpartition('.')
            if prefix in {'requests','httpx'} and method.upper() in HTTP:
                c.request(method.upper(),literal(arg(n,'url',0)),n.lineno,c.caller(n.lineno))
        elif isinstance(n,ast.ClassDef):
            table=None; columns=[]; django=any(expanded(b)=='django.db.models.Model' for b in n.bases)
            for item in n.body:
                if isinstance(item,ast.Assign):
                    targets=[t.id for t in item.targets if isinstance(t,ast.Name)]; value=item.value
                elif isinstance(item,ast.AnnAssign) and isinstance(item.target,ast.Name): targets=[item.target.id]; value=item.value
                else: continue
                if '__tablename__' in targets: table=literal(value)
                if isinstance(value,ast.Call):
                    typ=expanded(value.func)
                    if typ in {'sqlalchemy.Column','sqlalchemy.orm.mapped_column'} or (django and typ.startswith('django.db.models.') and typ.rsplit('.',1)[-1].endswith(('Field','ForeignKey','OneToOneField','ManyToManyField'))):
                        for target in targets: columns.append((target,typ.rsplit('.',1)[-1],item.lineno,value))
            if django or columns or (table and any(x.startswith('sqlalchemy.') or x=='sqlalchemy' for x in aliases.values())):
                model=c.model(n.name,n.lineno,'Django ORM' if django else 'SQLAlchemy',table if name_ok(table) else None)
                for name,typ,line,v in columns:
                    if not django and v.args:
                        first=v.args[0]; candidate=expanded(first.func if isinstance(first,ast.Call) else first)
                        if candidate and candidate.startswith('sqlalchemy.') and candidate.rsplit('.',1)[-1]!='ForeignKey': typ=candidate.rsplit('.',1)[-1]
                    pk=arg(v,'primary_key'); fk=next((literal(x.args[0]) for x in v.args if isinstance(x,ast.Call) and expanded(x.func)=='sqlalchemy.ForeignKey' and x.args),None)
                    c.column(model,name,typ,line,primary_key=isinstance(pk,ast.Constant) and pk.value is True,references=fk if name_ok(fk) else None)

# Literal-only patterns, with source positions checked against masked strings.
STR = r'([\'\"])([^\'\"\n]*?)\1'
def matches(pattern,text,flags=0):
    clean=mask_strings(text)
    for m in re.finditer(pattern,text,flags):
        if clean[m.start():m.start()+1].strip(): yield m

def line_at(text,pos): return text.count('\n',0,pos)+1

def balanced(text,start,opening='(',closing=')'):
    clean=mask_strings(text); level=0
    for i in range(start,len(clean)):
        if clean[i]==opening: level+=1
        elif clean[i]==closing:
            level-=1
            if level==0: return i
    return None

def split_top(text):
    clean=mask_strings(text); depth=0; start=0
    for i,ch in enumerate(clean):
        if ch=='(': depth+=1
        elif ch==')': depth-=1
        elif ch==',' and depth==0:
            yield start,text[start:i]; start=i+1
    yield start,text[start:]

def java_analysis(text,c):
    text=mask_comments(text); clean=mask_strings(text)
    # A class-level RequestMapping is scoped to its class body, not entire file.
    classes=[]
    pattern=r'(?P<ann>(?:@'+IDENT+r'(?:\s*\([^\n]*?\))?\s*)*)(?:(?:public|private|protected|abstract|final|static)\s+)*class\s+(?P<name>'+IDENT+r')[^{};]*\{'
    for m in re.finditer(pattern,text):
        if not clean[m.start('name'):m.end('name')].strip(): continue
        start=m.end()-1; end=balanced(text,start,'{','}')
        if end is None: continue
        ann=m['ann']; mapping=re.search(r'@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?"([^"\n]*)"',ann)
        classes.append((start,end,m['name'],mapping[1] if mapping else '', '@RequestMapping' in ann and not mapping, '@RestController' in ann or '@Controller' in ann))
        if re.search(r'@Entity\b',ann):
            tab=re.search(r'@Table\s*\([^)]*\bname\s*=\s*"([\w.]+)"',ann)
            model=c.model(m['name'],line_at(text,m.start('name')),'JPA',tab[1] if tab else None)
            body=text[start+1:end]
            field=r'(?P<ann>(?:@'+IDENT+r'(?:\s*\([^\n]*?\))?\s*)*)(?:private|protected|public)\s+(?P<typ>[\w.<>?, ]+?)\s+(?P<name>'+IDENT+r')\s*;'
            for f in matches(field,body):
                if mask_strings(body[:f.start()]).count('{')!=mask_strings(body[:f.start()]).count('}'): continue
                col=re.search(r'@(?:Column|JoinColumn)\s*\([^)]*\bname\s*=\s*"([\w.]+)"',f['ann'])
                c.column(model,f['name'],f['typ'],line_at(text,start+1+f.start('name')),column_name=col[1] if col else None,primary_key=bool(re.search(r'@Id\b',f['ann'])),association=next((k for k in ['OneToOne','OneToMany','ManyToOne','ManyToMany'] if '@'+k in f['ann']),None))
    for m in matches(r'@(?P<method>Get|Post|Put|Patch|Delete)Mapping\s*(?:\(\s*(?:(?:value|path)\s*=\s*)?"(?P<path>[^"\n]*)"\s*\)|\(\s*\))?',text):
        enclosing=[x for x in classes if x[0]<m.start()<x[1] and x[5]]
        if not enclosing: continue
        start,end,_,prefix,unknown,_=min(enclosing,key=lambda x:x[1]-x[0])
        # Avoid treating an unsupported annotation argument as an empty route.
        if m['path'] is None and text[m.end():].lstrip().startswith('('): continue
        line=line_at(text,m.start()); handler=None
        candidates=[s for s in c.symbols[c.file] if s['kind']=='method' and line<=s['line']<=line+8 and s['line']<=line_at(text,end)]
        if candidates: handler=min(candidates,key=lambda s:s['line'])['id']
        c.endpoint(m['method'].upper(),join_path(prefix,m['path'] or '/'),line,'Spring MVC',handler,prefix_unknown=unknown)
    # Only recognize explicit RestTemplate-like calls as candidates, not arbitrary .get().
    for m in matches(r'\b(?:restTemplate|restClient)\s*\.\s*(getForObject|getForEntity|postForObject|postForEntity|put|delete)\s*\(\s*"([^"\n]+)"',text):
        verb='GET' if m[1].startswith('get') else 'POST' if m[1].startswith('post') else m[1].upper()
        ln=line_at(text,m.start()); c.request(verb,m[2],ln,c.caller(ln))

def js_analysis(text,c):
    text=mask_comments(text)
    # Express instances derived from explicit express import/require and assignment.
    express=bool(re.search(r'\b(?:from\s*[\'\"]express[\'\"]|require\s*\(\s*[\'\"]express[\'\"]\s*\))',text))
    routers={m[1]:bool(m[2]) for m in matches(r'\b(?:const|let|var)\s+('+IDENT+r')\s*=\s*express\s*(\.\s*Router)?\s*\(',text)} if express else {}
    for m in matches(r'\b('+IDENT+r')\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*([\'\"])([^\'\"\n]*)\3\s*,\s*('+IDENT+r')?',text):
        if m[1] not in routers: continue
        line=line_at(text,m.start()); candidates=[s for s in c.symbols[c.file] if s['name']==m[5] and s['kind']=='function']
        c.endpoint(m[2].upper(),m[4],line,'Express',candidates[0]['id'] if len(candidates)==1 else None,prefix_unknown=routers[m[1]])
    # Fetch defaults to GET, but dynamic options are not assumed to be GET.
    for m in matches(r'(?<![\w.])fetch\s*\(\s*([\'\"])([^\'\"\n]*)\1\s*(?P<tail>[,)])',text):
        verb='GET'
        if m['tail']==',':
            opt=re.match(r'\s*\{([^{}]*)\}\s*\)',text[m.end():],re.S)
            if not opt: continue
            method=re.search(r'\bmethod\s*:\s*[\'\"]([A-Za-z]+)[\'\"]',opt[1]); verb=method[1].upper() if method else 'GET' if not re.search(r'\bmethod\b|\.\.\.',opt[1]) else ''
        line=line_at(text,m.start()); c.request(verb,m[2],line,c.caller(line))
    for m in matches(r'\baxios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*([\'\"])([^\'\"\n]*)\2',text):
        line=line_at(text,m.start()); c.request(m[1].upper(),m[3],line,c.caller(line))
    # Common NestJS controller/decorator subset. Prefix per class.
    if re.search(r'from\s*[\'\"]@nestjs/common[\'\"]',text):
        for m in matches(r'@Controller\s*\(\s*(?:[\'\"]([^\'\"\n]*)[\'\"])?\s*\)\s*(?:export\s+)?class\s+'+IDENT+r'[^{}]*\{',text):
            end=balanced(text,m.end()-1,'{','}')
            if end is None: continue
            body=text[m.end():end]; prefix='/'+(m[1] or '').strip('/')
            for route in matches(r'@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:[\'\"]([^\'\"\n]*)[\'\"])?\s*\)',body):
                ln=line_at(text,m.end()+route.start()); c.endpoint(route[1].upper(),join_path(prefix,route[2] or ''),ln,'NestJS',prefix_unknown=True)
    # Mongoose explicit model(name, schema); no inferred collection naming.
    schemas={}
    for m in matches(r'\b(?:const|let|var)\s+('+IDENT+r')\s*=\s*new\s+(?:mongoose\.)?Schema\s*\(\s*\{',text):
        end=balanced(text,m.end()-1,'{','}')
        if end is not None: schemas[m[1]]=(m.end(),end)
    for m in matches(r'\bmongoose\.model\s*\(\s*[\'\"]([\w]+)[\'\"]\s*,\s*('+IDENT+r')\s*[,)]',text):
        model=c.model(m[1],line_at(text,m.start()),'Mongoose',storage='document')
        if m[2] in schemas:
            start,end=schemas[m[2]]; body=text[start:end]
            # Top-level field declarations only; nested fields remain unsupported.
            for f in re.finditer(r'(?m)^\s*('+IDENT+r')\s*:\s*(?:\{\s*type\s*:\s*)?('+IDENT+r')',body):
                if mask_strings(body[:f.start()]).count('{')==mask_strings(body[:f.start()]).count('}'):
                    c.column(model,f[1],f[2],line_at(text,start+f.start(1)))

def sql_analysis(text,c):
    text=mask_comments(text,sql=True)
    ident=r'(?:"[\w-]+"|`[\w-]+`|[A-Za-z_][\w$]*)(?:\.(?:"[\w-]+"|`[\w-]+`|[A-Za-z_][\w$]*))?'
    def unquote(v): return '.'.join(x.strip('"`') for x in v.split('.'))
    def foreign(table,cols,target,target_cols,line):
        n=c.node('foreign_key',f'{cols} -> {target}',line,columns=cols,target_table=target,target_columns=target_cols); c.edge(table,n,'HAS_FOREIGN_KEY',line)
    for m in matches(r'\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?('+ident+r')\s*\(',text,re.I):
        end=balanced(text,m.end()-1)
        if end is None: continue
        table=c.node('table',unquote(m[1]),line_at(text,m.start()),status='DECLARED_DDL')
        body=text[m.end():end]
        for offset,item in split_top(body):
            raw=item.strip(); line=line_at(text,m.end()+offset+len(item)-len(item.lstrip()))
            raw=re.sub(r'^CONSTRAINT\s+'+ident+r'\s+','',raw,flags=re.I)
            fk=re.match(r'^FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+('+ident+r')\s*\(([^)]+)\)',raw,re.I)
            if fk:
                foreign(table,[unquote(x.strip()) for x in fk[1].split(',')],unquote(fk[2]),[unquote(x.strip()) for x in fk[3].split(',')],line); continue
            key=re.match(r'^(PRIMARY\s+KEY|UNIQUE)\s*\(([^)]+)\)',raw,re.I)
            if key:
                n=c.node('constraint',key[1].upper(),line,columns=[unquote(x.strip()) for x in key[2].split(',')]); c.edge(table,n,'HAS_CONSTRAINT',line); continue
            if re.match(r'^(CHECK|EXCLUDE|KEY|INDEX|FOREIGN|PRIMARY|UNIQUE|CONSTRAINT)\b',raw,re.I): continue
            col=re.match(r'^('+ident+r')\s+([\w]+(?:\s+(?:PRECISION|VARYING))?(?:\s*\([^)]*\))?)(.*)$',raw,re.I|re.S)
            if not col: continue
            name=unquote(col[1]); tail=mask_strings(col[3]); typ=col[2]
            n=c.node('column',name,line,data_type=typ[:100],primary_key=bool(re.search(r'\bPRIMARY\s+KEY\b',tail,re.I)),not_null=bool(re.search(r'\bNOT\s+NULL\b',tail,re.I)),unique=bool(re.search(r'\bUNIQUE\b',tail,re.I))); c.edge(table,n,'HAS_COLUMN',line)
            ref=re.search(r'\bREFERENCES\s+('+ident+r')\s*\(([^)]+)\)',col[3],re.I)
            if ref: foreign(table,[name],unquote(ref[1]),[unquote(x.strip()) for x in ref[2].split(',')],line)
    if re.search(r'\b(?:ALTER|DROP)\s+TABLE\b',mask_strings(text),re.I): c.warnings.append({'file':c.file,'warning':'ALTER/DROP statements are not replayed; schema is CREATE TABLE inventory only.'})

def prisma_analysis(text,c):
    text=mask_comments(text)
    for m in matches(r'\bmodel\s+('+IDENT+r')\s*\{',text):
        end=balanced(text,m.end()-1,'{','}')
        if end is None: continue
        body=text[m.end():end]; table=re.search(r'@@map\s*\(\s*"([\w.]+)"\s*\)',body)
        model=c.model(m[1],line_at(text,m.start()),'Prisma',table[1] if table else None)
        for f in re.finditer(r'(?m)^\s*('+IDENT+r')\s+([\w]+(?:\[\]|\?)?)([^\n]*)',body):
            c.column(model,f[1],f[2],line_at(text,m.end()+f.start(1)),primary_key=bool(re.search(r'(?<!@)@id\b',f[3])),relation=bool(re.search(r'@relation\b',f[3])))

def load_yaml(text):
    import yaml
    # Reject aliases to bound expansion and cycles. No custom tags or execution.
    if any(isinstance(t,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken)) for t in yaml.scan(text)):
        raise ValueError('YAML anchors/aliases unsupported')
    return yaml.safe_load(text)

def compose_analysis(text,c):
    doc=load_yaml(text)
    if not isinstance(doc,dict) or not isinstance(doc.get('services'),dict): return
    services=doc['services']; ids={}
    for name,config in services.items():
        if not name_ok(name) or not isinstance(config,dict): continue
        ids[name]=c.node('infrastructure',name,None,component_type='compose_service',status='DECLARED_CONFIG')
    for name,n in ids.items():
        deps=services[name].get('depends_on',[])
        if isinstance(deps,(dict,list)):
            for d in deps:
                if isinstance(d,str) and d in ids: c.edge(n,ids[d],'STARTUP_DEPENDS_ON',None)

def openapi_analysis(text,c):
    doc=json.loads(text) if c.file.lower().endswith('.json') else load_yaml(text)
    if not isinstance(doc,dict) or not ('openapi' in doc or 'swagger' in doc) or not isinstance(doc.get('paths'),dict): return
    for path,operations in doc['paths'].items():
        if isinstance(operations,dict):
            for method in operations:
                if isinstance(method,str) and method.upper() in HTTP: c.endpoint(method.upper(),path,None,'OpenAPI',prefix_unknown=True)

def analyze_architecture(project_id):
    discovery=importer.get_report(project_id); source=analyze_project(project_id)
    root=(importer.ROOT/project_id/'source').resolve(); c=Collector(source); files=[]
    for item in discovery['files']:
        path=item['path']; lang=item.get('language'); name=Path(path).name.lower(); file=root/path
        analyzer={'Python':python_analysis,'Java':java_analysis,'JavaScript':js_analysis,'TypeScript':js_analysis,'SQL':sql_analysis}.get(lang)
        if name=='schema.prisma': analyzer=prisma_analysis
        elif name in {'compose.yaml','compose.yml','docker-compose.yaml','docker-compose.yml'}: analyzer=compose_analysis
        elif name in {'openapi.json','openapi.yaml','openapi.yml','swagger.json','swagger.yaml','swagger.yml'}: analyzer=openapi_analysis
        if not analyzer: continue
        c.file=path
        if len(files)>=MAX_FILES or item['bytes']>MAX_BYTES or file.is_symlink() or not file.resolve().is_relative_to(root):
            files.append({'file':path,'status':'skipped_limit_or_path'}); continue
        before=len(c.nodes)
        try:
            data=file.read_bytes()
            if len(data)>MAX_BYTES: raise ValueError('File size limit')
            analyzer(data.decode('utf-8'),c); status='scanned'
        except Exception as exc:
            status='partial_or_error'; c.warnings.append({'file':path,'warning':type(exc).__name__})
        files.append({'file':path,'status':status,'facts':len(c.nodes)-before})
    nodes,edges=c.finish()
    return {'project_id':project_id,'project_name':discovery.get('project_name'),'analysis_level':'static_architecture_candidates','coverage':dict(Counter(f['status'] for f in files)), 'source_coverage':source['coverage'],'counts':dict(Counter(n['kind'] for n in nodes))|{'architecture_relationships':len(edges),'source_symbols':len(source['symbols']),'source_relationships':len(source['relationships'])},'files':files,'nodes':nodes,'relationships':edges,'source_analysis':source,'warnings':c.warnings,'limitations':['Static extraction only; no verified execution or failure behavior. Java/JS/SQL adapters support limited literal syntax; not full semantic parsers.','Framework prefixes, dynamic routes, service host matching, full ORM mapping, schema migration replay and database metadata are not resolved. Relative HTTP method/path matches are candidates only.','Go/C# and other languages retain Phase 2 structural coverage; no Phase 3 framework adapters for them. Relate persistence is the next phase.']}
