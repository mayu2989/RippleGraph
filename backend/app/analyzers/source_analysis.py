"""Static source inventory and conservative reference discovery. Never executes source."""
import ast
import importlib
import re
from pathlib import Path, PurePosixPath
from collections import defaultdict, Counter
from app.ingestion import importer

GRAMMARS = {
    'Java': ('tree_sitter_java', 'language'),
    'JavaScript': ('tree_sitter_javascript', 'language'),
    'TypeScript': ('tree_sitter_typescript', 'language_typescript'),
    'Go': ('tree_sitter_go', 'language'),
    'C#': ('tree_sitter_c_sharp', 'language'),
    'Rust': ('tree_sitter_rust', 'language'),
    'Ruby': ('tree_sitter_ruby', 'language'),
    'PHP': ('tree_sitter_php', 'language_php'),
    'C': ('tree_sitter_c', 'language'),
    'C++': ('tree_sitter_cpp', 'language'),
}
DECLARATIONS = {
    'class_declaration':'class', 'interface_declaration':'interface',
    'enum_declaration':'enum', 'record_declaration':'class', 'struct_declaration':'struct',
    'function_declaration':'function', 'function_definition':'function', 'function_item':'function',
    'method_declaration':'method', 'constructor_declaration':'constructor', 'method_definition':'method',
    'abstract_method_signature':'method', 'method_signature':'method', 'struct_item':'struct',
    'trait_item':'interface', 'enum_item':'enum', 'class':'class', 'method':'method',
    'singleton_method':'method', 'type_alias_declaration':'type', 'type_spec':'type',
    'local_function_statement':'function', 'interface_type':'interface',
}
CALL_TYPES = {'call_expression','method_invocation','invocation_expression','function_call_expression','member_call_expression','scoped_call_expression','call','method_call'}
IMPORT_TYPES = {'import_declaration','import_statement','using_directive','use_declaration','import_spec','namespace_use_declaration'}
MAX_PARSE_BYTES = 2_000_000
MAX_SOURCE_FILES = 1500
MAX_FACTS = 100_000

class FactLimit(Exception): pass

class Facts:
    def __init__(self):
        self.symbols=[]; self.imports=[]; self.calls=[]; self.fields=[]
    def add(self, group, **row):
        if sum(map(len,(self.symbols,self.imports,self.calls,self.fields))) >= MAX_FACTS:
            raise FactLimit('Fact limit reached')
        getattr(self,group).append(row)
    def symbol(self,path,name,kind,line,end,owner=None):
        ident=f'{path}:{line}:{kind}:{name}'
        self.add('symbols',id=ident,file=path,name=name,kind=kind,line=line,end_line=end,owner=owner)
        return ident


def python_facts(data,path,facts):
    tree=ast.parse(data,filename=path)
    class Visitor(ast.NodeVisitor):
        def __init__(self): self.owners=[]
        def owner(self): return self.owners[-1] if self.owners else None
        def decl(self,n,kind):
            ident=facts.symbol(path,n.name,kind,n.lineno,n.end_lineno,self.owner())
            self.owners.append(ident); self.generic_visit(n); self.owners.pop()
        def visit_ClassDef(self,n): self.decl(n,'class')
        def visit_FunctionDef(self,n):
            self.decl(n,'method' if self.owner() and ':class:' in self.owner() else 'function')
        visit_AsyncFunctionDef=visit_FunctionDef
        def visit_Import(self,n):
            for a in n.names: facts.add('imports',file=path,line=n.lineno,module=a.name,alias=a.asname,kind='import')
        def visit_ImportFrom(self,n):
            for a in n.names: facts.add('imports',file=path,line=n.lineno,module='.'*n.level+(n.module or ''),name=a.name,alias=a.asname,kind='from')
        def visit_Call(self,n):
            # Do not include argument values or arbitrary expressions.
            def dotted(x):
                if isinstance(x,ast.Name): return x.id
                if isinstance(x,ast.Attribute):
                    base=dotted(x.value); return f'{base}.{x.attr}' if base else None
                return None
            callee=dotted(n.func)
            if callee: facts.add('calls',file=path,line=n.lineno,caller=self.owner(),callee=callee)
            self.generic_visit(n)
        def visit_AnnAssign(self,n):
            if isinstance(n.target,ast.Name) and self.owner() and ':class:' in self.owner():
                facts.add('fields',file=path,line=n.lineno,owner=self.owner(),name=n.target.id,type=ast.unparse(n.annotation)[:200])
            self.generic_visit(n)
    Visitor().visit(tree)
    return False


def tree_parser(language,suffix):
    from tree_sitter import Language, Parser
    if language in GRAMMARS:
        module,fn=GRAMMARS[language]
        if suffix=='.tsx': fn='language_tsx'
        grammar=Language(getattr(importlib.import_module(module),fn)())
    else:
        raise ImportError('No installed adapter for this language')
    return Parser(grammar)


def ts_facts(data,path,language,facts):
    root=tree_parser(language,Path(path).suffix.lower()).parse(data).root_node
    def text(n): return data[n.start_byte:n.end_byte].decode('utf-8','replace') if n else ''
    def field(n,k): return n.child_by_field_name(k)
    def clean(n):
        s=text(n)
        return s if len(s)<=240 and re.fullmatch(r'[\w.$:#<>\-]+',s) else ''
    stack=[(root,None)]
    while stack:
        node,owner=stack.pop(); t=node.type; line=node.start_point[0]+1
        kind=DECLARATIONS.get(t); name=clean(field(node,'name'))
        if t=='variable_declarator':
            value=field(node,'value')
            if value and value.type in {'arrow_function','function_expression','generator_function'}: kind='function'
        if kind and name:
            owner=facts.symbol(path,name,kind,line,node.end_point[0]+1,owner)
        if t in IMPORT_TYPES:
            module=''
            if language in {'JavaScript','TypeScript'}:
                module=text(field(node,'source')).strip('\"\'')
            elif language=='Java':
                module=text(node).removeprefix('import').strip().removeprefix('static ').rstrip(';').strip()
            elif language=='Go' and t=='import_spec': module=text(field(node,'path')).strip('\"`')
            if module and len(module)<300 and '\n' not in module:
                facts.add('imports',file=path,line=line,module=module,kind='import')
                if language in {'JavaScript','TypeScript'}:
                    clause=next((c for c in node.named_children if c.type=='import_clause'),None)
                    if clause:
                        for group in clause.named_children:
                            if group.type=='named_imports':
                                for spec in group.named_children:
                                    if spec.type=='import_specifier':
                                        imported_name=clean(field(spec,'name')); alias=clean(field(spec,'alias')) or None
                                        if imported_name: facts.add('imports',file=path,line=line,module=module,kind='from',name=imported_name,alias=alias)
        if t in CALL_TYPES:
            target=field(node,'function') or field(node,'name') or field(node,'method')
            callee=clean(target)
            if language=='Java' and callee:
                obj=field(node,'object')
                if obj:
                    prefix=clean(obj); callee=f'{prefix}.{callee}' if prefix else ''
            if callee: facts.add('calls',file=path,line=line,caller=owner,callee=callee)
        if t in {'field_declaration','public_field_definition','field_definition','property_declaration','property_signature'} and owner:
            # Java fields may declare multiple variables; keep individual names.
            candidates=[field(node,'name')]+[field(c,'name') for c in node.named_children if c.type in {'variable_declarator'}]
            typ=clean(field(node,'type')) or None
            for candidate in candidates:
                name=clean(candidate)
                if name: facts.add('fields',file=path,line=line,owner=owner,name=name,type=typ)
        stack.extend((child,owner) for child in reversed(node.named_children))
    return root.has_error


def resolve(facts, paths):
    """Candidate links only: syntax and unique matches do not establish dispatch."""
    paths=set(paths); edges=[]; by_file_name=defaultdict(list); by_id={s['id']:s for s in facts.symbols}; imported=defaultdict(list)
    for s in facts.symbols: by_file_name[(s['file'],s['name'])].append(s)
    def edge(source,target,kind,row,status):
        edges.append({'source':source,'target':target,'relationship':kind,'status':status,'evidence':{'file':row['file'],'line':row['line']}})
    for s in facts.symbols:
        edge(s['owner'] or s['file'],s['id'],'DECLARES',s,'DECLARED')
    for row in facts.imports:
        module=row['module']; file=row['file']; matches=[]
        if Path(file).suffix in {'.js','.jsx','.ts','.tsx','.mjs','.cjs','.mts','.cts'} and module.startswith('.'):
            import posixpath
            base=posixpath.normpath(posixpath.join(posixpath.dirname(file),module))
            options=[base]+[base+e for e in ('.js','.jsx','.ts','.tsx','.mjs','.cjs')]+[base+'/index'+e for e in ('.js','.jsx','.ts','.tsx')]
            matches=sorted(paths.intersection(options))
        elif file.endswith('.py'):
            if module.startswith('.'):
                level=len(module)-len(module.lstrip('.')); parent=PurePosixPath(file).parent
                for _ in range(level-1): parent=parent.parent
                base=(parent/module.lstrip('.').replace('.','/')).as_posix()
            else: base=module.replace('.','/')
            base=base.rstrip('/')
            if base=='.': base=''
            prefix=base+'/' if base else ''
            options=([base+'.py'] if base else [])+[prefix+'__init__.py']
            if row.get('name') and row['name']!='*': options.extend([prefix+row['name']+'.py',prefix+row['name']+'/__init__.py'])
            matches=sorted(paths.intersection(options))
        elif file.endswith('.java') and not module.endswith('.*'):
            suffix=module.replace('.','/')+'.java'
            matches=sorted(p for p in paths if p==suffix or p.endswith('/'+suffix))
        row['candidate_files']=matches
        row['status']='CANDIDATE' if len(matches)==1 else 'AMBIGUOUS' if matches else 'UNRESOLVED_OR_EXTERNAL'
        if len(matches)==1:
            edge(file,matches[0],'IMPORTS',row,'CANDIDATE')
            imported[file].append(row)
    for row in facts.calls:
        name=row['callee']; candidates=[]
        if re.fullmatch(r'\w+',name):
            caller=by_id.get(row['caller'],{})
            scope=caller.get('owner')
            candidates=[s for s in by_file_name[(row['file'],name)] if s['kind'] in {'function','method','constructor'} and s['owner'] in {None,row['caller'],scope}]
            for imp in imported[row['file']]:
                if imp.get('kind')=='from' and imp.get('name')!='*' and (imp.get('alias') or imp.get('name'))==name:
                    candidates.extend(s for s in by_file_name[(imp['candidate_files'][0],imp['name'])] if s['owner'] is None and s['kind'] in {'function','class'})
        elif '.' in name:
            prefix,member=name.rsplit('.',1)
            if row['file'].endswith('.java'):
                scope=by_id.get(row['caller'],{}).get('owner')
                types={f['type'] for f in facts.fields if f['owner']==scope and f['name'] in {prefix,prefix.removeprefix('this.')} and f.get('type')}
                for typ in types:
                    if not re.fullmatch(r'[A-Za-z_$][\w$]*',typ): continue
                    classes=[s for s in facts.symbols if s['name']==typ and s['kind'] in {'class','interface'} and s['file'].endswith('.java')]
                    for cls in classes:
                        candidates.extend(s for s in by_file_name[(cls['file'],member)] if s['owner']==cls['id'] and s['kind']=='method')
            for imp in imported[row['file']]:
                if imp.get('kind')=='import' and (imp.get('alias') or imp['module'])==prefix:
                    candidates.extend(s for s in by_file_name[(imp['candidate_files'][0],member)] if s['owner'] is None and s['kind'] in {'function','class'})
        candidates=list({s['id']:s for s in candidates}.values())
        row['candidate_symbols']=[s['id'] for s in candidates]
        row['status']='CANDIDATE' if len(candidates)==1 else 'AMBIGUOUS' if candidates else 'UNRESOLVED'
        if len(candidates)==1: edge(row['caller'] or row['file'],candidates[0]['id'],'CALLS',row,'CANDIDATE')
    return list({(e['source'],e['target'],e['relationship'],e['evidence']['line']):e for e in edges}.values())


def analyze_project(project_id):
    report=importer.get_report(project_id)  # validates UUID and existence
    root=(importer.ROOT/project_id/'source').resolve(); facts=Facts(); results=[]; warnings=[]; attempted=0
    for item in report['files']:
        path=item['path']; language=item.get('language'); file=root/path
        if not language: continue
        if language!='Python' and language not in GRAMMARS:
            results.append({'file':path,'language':language,'status':'unsupported'}); continue
        if attempted>=MAX_SOURCE_FILES or item['bytes']>MAX_PARSE_BYTES:
            results.append({'file':path,'language':language,'status':'limit_skipped'}); continue
        if not file.resolve().is_relative_to(root) or file.is_symlink():
            results.append({'file':path,'language':language,'status':'unsafe_path'}); continue
        attempted+=1
        try:
            data=file.read_bytes()
            if len(data)>MAX_PARSE_BYTES: raise ValueError('File too large')
            partial=python_facts(data,path,facts) if language=='Python' else ts_facts(data,path,language,facts)
            status='partial' if partial else 'parsed'
        except (ImportError,ModuleNotFoundError): status='parser_unavailable'
        except (SyntaxError,UnicodeError,ValueError,RecursionError,OSError,FactLimit,TypeError,AttributeError) as exc:
            status='parse_error'; warnings.append({'file':path,'error':type(exc).__name__})
        results.append({'file':path,'language':language,'status':status})
    edges=resolve(facts,[x['path'] for x in report['files']])
    return {'project_id':project_id,'project_name':report.get('project_name'),'coverage':dict(Counter(x['status'] for x in results)),
            'counts':{'symbols':len(facts.symbols),'imports':len(facts.imports),'calls':len(facts.calls),'fields':len(facts.fields),'relationships':len(edges)},
            'files':results,'symbols':facts.symbols,'imports':facts.imports,'calls':facts.calls,'fields':facts.fields,'relationships':edges,'warnings':warnings,
            'limitations':['Static syntax analysis only; candidate references are not verified runtime dependencies.', 'Framework routes, database models, cross-language links and Relate persistence are future phases.']}
