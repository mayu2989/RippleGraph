"""Reuse only V1 syntax extractors, never V1 heuristic resolver."""
from collections import Counter
from pathlib import Path
import re
import ast
from app.analyzers import source_analysis as v1
from .contracts import Batch, Evidence, Symbol, Reference, ident

# No raw arguments, source snippets, URL credentials, or arbitrary config values.
SAFE_SPELLING = re.compile(r'[\w.$@:/<>=*#\-]+')
def safe_spelling(value):
    return value if isinstance(value,str) and len(value)<=240 and SAFE_SPELLING.fullmatch(value) and '://' not in value and not ('@' in value and ':' in value) and not value.startswith('/') else '[redacted-or-unsupported]'

class LocalFacts(v1.Facts):
    def __init__(self,project_id,module): super().__init__(); self.project_id=project_id; self.module=module; self.seq=Counter()
    def symbol(self,path,name,kind,line,end,owner=None):
        key=(path,line,kind,name,owner); self.seq[key]+=1
        sid=ident('symbol',self.project_id,self.module,*key,self.seq[key])
        self.add('symbols',id=sid,file=path,name=name,kind=kind,line=line,end_line=end,owner=owner)
        return sid

class StructuralAdapter:
    level='L2_STRUCTURAL'
    def __init__(self, python=False):
        self.python=python; self.name='python-ast-structural' if python else 'tree-sitter-structural'; self.languages=frozenset({'Python'} if python else v1.GRAMMARS)
    def analyze_project(self,context,files,read_source):
        return {f.path:self.analyze(context.project_id,f,read_source(f)) for f in files}
    def analyze(self,project_id,file,data):
        if self.python: return python_structural(project_id,file,data)
        facts=LocalFacts(project_id,file.module_id)
        try:
            partial=v1.ts_facts(data,file.path,file.language,facts)
        except ImportError: return Batch('parser_unavailable',reason='Required grammar or parser not installed')
        except (SyntaxError,UnicodeError,ValueError,RecursionError,OSError,v1.FactLimit,TypeError,AttributeError): return Batch('parse_error',reason='Syntax extraction failed; partial facts discarded')
        if partial: return Batch('partial',reason='Syntax tree contains errors; facts discarded conservatively')
        symbols=[]
        for s in facts.symbols:
            symbols.append(Symbol(s['id'],file.module_id,file.language,s['kind'],safe_spelling(s['name']),Evidence(file.path,s['line'],end_line=s['end_line'],method=self.name),s['owner'],source_set=file.source_set))
        for i,r in enumerate(facts.fields):
            symbols.append(Symbol(ident('field',project_id,file.module_id,file.path,r['line'],i),file.module_id,file.language,'field',safe_spelling(r['name']),Evidence(file.path,r['line'],method=self.name),r.get('owner'),declared_type=safe_spelling(r['type']) if r.get('type') else None,source_set=file.source_set))
        refs=[]
        for kind, rows in [('IMPORT',facts.imports),('CALL',facts.calls)]:
            for i,r in enumerate(rows):
                spelling=r.get('callee') or r.get('module') or ''
                refs.append(Reference(ident('reference',project_id,file.module_id,file.path,kind,r['line'],i),file.module_id,file.language,kind,safe_spelling(spelling),Evidence(file.path,r['line'],method=self.name),r.get('caller')))
        return Batch('parsed',symbols,refs)


def python_structural(project_id,file,data):
    symbols=[]; refs=[]; owners=[]
    def ev(n): return Evidence(file.path,n.lineno,n.col_offset+1,getattr(n,'end_lineno',None),'python_ast')
    def sym(n,kind,name):
        e=ev(n); sid=ident('symbol',project_id,file.module_id,file.path,e.line,e.column,kind,name)
        symbols.append(Symbol(sid,file.module_id,file.language,kind,name,e,owners[-1].id if owners else None,source_set=file.source_set))
        return symbols[-1]
    def ref(n,kind,name):
        e=ev(n); refs.append(Reference(ident('reference',project_id,file.module_id,file.path,e.line,e.column,kind,len(refs)),file.module_id,file.language,kind,safe_spelling(name),e,owners[-1].id if owners else None))
    def dotted(n):
        if isinstance(n,ast.Name): return n.id
        if isinstance(n,ast.Attribute):
            base=dotted(n.value); return base+'.'+n.attr if base else None
        return None
    class Visitor(ast.NodeVisitor):
        def decl(self,n,kind):
            owners.append(sym(n,kind,n.name)); self.generic_visit(n); owners.pop()
        def visit_ClassDef(self,n): self.decl(n,'class')
        def visit_FunctionDef(self,n): self.decl(n,'method' if owners and owners[-1].kind=='class' else 'function')
        visit_AsyncFunctionDef=visit_FunctionDef
        def visit_Call(self,n):
            ref(n,'CALL',dotted(n.func) or '[dynamic]'); self.generic_visit(n)
        def visit_Import(self,n):
            for a in n.names: ref(n,'IMPORT',a.name)
        def visit_ImportFrom(self,n):
            for a in n.names: ref(n,'IMPORT','.'*n.level+(n.module or '')+':'+a.name)
        def visit_AnnAssign(self,n):
            if isinstance(n.target,ast.Name) and owners and owners[-1].kind=='class': sym(n,'field',n.target.id)
            self.generic_visit(n)
    try: Visitor().visit(ast.parse(data,filename=file.path))
    except (SyntaxError,ValueError,UnicodeError,RecursionError): return Batch('parse_error',reason='Python AST parsing failed; facts discarded')
    if len(symbols)+len(refs)>v1.MAX_FACTS: return Batch('limit_skipped',reason='Fact limit exceeded')
    return Batch('parsed',symbols,refs)
