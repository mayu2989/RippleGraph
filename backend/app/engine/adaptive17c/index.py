"""17C.1 snapshot-wide bounded declaration index; no file-count cutoff."""
import ast,hashlib,re
from ..adaptive.provider import span,key,FUN
MAX_SOURCE_BYTES=8*1024*1024
MAX_AST_NODES=250000
MAX_CALLS=10000
def source_index(root, files):
    defs={}; calls={}; texts={}; failures=[]; node_count=0
    class Visitor(ast.NodeVisitor):
        def __init__(self,f):self.file=f;self.owner=None;self.names=[]
        def visit_ClassDef(self,n):
            old=self.owner;self.owner=None;self.names.append(n.name)
            for x in n.body:self.visit(x)
            self.names.pop();self.owner=old
        def visit_FunctionDef(self,n):
            old=self.owner;self.names.append(n.name);self.owner=key(span(self.file,n))
            line=texts[self.file].splitlines()[n.lineno-1];start=len(line.encode()[:n.col_offset].decode())
            match=re.match(r'(?:async\s+)?def\s+([^\s(\[]+)',line[start:])
            if not match or match.group(1)!=n.name:raise ValueError('unsupported declaration coordinates')
            defs[self.owner]={'span':span(self.file,n),'name':n.name,'qualname':'.'.join(self.names),'name_column':start+match.start(1),'decorated':bool(n.decorator_list)}
            for x in n.body:self.visit(x)
            self.names.pop();self.owner=old
        visit_AsyncFunctionDef=visit_FunctionDef
        def visit_Lambda(self,n):pass
        def visit_Call(self,n):
            if self.owner is not None and isinstance(n.func,(ast.Name,ast.Attribute)):
                calls[key(span(self.file,n))]={'site':span(self.file,n),'callee':span(self.file,n.func),'owner':self.owner,'spelling':n.func.id if isinstance(n.func,ast.Name) else n.func.attr}
            self.generic_visit(n)
    if sum(f[1] for f in files)>MAX_SOURCE_BYTES:raise ValueError('provider source budget exceeded')
    for f,size,h in files:
        p=root/f
        if p.is_symlink() or not p.resolve().is_relative_to(root):raise ValueError('unsafe source')
        raw=p.read_bytes()
        if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=h:raise ValueError('source mismatch')
        try:
            texts[f]=raw.decode('utf-8');tree=ast.parse(texts[f],filename=f)
            node_count+=sum(1 for _ in ast.walk(tree))
            if node_count>MAX_AST_NODES:raise OverflowError('AST budget')
            Visitor(f).visit(tree)
        except (SyntaxError,UnicodeError,ValueError,RecursionError):
            failures.append(f);texts.pop(f,None)
            defs={k:v for k,v in defs.items() if k[0]!=f};calls={k:v for k,v in calls.items() if k[0]!=f}
    if len(calls)>MAX_CALLS:raise ValueError('call budget exceeded')
    return defs,calls,texts,failures

