"""Discover bounded Python import roots from manifest declarations and source imports.
No project execution, sys.path mutation, or arbitrary directory-name assumptions.
"""
import ast, sys, tomllib
from collections import defaultdict
from pathlib import PurePosixPath as P


def module_parts(path, root):
    rel=P(path).relative_to(P(root)); parts=list(rel.with_suffix('').parts)
    if parts and parts[-1]=='__init__': parts.pop()
    return tuple(parts) if parts and all(x.isidentifier() for x in parts) else ()


def discover(root, files, modules, texts):
    groups=defaultdict(list)
    for f in files:
        if f.path in texts and f.source_set=='PRODUCTION': groups[f.module_id].append(f)
    reports={}; aliases={}
    for m in modules:
        mid=m['id']; base=m['root']; members=groups[mid]
        if not members: continue
        candidates={base}; explicit=set(); errors=[]; imports=[]; namespaces={}
        for f in members:
            for parent in P(f.path).parents:
                if parent==P(base): break
                candidates.add(parent.as_posix())
            try: tree=ast.parse(texts[f.path])
            except (SyntaxError, ValueError, RecursionError): continue
            for n in tree.body:
                if isinstance(n,ast.Import): names=[a.name for a in n.names]
                elif isinstance(n,ast.ImportFrom) and n.level==0 and n.module: names=[n.module+'.'+a.name for a in n.names if a.name!='*']+[n.module]
                else: continue
                imports.extend((f.path,n.lineno,name) for name in names)
        manifest=root/base/'pyproject.toml'
        if manifest.is_file():
            try:
                cfg=tomllib.loads(manifest.read_text()); package_dir=cfg.get('tool',{}).get('setuptools',{}).get('package-dir',{})
                if isinstance(package_dir,dict) and '' in package_dir:
                    value=package_dir['']; p=P(value)
                    if not isinstance(value,str) or p.is_absolute() or '..' in p.parts: raise ValueError('unsafe package-dir')
                    selected=(P(base)/p).as_posix()
                    if selected not in candidates: raise ValueError('declared source root has no production files')
                    explicit.add(selected)
                if isinstance(package_dir,dict) and any(k!='' for k in package_dir): errors.append('named package-dir mappings unsupported')
            except (ValueError,TypeError,AttributeError,OSError): errors.append('unsupported pyproject package-dir')
        if len(candidates)>128: reports[mid]={'status':'ROOT_BUDGET','roots':[]}; continue
        # Build alias inventory for each root; collisions remain explicit.
        for candidate in sorted(candidates):
            index=defaultdict(set)
            for f in members:
                if not P(f.path).is_relative_to(P(candidate)): continue
                parts=module_parts(f.path,candidate)
                if parts: index['.'.join(parts)].add(f.path)
            namespaces[candidate]=index
        evidence=defaultdict(list)
        for file,line,name in imports:
            if name.split('.')[0] in sys.stdlib_module_names: continue
            # Exact module only, not a suffix/name-only declaration match.
            hits={r:next(iter(ix[name])) for r,ix in namespaces.items() if len(ix.get(name,()))==1}
            if len(set(hits.values()))==1 and len(hits)==1:
                r,target=next(iter(hits.items()))
                if r!=base and file!=target: evidence[r].append({'file':file,'line':line,'import':name,'target_file':target})
        inferred={r for r,v in evidence.items() if len({x['file'] for x in v})>=2}
        selected=explicit if explicit else inferred
        if errors or len(selected)!=1:
            reports[mid]={'status':'AMBIGUOUS_OR_UNSUPPORTED' if errors or len(selected)>1 else 'NO_ADDITIONAL_ROOT','roots':sorted(selected),'evidence':dict(evidence),'limitations':errors};continue
        selected=next(iter(selected)); ix=namespaces[selected]; canonical=namespaces[base]
        # Never introduce a root that collides with a different canonical file,
        # ambiguous module, or standard-library top-level name.
        conflicts=[]
        for name,paths in ix.items():
            alternatives=set().union(*(v.get(name,set()) for v in namespaces.values()))
            if not explicit and len(alternatives)>1: conflicts.append(name);continue
            if len(paths)!=1 or (canonical.get(name) and canonical[name]!=paths) or name.split('.')[0] in sys.stdlib_module_names: conflicts.append(name)
        if conflicts:
            reports[mid]={'status':'ROOT_COLLISION','roots':[selected],'conflicts':sorted(conflicts),'evidence':dict(evidence)};continue
        aliases[mid]={name:next(iter(paths)) for name,paths in ix.items()}
        reports[mid]={'status':'DECLARED_ROOT' if explicit else 'SOURCE_SUPPORTED_ROOT_CANDIDATE','roots':[selected],'evidence':evidence[selected],'manifest':str(P(base)/'pyproject.toml') if explicit else None,'aliases':aliases[mid]}
    return aliases,reports
