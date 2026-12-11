"""Bounded imports of untrusted source files. Never run the uploaded code."""
from pathlib import Path
from uuid import uuid4
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
import re, shutil, stat, tempfile, zipfile, json
from app.discovery.scanner import excluded, scan

ROOT = Path(__file__).resolve().parents[2] / 'data' / 'projects'
MAX_ARCHIVE=50*1024*1024
MAX_TOTAL=150*1024*1024
MAX_FILE=5*1024*1024
MAX_FILES=5000

class ImportProblem(ValueError): pass

def safe_parts(name):
    if not name or '\\' in name or '\x00' in name or name.startswith('/'):
        raise ImportProblem('Unsafe file path')
    parts=name.rstrip('/').split('/')
    if any(p in ('','.','..') or ':' in p for p in parts): raise ImportProblem('Unsafe file path')
    return tuple(parts)

def copy_limited(source, target, maximum):
    size=0
    while chunk:=source.read(65536):
        size+=len(chunk)
        if size>maximum: raise ImportProblem('Import size limit exceeded')
        target.write(chunk)
    return size

def github_repo(url):
    u=urlsplit(url.strip()); parts=u.path.strip('/').split('/')
    if u.scheme!='https' or u.netloc.lower()!='github.com' or u.query or u.fragment or len(parts)!=2:
        raise ImportProblem('Use https://github.com/owner/repository (public repositories only)')
    owner,repo=parts; repo=repo.removesuffix('.git')
    if not all(re.fullmatch(r'[A-Za-z0-9_.-]+',p) and p not in ('.','..') for p in (owner,repo)):
        raise ImportProblem('Invalid GitHub repository')
    return owner,repo

class GithubRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u=urlsplit(newurl)
        if u.scheme!='https' or u.netloc.lower() not in {'api.github.com','codeload.github.com'}:
            raise ImportProblem('Unexpected GitHub download redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def finish(name, source, populate):
    project_id=uuid4().hex; project=ROOT/project_id; dest=project/'source'
    dest.mkdir(parents=True)
    try:
        skipped=populate(dest)
        report=scan(dest)
        report.update({'project_id':project_id,'project_name':name,'import_source':source,'skipped_files':skipped})
        if not report['file_count']: raise ImportProblem('No eligible files found')
        (project/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        return report
    except Exception:
        shutil.rmtree(project,ignore_errors=True); raise

def from_zip(stream,name,source='zip'):
    def populate(dest):
        with tempfile.TemporaryFile() as tmp:
            copy_limited(stream,tmp,MAX_ARCHIVE); tmp.seek(0)
            with zipfile.ZipFile(tmp) as z:
                entries=z.infolist()
                if len(entries)>MAX_FILES*3: raise ImportProblem('Too many archive entries')
                records=[]; skipped=0; total=0; seen=set()
                for item in entries:
                    parts=safe_parts(item.filename)
                    if item.is_dir(): continue
                    if stat.S_ISLNK(item.external_attr>>16) or excluded(parts) or item.file_size>MAX_FILE:
                        skipped+=1; continue
                    records.append((item,parts)); total+=item.file_size
                    if total>MAX_TOTAL or len(records)>MAX_FILES: raise ImportProblem('Archive expansion limit exceeded')
                # Strip one common wrapper directory (GitHub zipball / folder ZIP).
                strip=(bool(records) and all(len(p)>1 and p[0]==records[0][1][0] for _,p in records)
                       and (source=='github' or records[0][1][0].casefold()==name.casefold()))
                for item,parts in records:
                    parts=parts[1:] if strip else parts
                    if parts in seen: raise ImportProblem('Duplicate archive path')
                    seen.add(parts); target=dest.joinpath(*parts); target.parent.mkdir(parents=True,exist_ok=True)
                    with z.open(item) as src,target.open('xb') as out: copy_limited(src,out,MAX_FILE)
                return skipped
    try: return finish(name,source,populate)
    except (zipfile.BadZipFile,RuntimeError,NotImplementedError,FileExistsError,NotADirectoryError,IsADirectoryError) as exc: raise ImportProblem('Invalid or unsupported ZIP archive') from exc

def from_github(url):
    owner,repo=github_repo(url)
    req=Request(f'https://api.github.com/repos/{owner}/{repo}/zipball',headers={'User-Agent':'RippleGraph/0.1','Accept':'application/vnd.github+json'})
    with build_opener(GithubRedirect()).open(req,timeout=20) as response:
        return from_zip(response,repo,'github')

def from_folder(files,paths,name):
    if len(files)!=len(paths) or len(files)>1000: raise ImportProblem('Provide matching files and relative paths (max 1000 for folder upload)')
    def populate(dest):
        total=0; skipped=0; seen=set()
        for file,path in zip(files,paths):
            parts=safe_parts(path)
            if excluded(parts): skipped+=1; continue
            if parts in seen: raise ImportProblem('Duplicate upload path')
            seen.add(parts)
            target=dest.joinpath(*parts); target.parent.mkdir(parents=True,exist_ok=True)
            try:
                with target.open('xb') as out: total+=copy_limited(file,out,min(MAX_FILE,MAX_TOTAL-total))
            except (FileExistsError,NotADirectoryError,IsADirectoryError) as exc: raise ImportProblem('Conflicting upload paths') from exc
        return skipped
    return finish(name,'folder',populate)

def get_report(project_id):
    if not re.fullmatch(r'[0-9a-f]{32}',project_id): raise FileNotFoundError()
    return json.loads((ROOT/project_id/'report.json').read_text(encoding='utf-8'))
