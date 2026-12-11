"""Versioned internal contract. A relationship is not a raw reference observation."""
from dataclasses import dataclass, field, asdict
from hashlib import sha256
import json
from pathlib import PurePosixPath
from typing import Protocol, Callable

SCHEMA_VERSION = '2.0.0'
ENGINE_VERSION = '2.1.0-foundation'
STATUSES = {'DECLARED', 'STATIC_RESOLVED', 'CANDIDATE', 'AMBIGUOUS', 'EXTERNAL', 'UNRESOLVED'}
OWNERSHIP = {'PROJECT','EXTERNAL','STANDARD_LIBRARY','UNKNOWN'}
SOURCE_SETS = {'PRODUCTION','TEST','BUILD','EXAMPLE','UNKNOWN'}
COVERAGE = {'parsed','partial','parse_error','parser_unavailable','unsupported','limit_skipped','not_source','adapter_error'}

class ContractError(ValueError): pass

def ident(kind, *parts):
    return kind + ':' + sha256(json.dumps(parts, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()

@dataclass(frozen=True)
class Evidence:
    file: str
    line: int | None = None
    column: int | None = None  # one-based UTF-8 byte column
    end_line: int | None = None
    method: str = 'source_declaration'
    def validate(self, paths):
        if self.file not in paths or not self.method or (self.line is not None and self.line < 1) or (self.column is not None and (self.line is None or self.column < 1)) or (self.end_line is not None and (self.line is None or self.end_line < self.line)):
            raise ContractError('Invalid evidence location')

@dataclass(frozen=True)
class Symbol:
    id: str
    module_id: str
    language: str
    kind: str
    name: str
    evidence: Evidence
    owner_id: str | None = None
    qualified_name: str | None = None
    signature: str | None = None
    declared_type: str | None = None
    ownership: str = 'PROJECT'
    role: str = 'UNKNOWN'
    origin: str = 'UNKNOWN'
    source_set: str = 'UNKNOWN'
    status: str = 'DECLARED'
    identity_quality: str = 'SNAPSHOT_LOCAL'

@dataclass(frozen=True)
class Reference:
    id: str
    module_id: str
    language: str
    kind: str
    spelling: str
    evidence: Evidence
    caller_id: str | None = None
    target_ids: tuple[str,...] = ()
    status: str = 'UNRESOLVED'
    resolution_method: str = 'syntax_observation_only'
    ownership: str = 'UNKNOWN'

@dataclass(frozen=True)
class Relationship:
    id: str
    source: str
    target: str
    kind: str
    evidence: Evidence
    status: str
    resolution_method: str

@dataclass(frozen=True)
class SourceFile:
    path: str
    language: str | None
    bytes: int
    sha256: str
    module_id: str
    source_set: str
    role: str
    ownership: str = 'PROJECT'  # imported project tree, not authorship proof
    origin: str = 'UNKNOWN'

@dataclass
class Batch:
    status: str
    symbols: list[Symbol] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    reason: str | None = None

@dataclass(frozen=True)
class ProjectContext:
    project_id: str
    snapshot_sha256: str
    files: tuple[SourceFile,...]
    modules: tuple[dict,...]

class Analyzer(Protocol):
    name: str
    level: str
    languages: frozenset[str]
    def analyze_project(self, context: ProjectContext, files: tuple[SourceFile,...], read_source: Callable[[SourceFile],bytes]) -> dict[str,Batch]: ...

def validate(batches, files, modules):
    paths = {f.path for f in files}; mids = {m['id'] for m in modules}; fm = {f.path:f for f in files}
    symbols = [s for b in batches for s in b.symbols]; refs = [r for b in batches for r in b.references]; edges = [e for b in batches for e in b.relationships]
    all_ids = [x.id for x in symbols+refs+edges]; ids = {s.id for s in symbols}
    if len(all_ids)!=len(set(all_ids)): raise ContractError('Duplicate fact identity')
    by_id={s.id:s for s in symbols}
    for b in batches:
        if b.status not in COVERAGE: raise ContractError('Unknown coverage status')
        if b.status not in {'parsed','partial'} and (b.symbols or b.references or b.relationships): raise ContractError('Failed adapter published facts')
    for s in symbols:
        s.evidence.validate(paths)
        if s.module_id not in mids or fm[s.evidence.file].module_id != s.module_id or s.language != fm[s.evidence.file].language or s.ownership not in OWNERSHIP or s.source_set not in SOURCE_SETS or s.status not in STATUSES or (s.owner_id is not None and (s.owner_id not in ids or s.owner_id == s.id or by_id[s.owner_id].evidence.file != s.evidence.file)):
            raise ContractError('Invalid symbol identity, owner or classification')
    for r in refs:
        r.evidence.validate(paths)
        if r.module_id not in mids or fm[r.evidence.file].module_id != r.module_id or r.language != fm[r.evidence.file].language or r.status not in STATUSES or r.ownership not in OWNERSHIP or (r.caller_id is not None and (r.caller_id not in ids or by_id[r.caller_id].evidence.file != r.evidence.file)) or not set(r.target_ids)<=ids:
            raise ContractError('Invalid reference')
        if r.status in {'UNRESOLVED','EXTERNAL'} and r.target_ids: raise ContractError('Unresolved/external observation has internal targets')
        if r.status=='STATIC_RESOLVED' and len(r.target_ids)!=1: raise ContractError('Resolved reference requires one target')
        if r.status=='AMBIGUOUS' and len(set(r.target_ids))<2: raise ContractError('Ambiguous reference requires alternatives')
    for e in edges:
        e.evidence.validate(paths)
        if e.source not in ids or e.target not in ids or e.status not in {'DECLARED','STATIC_RESOLVED','CANDIDATE'} or not e.resolution_method:
            raise ContractError('Invalid relationship endpoints or status')
    return {'symbols':[asdict(s) for s in symbols], 'references':[asdict(r) for r in refs], 'relationships':[asdict(e) for e in edges]}
