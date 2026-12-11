#!/usr/bin/env python3
"""Clean release launcher; verify the exported runtime and preserve demo logic."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from v2_start_workbench import child_env, verify_port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', choices=['127.0.0.1','0.0.0.0'], default='127.0.0.1')
    parser.add_argument('--check', action='store_true', help='Verify release and trusted tools without creating data')
    parser.add_argument('--provider', choices=['none', 'gemini', 'openrouter', 'custom', 'env'], default='none')
    args = parser.parse_args()
    # Keep optional provider configuration separate from deterministic preparation.
    existing = dict(os.environ)
    clean = child_env(existing, 'none')
    os.environ.clear()
    os.environ.update(clean)
    from app.engine.semantic.typescript import compiler_path
    import relate, uvicorn, jedi, shutil
    manifest = json.loads((ROOT / 'runtime-manifest.json').read_text())
    if manifest.get('format') != 'RippleGraph-clean-runtime-v1':
        raise ValueError('Unsupported runtime manifest')
    pins = manifest['sha256']
    expected = {p.relative_to(ROOT).as_posix() for prefix in ('backend/app','backend/workers','docs/v2/demo') for p in (ROOT/prefix).rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc'}
    expected.update(('backend/requirements.txt','scripts/v2_start_workbench.py','scripts/v2_start_container.py'))
    if not pins or set(pins) != expected:
        raise ValueError('Runtime manifest inventory mismatch')
    for name, digest in pins.items():
        file = ROOT / name
        if (not file.is_file() or file.is_symlink() or not file.resolve().is_relative_to(ROOT)
                or hashlib.sha256(file.read_bytes()).hexdigest() != digest):
            raise ValueError('Runtime payload mismatch: ' + name)
    from app.release18a5 import app
    if not compiler_path() or not all(shutil.which(x) for x in ('node', 'java', 'javac', 'mvn')):
        raise RuntimeError('Required trusted language tools missing')
    print('Container release integrity and native dependency imports: PASS', flush=True)
    if args.check:
        return
    verify_port(8000)
    from app.engine.release18a5.demo import prepare
    from app.engine.release18a5.featured import prepare as prepare_featured
    print('Preparing native demo:', prepare(ROOT / 'docs/v2/demo/ledger/ledger.py'), flush=True)
    featured = prepare_featured(ROOT / 'docs/v2/demo/fulfillment')
    if featured.get('status') != 'READY':
        raise RuntimeError('Featured demo failed readiness verification')
    print('Featured order-fulfillment demo:', featured['status'], featured['project_id'], flush=True)
    env = child_env(existing, args.provider)
    print('Local judge workbench: http://localhost:8000/', flush=True)
    print('AI:', 'disabled' if args.provider == 'none' else 'explicit approval required', flush=True)
    os.chdir(ROOT / 'backend')
    # Bind inside the container; Compose publishes only to host loopback.
    os.execve(sys.executable, [sys.executable, '-m', 'uvicorn', 'app.release18a5:app', '--host', args.host, '--port', '8000', '--workers', '1'], env)


if __name__ == '__main__':
    main()
