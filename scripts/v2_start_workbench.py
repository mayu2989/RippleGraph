#!/usr/bin/env python3
"""Local single-worker launcher. Never installs dependencies or stores AI keys."""
import argparse
import getpass
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import sys
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[1]
AI_NAMES=('RIPPLEGRAPH_AI_ENABLED','RIPPLEGRAPH_AI_ENDPOINT','RIPPLEGRAPH_AI_MODEL','RIPPLEGRAPH_AI_API_KEY')
PRESETS={'gemini':'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions',
         'openrouter':'https://openrouter.ai/api/v1/chat/completions'}


def child_env(existing,provider='none',ask=input,secret=getpass.getpass):
    env=dict(existing)
    if provider=='env':
        if env.get('RIPPLEGRAPH_AI_ENABLED','').lower() not in {'1','true'}:raise ValueError('AI environment is not explicitly enabled')
    else:
        for k in AI_NAMES:env.pop(k,None)
        if provider=='none':return env
        endpoint=PRESETS.get(provider) or ask('Chat Completions endpoint (HTTPS or loopback HTTP): ').strip()
        model=ask('Exact model identifier: ').strip()
        key=secret('API key (input hidden; blank only if provider does not require it): ')
        env.update(RIPPLEGRAPH_AI_ENABLED='1',RIPPLEGRAPH_AI_ENDPOINT=endpoint,RIPPLEGRAPH_AI_MODEL=model,RIPPLEGRAPH_AI_API_KEY=key)
    u=urlsplit(env.get('RIPPLEGRAPH_AI_ENDPOINT',''))
    if u.username or u.password or u.query or u.fragment or not u.hostname or not u.path.endswith('/chat/completions') or (u.scheme!='https' and not (u.scheme=='http' and u.hostname in {'127.0.0.1','localhost','::1'})):raise ValueError('Invalid AI endpoint configuration')
    model=env.get('RIPPLEGRAPH_AI_MODEL','')
    if not model or len(model)>120 or '\n' in model or '\r' in model:raise ValueError('Invalid model identifier')
    return env


def verify_port(port):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        try:sock.bind(('127.0.0.1',port))
        except OSError as exc:raise ValueError('Local port is unavailable; stop any existing backend first') from exc


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--port',type=int,default=8000);p.add_argument('--provider',choices=['none','gemini','openrouter','custom','env'],default='none');p.add_argument('--prepare-demo',action='store_true');p.add_argument('--check',action='store_true');a=p.parse_args()
    if not 1<=a.port<=65535:raise ValueError('Invalid local port')
    if sys.prefix==sys.base_prefix:raise ValueError('Activate backend/.venv first; do not use system Python')
    subprocess.run([sys.executable,str(ROOT/'scripts/v2_verify_release.py')],cwd=ROOT,check=True)
    missing=[x for x in ('relate','uvicorn','fastapi','multipart') if importlib.util.find_spec(x) is None]
    if missing:raise ValueError('Missing backend packages: '+', '.join(missing)+'; follow existing repository setup instructions')
    # Import the real binding to catch unusable ABI, not just find_spec.
    subprocess.run([sys.executable,'-c','import relate, fastapi, uvicorn; print("Native binding import: PASS")'],cwd=ROOT/'backend',check=True)
    verify_port(a.port)
    if a.check:print('Local readiness checks passed; no graph, provider request or server started.');return
    env=child_env(os.environ,a.provider)
    if a.prepare_demo:
        # Demo is always deterministic even when the server will use optional AI.
        subprocess.run([sys.executable,str(ROOT/'scripts/v2_prepare_workbench_demo.py')],cwd=ROOT,env=child_env(env,'none'),check=True)
    print(f'Local workbench: http://127.0.0.1:{a.port}/api/v2/projects/workbench',flush=True)
    print('AI mode:', 'disabled' if a.provider=='none' else 'explicit server configuration; preview and approval still required',flush=True)
    print('Local trusted-operator prototype. Do not expose publicly.',flush=True)
    os.chdir(ROOT/'backend')
    os.execve(sys.executable,[sys.executable,'-m','uvicorn','app.main:app','--host','127.0.0.1','--port',str(a.port),'--workers','1'],env)

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.CalledProcessError) as exc:print('Workbench start failed:',exc,file=sys.stderr);sys.exit(1)
