#!/usr/bin/python3 -I
"""Socket-activated worker under the reviewed systemd confinement. Fixed paths; no TLS interception/logging."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import sys
import threading

HELPER=Path('/usr/local/libexec/offgrid-web-protection')
LIBRARY=Path('/usr/local/lib/offgrid/web_filter.py')
PORT=38181

def trusted(path):
    for part in [*reversed(path.parents),path]:
        info=part.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('Untrusted installed proxy component')
        if part!=path and not stat.S_ISDIR(info.st_mode):raise ValueError('Invalid component ancestor')
    if not stat.S_ISREG(info.st_mode):raise ValueError('Component is not a regular file')

def module(name,path):
    trusted(path)
    loader=importlib.machinery.SourceFileLoader(name,str(path))
    spec=importlib.util.spec_from_loader(name,loader)
    loaded=importlib.util.module_from_spec(spec);sys.modules[name]=loaded;loader.exec_module(loaded)
    return loaded

class PolicyLoader:
    def __init__(self,web,engine,paths=None):
        self.web=web;self.engine=engine;self.paths=paths or web.SystemPaths()
        self.lock=threading.Lock();self.key=None;self.cached=None
    def health(self):
        # Check list readability in the confined worker even if the saved
        # rule is disabled, before mandatory browser policies can be applied.
        names=self.web._adult_domains(self.paths)
        return {'adult_list_ready':True,'adult_domains':len(names)}
    def __call__(self):
        with self.lock:
            status_path=self.paths.path(self.web.STATUS_PATH)
            status_info=status_path.lstat()
            adult_path=self.paths.path(self.web.ADULT_PATH)
            try:adult_info=adult_path.lstat();adult_key=(adult_info.st_ino,adult_info.st_mtime_ns,adult_info.st_size)
            except FileNotFoundError:adult_key=None
            key=(status_info.st_ino,status_info.st_mtime_ns,status_info.st_size,status_info.st_uid,status_info.st_mode,adult_key)
            if self.cached is not None and key==self.key:return self.cached
            snapshot=self.web._read(self.paths,status_path,max_size=2*1024*1024)
            if snapshot is None:raise ValueError('Authoritative web state is unavailable')
            state=json.loads(snapshot.data)
            if not isinstance(state,dict) or state.get('manager')!='offgrid-web-v1':raise ValueError('Invalid web state')
            policy=self.web.validate_policy(state.get('web_policy'))
            if type(state.get('active')) is not bool or state['active']!=policy['enabled']:raise ValueError('Inconsistent web state')
            names=list(policy['domains']) if policy['enabled'] else []
            if policy['enabled'] and policy['adult_content']:names+=self.web._adult_domains(self.paths)
            current=self.engine.Filter(names,enabled=policy['enabled'],safe_search=policy['safe_search'])
            self.cached=current;self.key=key
            return current

def main():
    if sys.argv[1:]!=['--socket-activated']:raise ValueError('Only --socket-activated is supported')
    if int(os.environ.get('LISTEN_PID','0'))!=os.getpid() or os.environ.get('LISTEN_FDS')!='1':raise ValueError('A reserved systemd socket is required')
    library=module('offgrid_web_filter',LIBRARY);web=module('offgrid_web_helper',HELPER)
    listener=socket.socket(fileno=3)
    if listener.family!=socket.AF_INET or listener.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM or listener.getsockname()!=('127.0.0.1',PORT):raise ValueError('Invalid inherited loopback listener')
    provider=PolicyLoader(web,library)
    with library.Server(('127.0.0.1',PORT),provider,listener=listener) as server:
        print('OFFGRID local browser filter ready; no browsing history is recorded.',flush=True)
        server.serve_forever(poll_interval=.5)

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,TypeError,KeyError) as error:
        print(f'OFFGRID proxy unavailable: {type(error).__name__}',file=sys.stderr)
        raise SystemExit(1)
