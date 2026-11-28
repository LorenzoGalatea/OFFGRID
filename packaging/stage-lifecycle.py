#!/usr/bin/env python3
"""Build a reviewable staging tree, never install or invoke systemctl/chattr."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

ROOT=Path(__file__).resolve().parents[1]
FILES={
    'frontend/src-tauri/target/debug/integrity-os':('usr/libexec/offgrid/integrity-os',0o755),
    'target/debug/session-perimissions':('usr/libexec/offgrid/session-perimissions',0o755),
    'target/debug/offgrid-client':('usr/libexec/offgrid/offgrid-client',0o755),
    'target/debug/offgrid-file-guard':('usr/libexec/offgrid/offgrid-file-guard',0o755),
    'packaging/systemd/offgrid-file-guard.service':('review-only/offgrid-file-guard.service',0o644),
    'target/debug/offgrid-lifecycle':('usr/libexec/offgrid/offgrid-lifecycle',0o755),
    'packaging/package-removal-gate.py':('usr/libexec/offgrid/package-removal-gate',0o755),
    'packaging/systemd/offgrid-lifecycle.service':('usr/lib/systemd/system/offgrid-lifecycle.service',0o644),
    # Gate candidates remain outside install paths until authority+cleanup is
    # verified. Simply extracting this tree cannot enable APT hooks.
    'qa/lifecycle-vm-test.sh':('review-only/lifecycle-vm-test.sh',0o755),
    'packaging/debian/offgrid.prerm':('review-only/offgrid.prerm',0o755),
    'packaging/debian/90offgrid-install-guard.conf':('review-only/90offgrid-install-guard.conf',0o644),
}

def stage(destination):
    if os.geteuid()==0:raise ValueError("Stage artifacts as a normal user, without sudo")
    destination=Path(destination)
    if not destination.is_absolute() or destination.exists() or destination.is_symlink():
        raise ValueError('Choose a new absolute staging directory')
    for source in FILES:
        path=ROOT/source
        if not path.is_file() or path.is_symlink():raise ValueError(f'Missing regular build artifact: {source}')
    destination.mkdir(mode=0o700)
    manifest=[]
    try:
        for source,(target,mode) in FILES.items():
            output=destination/target;output.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/source,output);output.chmod(mode)
            manifest.append(dict(path='/'+target,mode=oct(mode),sha256=hashlib.sha256(output.read_bytes()).hexdigest()))
        document=dict(schema_version=1,installed_protection_complete=False,files=manifest,
                      state_directory='/var/lib/offgrid/lifecycle',sockets=['/run/offgrid/removal.sock','/run/offgrid/package.sock'],
                      warning='Review build only: desktop, user service, lifecycle and file guard. Gate hooks and full protected deployment are not enabled. Do not install on the host before VM verification and explicit approval.')
        (destination/'manifest.json').write_text(json.dumps(document,indent=2)+'\n')
    except Exception:
        shutil.rmtree(destination)
        raise
    return document

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('Usage: stage-lifecycle.py NEW_ABSOLUTE_STAGING_DIRECTORY')
    print(json.dumps(stage(sys.argv[1]),indent=2))
