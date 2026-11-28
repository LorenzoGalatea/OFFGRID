#!/usr/bin/python3 -I
"""Explicit admin setup, with fixed destinations and validated data only."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if os.geteuid() != 0:
    raise SystemExit('Explicit administrator authentication is required.')
spec = importlib.util.spec_from_file_location('offgrid_web_setup', ROOT / 'packaging/web-protection.py')
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
raw = sys.stdin.buffer.read(module.MAX_STDIN + 1)
if len(raw) > module.MAX_STDIN:
    raise SystemExit('Policy is too large.')
policy = module.validate_policy(json.loads(raw))
source = ROOT / '.tools/adult-list'
manifest = json.loads((source / 'source.json').read_text())
content = (source / 'adult-domains.txt').read_bytes()
if hashlib.sha256(content).hexdigest() != manifest['normalized_sha256']:
    raise SystemExit('The adult blocklist does not match its validated manifest.')
if len(content) > module.MAX_ADULT_BYTES:
    raise SystemExit('Blocklist is too large.')
module._write(module.SystemPaths(), Path('/usr/local/libexec/offgrid-web-protection'), (ROOT / 'packaging/web-protection.py').read_bytes(), mode=0o755)
for local, destination in [('adult-domains.txt','adult-domains.txt'), ('LICENSE','adult-domains.LICENSE'), ('source.json','adult-domains.source.json')]:
    target = Path('/usr/local/share/offgrid') / destination
    # Revalidate an existing installation's ownership before replacing it.
    previous = module._read(module.SystemPaths(), target)
    module._write(module.SystemPaths(), target, (source / local).read_bytes(), previous)
module._adult_domains(module.SystemPaths())
result = subprocess.run(['/usr/local/libexec/offgrid-web-protection', '--apply'], input=raw)
raise SystemExit(result.returncode)
