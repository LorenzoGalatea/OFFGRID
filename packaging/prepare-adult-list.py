#!/usr/bin/env python3
"""Validate a downloaded, data-only NSFW list; never modifies system files."""
from pathlib import Path
import hashlib
import importlib.util
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('offgrid_web', ROOT / 'packaging/web-protection.py')
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
source = ROOT / '.tools/downloads/nsfw-source.txt'
raw = source.read_bytes()
if len(raw) > module.MAX_ADULT_BYTES:
    raise SystemExit('Blocklist is too large; no system files were changed.')
domains = set()
headers = []
for line in raw.decode('utf-8').splitlines():
    if line.startswith('#'):
        headers.append(line)
    elif line.strip():
        domains.add(module.normalize_domain(line))
if not 1 <= len(domains) <= module.MAX_ADULT_DOMAINS:
    raise SystemExit('Domain count exceeds the allowed range.')
output = ROOT / '.tools/adult-list'
output.mkdir(parents=True, exist_ok=True)
normalized = ('\n'.join(sorted(domains)) + '\n').encode()
(output / 'adult-domains.txt').write_bytes(normalized)
(output / 'LICENSE').write_bytes((ROOT / '.tools/downloads/nsfw-LICENSE').read_bytes())
manifest = {'source_url':'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt',
    'license':'GPL-3.0', 'license_url':'https://github.com/hagezi/dns-blocklists/blob/main/LICENSE',
    'source_sha256':hashlib.sha256(raw).hexdigest(), 'normalized_sha256':hashlib.sha256(normalized).hexdigest(),
    'domains':len(domains), 'source_headers':headers, 'automatic_updates':False}
(output / 'source.json').write_text(json.dumps(manifest, indent=2)+'\n')
print(json.dumps({'domains':len(domains), 'normalized_sha256':manifest['normalized_sha256']}))
