#!/usr/bin/python3
"""Build a small, unprivileged kit update from verified full kits."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import tarfile

ROOT=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def build(old,new,output):
    old,new,output=(Path(p).absolute() for p in (old,new,output))
    if output.exists():raise ValueError('Choose a new update directory')
    base=json.loads((old/'manifest.json').read_text());target=json.loads((new/'manifest.json').read_text())
    for kit,manifest in ((old,base),(new,target)):
        for name,expected in manifest['sha256'].items():
            if sha(kit/name)!=expected:raise ValueError('Kit corruption: '+name)
    output.mkdir(mode=0o700)
    payload=output/'payload';payload.mkdir()
    names=[name for name,h in target['sha256'].items() if base['sha256'].get(name)!=h]+['manifest.json','SHA256SUMS']
    hashes={}
    for name in names:
        out=payload/name;out.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(new/name,out);hashes[name]=sha(out)
    shutil.copy2(ROOT/'packaging/vm-update.py',output/'apply-update.py')
    (output/'update.json').write_text(json.dumps(dict(base_manifest_sha256=sha(old/'manifest.json'),payload_sha256=hashes,target_directory=new.name),indent=2)+'\n')
    (output/'UPDATE.md').write_text(f'''# OFFGRID VM kit update

This update reuses the Ubuntu dependency files from **{old.name}** and creates a
separate verified **{new.name}** directory. The original is preserved. Applying
the update does not install OFFGRID, require sudo, change packages or reset data.
Allow about 1 GB extra free disk space.

1. Extract this archive beside your original extracted kit.
2. Open a terminal inside the update directory and run:

```sh
python3 apply-update.py ../{old.name}
```

3. Open the newly created {new.name} directory and verify:

```sh
sha256sum -c SHA256SUMS
```

4. For a **first installation in a clean VM**, read README.html and run:

```sh
bash install.sh
```

If this VM **already has OFFGRID data** from an existing installation or a
completed removal, use the updated package:

```sh
sudo dpkg --install {target['app_package']}
bash foreground/install-extension.sh --update
```

The observer is enabled automatically. If prompted, log out and back in before
reopening OFFGRID. Existing policy, encrypted
vault, pending requests and active removal protection are preserved on upgrade.
If the web filter is active, select **Apply system filter** to update the managed
Firefox policy and then fully close and reopen the browser.
Reinstallation after a verified completed removal archives the old removal
journal and retains the existing app data and delayed-removal preference.
Finish or roll back any in-progress removal transaction before upgrading.

The installer preserves installed Ubuntu package versions and refuses removals.
Fresh delayed removal stays OFF: choose hours/minutes, consent and authenticate
from Settings if you want to enable it. Background status checks no longer block
editing; activation clicks wait for an ongoing read instead of being discarded.
The manual MASTER reminder, short Overview guide and latest Workstation fixes
are included. Restart full countdown restores the full saved removal duration.

If only dependencies failed and no OFFGRID state exists, the new installer
preserves previous failed staging. Do not delete state, force downgrades or use
autoremove as a workaround. If the original kit is missing/modified, use the
full new archive instead. Read the English README and guest acceptance checklist.
Checksums detect corruption; verify the sender through your usual channel.
Privileged guest installation and real app coverage still need tests on each
release. No absolute resistance to administrator or physical access is promised.
''')
    checks={str(p.relative_to(output)):sha(p) for p in output.rglob('*') if p.is_file()}
    (output/'SHA256SUMS').write_text(''.join(h+'  '+name+'\n' for name,h in sorted(checks.items())))
    archive=output.with_name(output.name+'.tar.gz')
    with archive.open('xb') as raw,gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,filename='') as zipped,tarfile.open(fileobj=zipped,mode='w') as tar:
        for p in sorted(output.rglob('*')):
            if not p.is_file():continue
            info=tarfile.TarInfo(output.name+'/'+str(p.relative_to(output)));info.size=p.stat().st_size;info.mode=0o755 if p.stat().st_mode & 0o111 else 0o644
            with p.open('rb') as f:tar.addfile(info,f)
    checksum=sha(archive);archive.with_name(archive.name+'.sha256').write_text(checksum+'  '+archive.name+'\n')
    print(json.dumps(dict(archive=str(archive),sha256=checksum,bytes=archive.stat().st_size,changed_files=len(names)),indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('previous',type=Path);p.add_argument('updated',type=Path);p.add_argument('output',type=Path);a=p.parse_args();build(a.previous,a.updated,a.output)
