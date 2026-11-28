#!/usr/bin/env python3
"""Download verified Ubuntu runtime packages into a new/local bundle cache only."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import subprocess
from urllib.parse import unquote, urlsplit


def fetch(record, directory):
    filename = record['filename']
    algorithm=record.get('hash_algorithm','sha256')
    expected=record.get(algorithm)
    if Path(filename).name != filename or not filename.endswith('.deb') or algorithm not in ('sha256','sha512') or not expected or len(expected) != {'sha256':64,'sha512':128}[algorithm]:
        raise ValueError('Invalid package metadata')
    destination = directory / filename
    def valid():
        if not destination.is_file() or destination.stat().st_size != record['size']:return False
        data=destination.read_bytes()
        if hashlib.new(algorithm,data).hexdigest()!=expected:return False
        record['sha256']=hashlib.sha256(data).hexdigest()
        return True
    if valid():
        return filename
    parts = urlsplit(record['url'])
    path = parts.path
    if '/ubuntu/pool/' not in path:
        raise ValueError('Only Ubuntu archive pool resources are supported')
    path = path[path.index('/ubuntu/pool/'):]
    temporary = destination.with_name(filename + '.partial')
    # Italian mirror does not provide a valid TLS name; use the primary archive.
    url = 'https://archive.ubuntu.com' + path
    result = subprocess.run(['/usr/bin/curl','--fail','--location','--silent','--show-error','--connect-timeout','15','--max-time','180','--retry','2','--output',str(temporary),url],capture_output=True,text=True)
    if result.returncode:
        temporary.unlink(missing_ok=True)
        raise ValueError(filename + ': ' + result.stderr.strip())
    if temporary.stat().st_size != record['size'] or hashlib.new(algorithm,temporary.read_bytes()).hexdigest() != expected:
        temporary.unlink(missing_ok=True)
        raise ValueError('Size/SHA256 mismatch: ' + filename)
    record['sha256']=hashlib.sha256(temporary.read_bytes()).hexdigest()
    temporary.replace(destination)
    return filename


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plan',type=Path)
    parser.add_argument('destination',type=Path)
    args=parser.parse_args()
    records=json.loads(args.plan.read_text())
    args.destination.mkdir(parents=True,exist_ok=True)
    failures=[]
    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs={pool.submit(fetch,r,args.destination):r for r in records}
        count=0
        for job in as_completed(jobs):
            try: job.result()
            except Exception as error: failures.append(str(error))
            count+=1
            if count%50==0: print(f'{count}/{len(records)} downloaded/checked',flush=True)
    if failures:
        raise SystemExit('\n'.join(failures))
    args.plan.write_text(json.dumps(records,indent=2)+'\n')
    print(f'Verified {len(records)} Ubuntu packages')

if __name__=='__main__': main()
