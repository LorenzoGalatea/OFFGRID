"""Embedded crypto helper: pipe-only JSON, no files, argv secrets or diagnostics."""
import base64
import json
import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

AAD = b'OFFGRID-focus-password-vault-v1'

def entries_valid(entries):
    if not isinstance(entries, list) or not 1 <= len(entries) <= 100:
        raise ValueError()
    for entry in entries:
        if (not isinstance(entry, dict) or set(entry) != {'title', 'password'}
                or not isinstance(entry['title'], str) or not 1 <= len(entry['title']) <= 120
                or not isinstance(entry['password'], str) or not 1 <= len(entry['password']) <= 4096):
            raise ValueError()
    if len(json.dumps(entries).encode()) > 120_000:
        raise ValueError()
    return entries

def key(master, salt):
    if not isinstance(master, str) or not 12 <= len(master) <= 1024:
        raise ValueError()
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(master.encode())

def open_vault(blob, master):
    raw = base64.b64decode(blob, validate=True)
    if len(raw) < 45 or raw[0] != 1:
        raise ValueError()
    clear = AESGCM(key(master, raw[1:17])).decrypt(raw[17:29], raw[29:], AAD)
    return entries_valid(json.loads(clear))

def run(request):
    master = request['master_password']
    old = request.get('vault')
    if request['operation'] == 'read':
        return {'entries': open_vault(old, master)}
    if request['operation'] != 'store':
        raise ValueError()
    # Replacement requires the current master; knowing a new master cannot wipe
    # or silently replace a previously stored vault through normal IPC.
    if old is not None:
        open_vault(old, master)
    entries = entries_valid(request['entries'])
    salt, nonce = os.urandom(16), os.urandom(12)
    encrypted = AESGCM(key(master, salt)).encrypt(nonce, json.dumps(entries).encode(), AAD)
    return {'vault': base64.b64encode(b'\x01' + salt + nonce + encrypted).decode()}

if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(262145)
        if len(raw) > 262144:
            raise ValueError()
        print(json.dumps(run(json.loads(raw))))
    except Exception:
        # Never echo input, plaintext, passphrases or library exception details.
        print('{"error":"Password operation failed. Check the master password, entries and vault integrity."}')
        sys.exit(1)
