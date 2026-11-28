"""Embedded native-only GNOME Login keyring bridge. No file fallback or diagnostics."""
import json
import os
from pathlib import Path
import resource
import secrets
import stat
import sys

MAGIC = b'GnomeKeyring\n\r\x00\n'

def require_encrypted_login(path):
    # GNOME uses a textual file for an empty keyring password. Only its known
    # encrypted binary format is accepted; other backends/formats fail closed.
    for directory in (path.parent.parent, path.parent):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError()
        if os.read(fd, len(MAGIC)) != MAGIC:
            raise ValueError()
    finally:
        os.close(fd)

def run(request):
    import gi
    gi.require_version('Secret', '1')
    from gi.repository import Secret
    data = Path(os.environ.get('XDG_DATA_HOME', str(Path.home()/'.local/share')))
    if not data.is_absolute(): raise ValueError()
    path = data/'keyrings/login.keyring'
    require_encrypted_login(path)
    service = Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION, None)
    collection = Secret.Collection.for_alias_sync(service, 'login', Secret.CollectionFlags.NONE, None)
    if collection is None or collection.get_object_path() != '/org/freedesktop/secrets/collection/login':
        raise ValueError()
    schema = Secret.Schema.new('org.offgrid.PasswordVault', Secret.SchemaFlags.NONE, {'vault': Secret.SchemaAttributeType.STRING})
    identity = request['id']
    if not isinstance(identity, str) or len(identity) != 32 or any(c not in '0123456789abcdef' for c in identity):
        raise ValueError()
    attrs = {'vault': identity}
    items = collection.search_sync(schema, attrs, Secret.SearchFlags.UNLOCK | Secret.SearchFlags.LOAD_SECRETS, None)
    if len(items) > 1:
        raise ValueError()
    if request['action'] == 'get':
        if not items or items[0].get_secret() is None:
            raise ValueError()
        value = items[0].get_secret().get_text()
    elif request['action'] == 'create':
        if items:  # Never overwrite a key used by an existing vault.
            raise ValueError()
        value = request.get('master') or secrets.token_hex(32)
        if not isinstance(value,str) or not 12 <= len(value) <= 1024:
            raise ValueError()
        if not Secret.password_store_sync(schema, attrs, collection.get_object_path(), 'OFFGRID encrypted password list', value, None):
            raise ValueError()
    else:
        raise ValueError()
    require_encrypted_login(path)
    return {'master': value}

if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    try:
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192: raise ValueError()
        print(json.dumps(run(json.loads(raw))))
    except Exception:
        print('{"error":"An encrypted GNOME Login keyring is required. Unlock it or set its password in Passwords and Keys. No plaintext fallback is used."}')
        sys.exit(1)
