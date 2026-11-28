#!/usr/bin/env python3
"""User selects removal delay before activation. Writes only a NEW local file.

Does not install, activate services or change /etc. The reviewed file must be
explicitly installed by an administrator before the protection package.
"""
import argparse
import json
import os
from pathlib import Path


def enrollment(uid, hours, minutes, consent):
    if type(uid) is not int or uid <= 0 or type(hours) is not int or type(minutes) is not int or not 0 <= hours <= 24 or not 0 <= minutes <= 59 or not 1 <= hours * 60 + minutes <= 1440 or consent is not True:
        raise ValueError('Choose 1 minute–24 hours and explicitly accept removal protection')
    return dict(schema_version=1, protected_uid=uid, delay_minutes=hours * 60 + minutes, consent=True)


def write(path, value):
    path = Path(path).absolute()
    # User setup is an artifact, never a system installer or state editor.
    for prefix in (Path('/etc'), Path('/usr'), Path('/var'), Path('/run')):
        if path.is_relative_to(prefix):
            raise ValueError('Choose a local review destination; this does not install configuration')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--uid', type=int, default=os.getuid())
    args = parser.parse_args()
    print('Scegli tu il ritardo per la disinstallazione (1 minuto–24 ore).')
    print('La chiusura della finestra non spegne i lock. Il tempo a PC spento non conta.')
    print('La sospensione conta. Dopo il reboot resta il tempo già salvato.')
    print('Annullare conserva i lock; la richiesta successiva riparte dal ritardo INTERO.')
    print('La scadenza richiede conferma. Root conserva un recupero amministrativo esplicito.')
    hours = int(input('Ore (0–24): '))
    minutes = int(input('Minuti (0–59): '))
    accepted = input('Per accettare queste condizioni scrivi PROTEGGI: ') == 'PROTEGGI'
    value = enrollment(args.uid, hours, minutes, accepted)
    write(args.destination, value)
    print('Scelta salvata nel file locale da revisionare: ' + str(args.destination))
    print('Nessuna protezione installata o attivata.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, EOFError) as error:
        raise SystemExit(str(error))
