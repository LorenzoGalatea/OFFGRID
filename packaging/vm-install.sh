#!/usr/bin/env bash
# Run as the desktop user. No system changes before explicit consent + sudo.
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8 LANGUAGE=en
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ "$EUID" == 0 ]]; then echo 'Run bash install.sh without sudo. Administrator authentication is requested after the summary.' >&2; exit 1; fi
command -v python3 >/dev/null || { echo 'Ubuntu Desktop with system Python 3 is required.' >&2; exit 1; }
python3 -I vm-bootstrap.py --preflight
printf '\nUse this installer only in a disposable Ubuntu VM. Take a snapshot first.\n'
printf 'This installs the matching Ubuntu dependencies, OFFGRID and system services.\n'
printf 'App, evening and web locks start inactive. Delayed removal is OFF initially.\n'
printf 'After installation, choose whether to enable it and set its delay in Settings.\n'
printf 'Installed OS package versions will be preserved; removals and forced downgrades are refused.\n'
if ! read -r -p 'To approve these changes, type INSTALL: ' consent || [[ "$consent" != 'INSTALL' ]]; then
    echo 'Cancelled. No installation was started.'
    exit 0
fi
sudo /usr/bin/python3 -I -u vm-bootstrap.py --install --uid "$(id -u)" --accept-disposable-vm 2>&1 | tee installation.log
if ! bash foreground/install-extension.sh --update 2>&1 | tee -a installation.log; then
    printf '\nThe application is installed, but its observer needs attention. See README.html.\n' >&2
    exit 1
fi
printf '\nOpen OFFGRID from the applications menu as the desktop user. Guide: README.html\n'
