# Packaging and CI

Own reproducible builds, unprivileged CI, dependency profiles and installation,
upgrade and removal guides. Ubuntu 22.04 is the build baseline. Check each
additional Ubuntu profile independently and distinguish package and ABI checks
from real guest installation.

- Keep scripts inspectable and preserve a recovery route. Obtain explicit
  approval for the concrete installation, package, service or configuration
  change before applying it to a host.
- Distinguish ordinary removal, delayed removal, package upgrades and recovery.
  Review maintainer scripts and permissions with Linux and security.
- Keep caches, generated archives, local install reports and personal data out
  of version control. Check exported source and provenance before distribution.
