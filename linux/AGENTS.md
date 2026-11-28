# Linux integration

Own session observation, application identity and operating system adapters.
Separate observation from enforcement and document exclusions. Verify GNOME
Wayland and X11 separately. Use read-only or isolated experiments first and
obtain explicit approval for concrete privileged changes.

- Verify application identity and enforce only for the configured account.
  Preserve access to recovery components.
- For web filtering, document browser and search-engine coverage. Test encrypted
  DNS, VPNs, proxies, alternate browsers and unsupported launchers. Review list
  provenance, update behavior and false positives.
- Coordinate package removal, updates and recovery with packaging and security.
  Document what administrators and physical access can override.
