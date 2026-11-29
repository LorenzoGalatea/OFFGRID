# Linux process adapter

The catalogue reads XDG `.desktop` entries for native apps and entries exported
by Snap and Flatpak. It parses the `Exec` field to identify the program and its
processes without running the command. The caller counts usage once per app, even
if the app has more than one process. The caller also decides quotas, breaks and
unlock delays.

`applications()` returns `Application { id, name, executable, supported, reason }`.
IDs use the form `app:<desktop-id>`. The executable is a canonical path for native
programs, `snap:<instance>` for Snap, or `flatpak:<application-id>` for Flatpak.
The catalogue skips entries marked `Hidden` and entries that are not applications.
It lists unsupported apps with a reason. When a launcher uses a shared interpreter
or a PWA, the adapter requires a distinct identity to avoid blocking unrelated
apps. For Chrome, it identifies the ELF binary next to the official launcher.

`observe(&[Application])` reads `/proc` and returns `RunningApp { id, processes }`.
Each process identity contains its PID, UID, executable path and start time. The
frontend receives no process arguments or usage history from this adapter. For Snap,
the adapter matches executables by the mounted instance path. For Flatpak, it checks
the ID in `.flatpak-info` within the process root. Catalogue support shows that the
adapter can identify a launcher. Use the service to verify that it can stop a
process from an installed package.

`terminate(&ProcessIdentity)` opens a pidfd and rechecks the UID, executable and
start time before sending `SIGTERM` to the matching process. Enforcement can use
`force_terminate_for_uid` to send `SIGKILL` to a verified process. Signalling requires
a pidfd. The adapter excludes shells, the desktop, recovery terminals, file managers
and OFFGRID components. Closing an app can lose unsaved work.

The `Exec` parser follows the [Desktop Entry Specification](https://specifications.freedesktop.org/desktop-entry/latest/exec-variables.html).
The pidfd keeps the signal tied to the original process even if Linux later reuses
its PID. [Linux pidfd_send_signal manual](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html)

## Verification

Unit tests cover the `Exec` and `.desktop` parsers, Snap and Flatpak identities,
exclusions for critical components, parsing `/proc/<pid>/stat`, and matching an
executable path. The `process_enforcement.rs` integration test copies `/bin/sleep`
into a private directory. It launches two test processes, checks that they are
grouped under one app, rejects an identity with an altered start time, and sends
`SIGTERM` only to the test processes.

The native process test passed on Ubuntu 22.04.5 with kernel 5.15.0-198-generic in
a GNOME session reported as Wayland. The catalogue found the Telegram and Firefox
Snap launchers and the native Chrome launcher on that machine. The recorded
termination test used the two disposable processes.
