# OFFGRID 7.4 installation guide

This kit contains OFFGRID, the GNOME extension, and an offline package repository for each Ubuntu release it supports. The kit also includes source code and dependency provenance. It starts with an empty configuration and vault.

| Ubuntu Desktop amd64 | Archive | GNOME Shell |
| --- | --- | --- |
| 22.04 LTS | `OFFGRID-VM-Ubuntu22-amd64-v7.4.tar.gz` | 42 |
| 24.04 LTS | `OFFGRID-VM-Ubuntu24-amd64-v7.4.tar.gz` | 46 |
| 26.04 LTS | `OFFGRID-VM-Ubuntu26-amd64-v7.4.tar.gz` | 50 |
| 26.10 | `OFFGRID-VM-Ubuntu26-amd64-v7.4.tar.gz` | 51 |

Use a disposable Ubuntu Desktop VM and take a snapshot. Keep several gigabytes of disk space free for the archive, extracted files, and packages. You need the administrator password for the VM.

## 1. Check the archive

Put the archive and its `.sha256` file in the same folder. The commands below use the Ubuntu 22.04 kit. Substitute your kit's archive and folder names when using another release.

```sh
sha256sum -c OFFGRID-VM-Ubuntu22-amd64-v7.4.tar.gz.sha256 &&
  tar -xzf OFFGRID-VM-Ubuntu22-amd64-v7.4.tar.gz &&
  cd OFFGRID-VM-Ubuntu22-amd64-v7.4 &&
  sha256sum -c SHA256SUMS
```

Proceed after both checksum checks pass. If a check fails, get a new copy of the archive.

## 2. Install in a clean VM

Run the installer from the extracted folder as the user who will use OFFGRID.

```sh
bash install.sh
```

The installer shows the Ubuntu release, GNOME version, and dependency profile. Type **INSTALL** to approve the listed changes. Enter your administrator password when sudo prompts for it.

The installer uses the included repository for your Ubuntu release and preserves versions of system packages that are already installed. If the local repository lacks a compatible dependency, it offers to fetch matching packages from signed Ubuntu repositories. The default choice is to cancel. If the dependency plan is incompatible, keep the log and use a compatible Ubuntu snapshot.

The installer enables the GNOME observer for your account. If asked, sign out and back in to load it. Open **OFFGRID** from the applications menu as your normal desktop user. All limits and delayed removal start off.

## 3. Set and test limits

Save your work before activating rules. OFFGRID can close apps when a limit applies.

- **Time & breaks** lets you set daily limits for supported apps and schedule an evening break. Check that foreground tracking is active before timing an app. The evening schedule uses verified Internet time in your chosen timezone. It needs a connection after each boot.
- **Workstation** allows the apps you check and blocks other recognised apps during a focus session. Use a disposable test app to check enforcement. Recovery components remain available.
- **Web filter** lets you enable the adult blocklist and add sites or domains, including social media or gambling sites. Select **Apply system filter**, then fully exit and restart your browser. Check which browsers and SafeSearch endpoints the app reports and test coverage on your guest.
- **Password handler** stores an encrypted password list. Use the Linux Login keyring or set a separate master passphrase. Keep a recovery copy of your passphrase or keyring outside OFFGRID. Use dummy passwords for VM tests.

For an active rule, select **Request unlock**, wait for the timer to end, and select **Confirm unlock**. Test each rule independently because several rules can restrict the same app.

## 4. Update or reinstall

Take a snapshot and close the OFFGRID window. Open a terminal in the extracted kit and check the installed package.

```sh
dpkg-query -W -f='${Status} ${Version}\n' offgrid
```

When **Protected installation removal** is off, install the new package directly. You can also update from 7.3 to 7.4 with protection on. This one-time update installs the guard and preserves the current protection, policy, timers, and encrypted vault. Finish or roll back any in-progress removal transaction first.

Once 7.4 is installed, direct updates, reinstalls, and downgrades are blocked while protection is active. Complete the protected removal in the next section and then install the desired package from its kit. The first-install script is for a clean VM. Use the package directly for an update or to reinstall over retained state.

```sh
sha256sum -c SHA256SUMS &&
  sudo dpkg --install app/offgrid_0.1.0+protection7.4_amd64.deb &&
  bash foreground/install-extension.sh --update
```

Sign out and back in if the extension installer asks. If the web filter was active, select **Apply system filter** and fully restart the browser.

## 5. Uninstall or test the package guard

When **Protected installation removal** is off, use normal APT removal.

```sh
sudo apt remove offgrid
```

To enable protection, open **Settings → Protected installation removal**. Choose a delay from one minute to 24 hours. Tick the consent box, select **Enable delayed removal protection**, and authenticate. The delay and enabled state are saved.

To check the guard, take a snapshot of an unprotected 7.4 VM, enable protection, and try a same-version reinstall from the extracted kit.

```sh
sudo dpkg --install app/offgrid_0.1.0+protection7.4_amd64.deb
```

Expect this message in the error output.

```text
OFFGRID updates are blocked while Protected installation removal is active.
```

Confirm that OFFGRID still opens, it still shows **protected**, and the version is still 7.4. Restore the unprotected snapshot and run the same command to verify that the reinstall succeeds. Use `ACCEPTANCE.md` to test other versions and unrelated packages.

For protected removal, select **Request removal** in Settings, wait for the countdown, then select **Confirm removal authorization**. Prepare removal and remove the package during the five-minute authorization window.

```sh
sudo /usr/libexec/offgrid/removal-coordinator prepare && sudo apt remove offgrid
```

Package removal keeps the policy, encrypted vault, counters, and recovery journals. You can disable or remove the GNOME extension from your account after uninstalling.

## 6. Troubleshooting

### Foreground tracking unavailable

Sign in to the VM's GNOME desktop as the user who uses OFFGRID. Check the observer state and enable it if needed.

```sh
gnome-extensions info offgrid-foreground@offgrid.local
gnome-extensions enable offgrid-foreground@offgrid.local
```

If GNOME cannot find the extension, run `bash foreground/install-extension.sh --update` from the extracted kit. Sign out and back in if prompted. If the issue continues, check that the GNOME Extensions app has extensions enabled and review the user journal.

```sh
journalctl --user -b -o cat /usr/bin/gnome-shell | grep -i -A 3 offgrid | tail -30
```

### Installation or removal interrupted

Keep `installation.log` and the recovery journals. If a first install leaves the package partly configured, restore the VM snapshot. Avoid deleting the configuration or private state to retry.

With the package still present and a matching removal journal, the administrator can roll back.

```sh
sudo /usr/libexec/offgrid/removal-coordinator rollback
```

If the package payload was already removed and finalization was interrupted, the administrator can finish from the saved finalizer.

```sh
sudo python3 -I /var/lib/offgrid/removal/finalizer.py finish
```

For deliberate administrator recovery, the system provides a root override.

```sh
sudo /usr/libexec/offgrid/protection-admin recover I_UNDERSTAND_ADMIN_OVERRIDE
sudo apt remove offgrid
```

Administrators with full system access can change package configuration or use recovery tools. OFFGRID is designed for voluntary limits.
