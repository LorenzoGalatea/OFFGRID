# OFFGRID 7.4.1 installation guide

This installer sets up OFFGRID on Ubuntu Desktop with GNOME on 64-bit Intel or AMD computers. It includes the application, GNOME extension, and adult blocklist. You need an administrator password. The standard download uses signed Ubuntu repositories for dependencies, so setup needs an internet connection.

| Ubuntu Desktop amd64 | GNOME Shell |
| --- | --- |
| 26.10 | 51 |
| 26.04 LTS | 50 |
| 24.04 LTS | 46 |
| 22.04 LTS | 42 |

## 1. Check the archive

Put the archive and its `.sha256` file in the same folder. Open a terminal in that folder and run:

```sh
sha256sum -c OFFGRID-Ubuntu-Desktop-amd64-v7.4.1.tar.gz.sha256 &&
  tar -xzf OFFGRID-Ubuntu-Desktop-amd64-v7.4.1.tar.gz &&
  cd OFFGRID-Ubuntu-Desktop-amd64-v7.4.1 &&
  sha256sum -c SHA256SUMS
```

Proceed after both checks pass. If a check fails, download a new copy.

## 2. Install on Ubuntu Desktop

Run the installer from the extracted folder as the desktop user who will use OFFGRID.

```sh
bash install.sh
```

The installer shows the Ubuntu and GNOME versions. Type **INSTALL** to approve the listed changes. Enter your administrator password when sudo prompts for it.

Setup installs missing dependencies for your Ubuntu release and keeps the versions of packages already on your computer. If the dependency plan needs to change an installed package or remove one, setup stops. Keep the log if setup stops.

The installer enables the GNOME observer for your account. If asked, sign out and back in. Open **OFFGRID** from the applications menu. All limits and delayed removal start off.

## 3. Set and test limits

Save your work before activating rules. OFFGRID can close apps when a limit applies.

- **Time & breaks** lets you set daily limits for supported apps and schedule an evening break. Check that foreground tracking is active before timing an app. The evening schedule uses verified Internet time in your chosen timezone. It needs a connection after each boot.
- **Workstation** allows the apps you check and blocks other recognised apps during a focus session. Use a disposable test app to check enforcement. Recovery components remain available.
- **Web filter** lets you enable the adult blocklist and add sites or domains, including social media or gambling sites. Select **Apply system filter**, then fully exit and restart your browser. Check which browsers and SafeSearch endpoints the app reports and test coverage on your computer.
- **Password handler** stores an encrypted password list. Use the Linux Login keyring or set a separate master passphrase. Keep a recovery copy of your passphrase or keyring outside OFFGRID. Use dummy passwords for testing.

For an active rule, select **Request unlock**, wait for the timer to end, and select **Confirm unlock**. Test each rule independently because several rules can restrict the same app.

## 4. Update or reinstall

Close the OFFGRID window. Open a terminal in the extracted kit and check the installed package.

```sh
dpkg-query -W -f='${Status} ${Version}\n' offgrid
```

When **Protected installation removal** is off, install the new package directly. You can also install the first release with a package guard over 7.3 with protection on. This one-time update installs the guard and preserves the current protection, policy, timers, and encrypted vault. Finish or roll back any in-progress removal transaction first.

Once 7.4 is installed, direct updates, reinstalls, and downgrades are blocked while protection is active. Complete the protected removal in the next section and then install the desired package from its kit. Use the first-install script on a computer with no existing OFFGRID setup. Use the package directly for an update or to reinstall over retained state.

```sh
sha256sum -c SHA256SUMS &&
  sudo dpkg --install app/offgrid_0.1.0+protection7.4.1_amd64.deb &&
  bash foreground/install-extension.sh --update
```

Sign out and back in if the extension installer asks. If the web filter was active, select **Apply system filter** and fully restart the browser.

## 5. Uninstall

When **Protected installation removal** is off, use normal APT removal.

```sh
sudo apt remove offgrid
```

To enable protection, open **Settings → Protected installation removal**. Choose a delay from one minute to 24 hours. Tick the consent box, select **Enable delayed removal protection**, and authenticate. The delay and enabled state are saved.

For protected removal, select **Request removal** in Settings, wait for the countdown, then select **Confirm removal authorization**. Prepare removal and remove the package during the five-minute authorization window.

```sh
sudo /usr/libexec/offgrid/removal-coordinator prepare && sudo apt remove offgrid
```

Package removal keeps the policy, encrypted vault, counters, and recovery journals. You can disable or remove the GNOME extension from your account after uninstalling.

## 6. Troubleshooting

### Foreground tracking unavailable

Sign in to GNOME as the user who uses OFFGRID. Check the observer state and enable it if needed.

```sh
gnome-extensions info offgrid-foreground@offgrid.local
gnome-extensions enable offgrid-foreground@offgrid.local
```

If GNOME cannot find the extension, run `bash foreground/install-extension.sh --update` from the extracted kit. Sign out and back in if prompted. If the issue continues, check that the GNOME Extensions app has extensions enabled and review the user journal.

```sh
journalctl --user -b -o cat /usr/bin/gnome-shell | grep -i -A 3 offgrid | tail -30
```

### Installation or removal interrupted

Keep `installation.log` and the recovery journals. If a first install leaves the package partly configured, restore a backup or follow administrator recovery. Avoid deleting the configuration or private state to retry.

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
