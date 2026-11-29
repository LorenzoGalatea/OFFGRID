# OFFGRID

## 1. What is OFFGRID?

<img src="frontend/public/offgrid-logo-v2.png" alt="OFFGRID logo" width="180">

OFFGRID helps you set limits on your own computer use. Use it to spend less time on social media, limit distracting apps, and block websites such as adult or gambling sites.

OFFGRID was built for people who want a simple way to manage several kinds of limits in one app. A system service keeps rules active when you close the app window. A delay gives you time to reconsider before switching off a rule.

## 2. How do I install it?

OFFGRID 7.4 has offline test kits for Ubuntu Desktop on 64-bit Intel and AMD computers. Download your kit from [GitHub Releases](https://github.com/LorenzoGalatea/OFFGRID/releases). In the local release bundle, the same files are in `release-v7.4`. Choose the archive for your Ubuntu release and use it in a virtual machine with the GNOME desktop.

| Ubuntu Desktop | Archive |
| --- | --- |
| 22.04 LTS | `OFFGRID-VM-Ubuntu22-amd64-v7.4.tar.gz` |
| 24.04 LTS | `OFFGRID-VM-Ubuntu24-amd64-v7.4.tar.gz` |
| 26.04 LTS and 26.10 | `OFFGRID-VM-Ubuntu26-amd64-v7.4.tar.gz` |

Take a VM snapshot before installing. Open a terminal in the download folder and run the following commands as your normal desktop user. This example uses the Ubuntu 22.04 kit. For Ubuntu 24 or 26, use its archive and extracted folder instead.

```sh
tar -xzf OFFGRID-VM-Ubuntu22-amd64-v7.4.tar.gz
cd OFFGRID-VM-Ubuntu22-amd64-v7.4
sha256sum -c SHA256SUMS && bash install.sh
```

Type **INSTALL** when asked, then enter your administrator password. The installer selects the packages and GNOME extension for your Ubuntu version. If prompted, sign out and back in before opening **OFFGRID** from the applications menu. The kit includes a setup guide in `README.html` and a VM test checklist in `ACCEPTANCE.md`.

## 3. What are the main features?

- **Time & breaks** sets daily limits for selected apps and schedules an evening break. Daily limits count time when a supported app is in the foreground. Evening Break uses verified Internet time and needs a connection after each boot.
- **Workstation** lets you choose which apps to allow while you focus. It blocks other recognised apps while it is active. Daily limits can still apply to the apps you allow.
- **Web filter** blocks adult sites when you enable the adult list. Add your own domains to block gambling sites, social media, or other sites. OFFGRID also applies SafeSearch where supported. Restart your browser after applying the filter and check its coverage.
- **Password handler** stores passwords in an encrypted vault. Use your Linux Login keyring or a separate master passphrase. When the vault is locked, request an unlock, wait for the chosen delay, and confirm before opening it.
- **Settings** lets you turn on **Protected installation removal** and choose a delay from one minute to 24 hours. In 7.4, this setting also blocks package updates, reinstalls, and downgrades while it is active.

## 4. How do I uninstall or update it?

### Uninstall

You can remove OFFGRID with APT when **Protected installation removal** is off.

```sh
sudo apt remove offgrid
```

If it is on, open **Settings → Protected installation removal**. Select **Request removal**, wait for the countdown, then select **Confirm removal authorization**. Prepare and remove the package within the five-minute authorization window.

```sh
sudo /usr/libexec/offgrid/removal-coordinator prepare && sudo apt remove offgrid
```

Package removal keeps your policy and encrypted vault for a later reinstall.

### Update or reinstall

Take a VM snapshot, close OFFGRID, and open a terminal in the extracted kit for your Ubuntu version. When protection is off, you can install the new package directly. You can also update directly from 7.3 to 7.4 with protection on. This first update installs the package guard and preserves your current removal protection.

Once 7.4 is installed, an active **Protected installation removal** setting requires you to complete the protected removal steps above before installing another version. After removal, use the `.deb` from the kit for the version you want. Use the same command below and replace the package filename if needed.

```sh
sha256sum -c SHA256SUMS &&
  sudo dpkg --install app/offgrid_0.1.0+protection7.4_amd64.deb &&
  bash foreground/install-extension.sh --update
```

Sign out and back in if the extension installer asks you to. If you use the web filter, select **Apply system filter** and fully restart your browser.

## 5. How do I test the update block?

1. Install OFFGRID 7.4 in a disposable VM and take a snapshot. Keep the matching kit available.
2. Open **Settings → Protected installation removal**. Choose a one-minute delay, tick the consent box, select **Enable delayed removal protection**, and authenticate. Check that the status says **protected**.
3. Try to reinstall the package from a terminal in the extracted kit.

   ```sh
   sudo dpkg --install app/offgrid_0.1.0+protection7.4_amd64.deb
   ```

4. Check that the command fails with **OFFGRID updates are blocked while Protected installation removal is active**. Confirm that OFFGRID still opens and the status still says **protected**. Use the command below to check that 7.4 is still installed.

   ```sh
   dpkg-query -W -f='${Status} ${Version}\n' offgrid
   ```

5. Restore the snapshot from before you enabled protection. Run the same reinstall and check that it succeeds. To test a downgrade or an update, repeat the protected test with an older or newer compatible OFFGRID package and look for the same refusal.
