# OFFGRID

<img src="frontend/public/offgrid-logo-v2.png" alt="OFFGRID logo" width="180">

## What is OFFGRID?

OFFGRID is an app and website blocker built for Ubuntu Desktop. Use it to spend less time on social media, block adult or gambling sites, and keep distracting apps out of the way while you work.

OFFGRID is built for quick, everyday use. A local Rust service enforces your rules in the background, even when you close the window. Set daily app limits, schedule an evening break, and use Workstation to keep only the apps you need for a task. You can also filter websites and lock an encrypted password vault.

Cold Turkey's desktop blocker targets Windows and macOS, AppBlock focuses on phones and browsers, and DigitalZen also supports Ubuntu. OFFGRID pairs a timed password vault with an optional Ubuntu package guard. That guard makes it harder to get around your limits through ordinary uninstall commands, updates, or even a same-version reinstall. [Cold Turkey](https://getcoldturkey.com/download/) · [AppBlock](https://appblock.app/) · [DigitalZen](https://www.digitalzen.app/platforms/)

**The timer gives an impulse time to pass.** When you want to lift an active block, request an unlock and wait for the delay you chose. The rule stays active until you go back and confirm, even after the countdown ends. This gives you a chance to change your mind before the block is lifted.

## Install

OFFGRID targets Ubuntu Desktop **26.10, 26.04 LTS, 24.04 LTS, and 22.04 LTS** with GNOME on 64-bit Intel and AMD computers.

For a first installation, download **OFFGRID Ubuntu Desktop** and its `.sha256` file. Verify the archive, extract it, and run the installer as the desktop user. The same installer selects the correct dependencies for each supported Ubuntu release and uses signed Ubuntu repositories, so setup needs an internet connection. [Downloads](https://github.com/LorenzoGalatea/OFFGRID/releases)

```sh
sha256sum -c OFFGRID-Ubuntu-Desktop-amd64-v7.4.1.tar.gz.sha256 &&
  tar -xzf OFFGRID-Ubuntu-Desktop-amd64-v7.4.1.tar.gz &&
  cd OFFGRID-Ubuntu-Desktop-amd64-v7.4.1 &&
  bash install.sh
```

Type **INSTALL** when prompted and enter your administrator password. Sign out and back in if asked, then open **OFFGRID** from the applications menu.

If OFFGRID is already installed on your computer, follow [Update or reinstall](#update-or-reinstall).

## Main features

- **Time & breaks** sets daily limits for selected apps and schedules an evening break. Time counts while a supported app is in the foreground. Evening Break uses verified Internet time and needs a connection after each boot.
- **Workstation** lets you pick the apps you need and blocks other recognised apps while you work. Daily limits can still apply to allowed apps.
- **Web filter** can block adult sites from a built-in list. Add domains for gambling, social media, or other sites you want to avoid. SafeSearch is available where supported.
- **Password handler** stores credentials in an encrypted vault. Use the Linux Login keyring or a separate master passphrase. To open a locked vault, wait for its unlock timer and confirm.
- **Settings** lets you enable **Protected installation removal** and choose a delay from one minute to 24 hours. Since 7.4, this also blocks package upgrades, reinstalls, and downgrades while protection is active.

## Uninstall or update

### Uninstall

When **Protected installation removal** is off, run:

```sh
sudo apt remove offgrid
```

When protection is on, go to **Settings → Protected installation removal** and select **Request removal**. Wait for the timer, then select **Confirm removal authorization**. Run these commands within the five-minute authorization window:

```sh
sudo /usr/libexec/offgrid/removal-coordinator prepare && sudo apt remove offgrid
```

Removal keeps your saved rules and encrypted vault for a later reinstall.

### Update or reinstall

Close OFFGRID. Download the standalone `.deb` and its `.sha256` file to the same folder. Open a terminal in that folder. [Package downloads](https://github.com/LorenzoGalatea/OFFGRID/releases)

You can install a package directly while removal protection is off. The first update **from 7.3** to a release with the package guard also works with protection on. It keeps your saved settings and protection state.

When **7.4 or later** is installed and protection is active, complete the [protected removal](#uninstall) before updating, reinstalling, or downgrading. Then install the package for the version you want. For 7.4.1, run:

```sh
sha256sum -c offgrid_0.1.0+protection7.4.1_amd64.deb.sha256 &&
  sudo dpkg --install ./offgrid_0.1.0+protection7.4.1_amd64.deb
```

If your release includes a GNOME observer update, follow the extension steps in its setup guide. If you use the web filter, select **Apply system filter** in OFFGRID and restart your browser.

## License

New OFFGRID-owned changes from version 7.4.1 onward are source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Material already released under Apache 2.0 keeps those terms. [Licensing notice](NOTICE)
