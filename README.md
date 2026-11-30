# OFFGRID

<img src="frontend/public/offgrid-logo-v2.png" alt="OFFGRID logo" width="180">

## What is OFFGRID?

OFFGRID is an app and website blocker built for Ubuntu Desktop. Use it to spend less time on social media, block adult or gambling sites, and keep distracting apps out of the way while you work.

OFFGRID is built for quick, everyday use. A local Rust service enforces your rules: Set daily app limits, schedule an evening break, and use Workstation to keep only the apps you need for a task. You can also filter websites and lock an encrypted password vault.

Most app blockers and screen time management tools are easy to bypass, resource-heavy, and lack essential features. OFFGRID, on the other hand, is fast, lightweight and offers a comprehensive set of features. It includes a timer that delays the removal of restrictions, uninstall protection, and limits designed to be difficult to bypass.
**The timer gives an impulse time to pass.** When you want to lift an active block, request an unlock and wait for the delay you chose. The rule stays active until you go back and confirm, even after the countdown ends. This gives you a chance to change your mind before the block is lifted.

## Install

Download the kit for your Ubuntu version. Extract the `.tar.gz` file, open a terminal in the extracted folder, and run the installer. [Downloads](https://github.com/LorenzoGalatea/OFFGRID/releases)

```sh
bash install.sh
```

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

### Foreground tracking unavailable problem

If OFFGRID reports **Foreground tracking unavailable**, foreground usage is paused. Open a terminal in the same GNOME desktop account that uses OFFGRID and run this command without `sudo`:

```sh
gnome-extensions enable offgrid-foreground@offgrid.local
```

Check that extensions are enabled in the GNOME **Extensions** app. If GNOME cannot find the observer or the warning persists, open a terminal in the extracted OFFGRID kit and run this command without `sudo`:

```sh
bash foreground/install-extension.sh --update
```

Sign out of GNOME and back in. Open OFFGRID and check for **Application control active**.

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

OFFGRID is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). [Licensing notice](NOTICE)

## Release downloads

Run **Release download counts** from the Actions tab and open the run summary to see the download count for each installer. The count includes repeat downloads and measures file downloads. [Release download counts](https://github.com/LorenzoGalatea/OFFGRID/actions/workflows/release-downloads.yml)

## Contributors

- Project maintainer. [LorenzoGalatea](https://github.com/LorenzoGalatea)
- AI-assisted development, testing, and documentation. [OpenAI Codex](https://github.com/openai/codex)
