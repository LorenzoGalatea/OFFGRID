# OFFGRID 7.4 VM test checklist

Run these checks in disposable Ubuntu Desktop amd64 guests. Use the Ubuntu 22 kit for 22.04, the Ubuntu 24 kit for 24.04, and the Ubuntu 26 kit for 26.04 and 26.10. Take a snapshot before installation and another before enabling removal protection.

## Clean installation

- [ ] Record the Ubuntu version, GNOME version, kernel, session type, and archive checksum.
- [ ] Verify the outer checksum and the extracted `SHA256SUMS`.
- [ ] Run `bash install.sh` as the desktop user. Confirm preflight shows the exact Ubuntu release and GNOME profile before asking for consent.
- [ ] Try an offline installation. Verify the installer selects packages for that Ubuntu release and keeps installed package versions. If it needs a compatible online dependency, confirm the default is to cancel.
- [ ] Type **INSTALL** and authenticate. Check that prompts are in English and the administrator password is absent from `installation.log`.
- [ ] Launch OFFGRID from the applications menu. Check that the service is connected, the observer is active, the vault and rules are empty, and removal protection says **unprotected**.

## Application features

- [ ] Set a short daily quota for a disposable app. Check that time counts only in the foreground. Confirm the app is restricted when the quota ends and can be reopened after the unlock delay and confirmation.
- [ ] Set a short Evening Break and verify the schedule in the saved timezone. Test with verified Internet time and check its status after an offline reboot.
- [ ] Activate Workstation with one allowed app. Check that another recognised test app is blocked. Confirm other app limits still apply and that the unlock takes effect only after confirmation.
- [ ] Add a harmless test domain to Web filter. Apply the system filter, fully restart a managed browser, and confirm the domain is blocked. Record the browser and verify SafeSearch where supported.
- [ ] Save dummy passwords using the Linux Login keyring and a separate master passphrase in separate trials. Check that the vault can be opened after the timer and confirmation. Check that leaving the window hides displayed passwords.

## Upgrade from 7.3 to 7.4

- [ ] Start with a working 7.3 installation. Save a harmless policy and dummy vault, enable removal protection, and start a countdown. Record the saved delay and state.
- [ ] Install the 7.4 package from the matching kit. Update the GNOME observer. Confirm that the package is 7.4, the guard is installed, protection is still active, and the policy, vault, and pending countdown were retained.

## Verify the 7.4 package guard

- [ ] With an unprotected 7.4 installation, run `sudo dpkg --install app/offgrid_0.1.0+protection7.4_amd64.deb` from the extracted kit. Confirm the reinstall succeeds.
- [ ] In **Settings → Protected installation removal**, set a one-minute delay, tick the consent box, enable protection, and authenticate. Confirm the status says **protected**.
- [ ] Run the same reinstall command. It must fail with **OFFGRID updates are blocked while Protected installation removal is active**.
- [ ] Repeat with a copy of the same package under a different filename. A rename must not change the result. Repeat with a compatible earlier and later OFFGRID package if available.
- [ ] Repeat the reinstall test with `sudo apt install --reinstall ./app/offgrid_0.1.0+protection7.4_amd64.deb`. An APT error must include the same OFFGRID refusal from dpkg.
- [ ] Verify `dpkg-query -W -f='${Status} ${Version}\n' offgrid` still reports `ok installed` and version `0.1.0+protection7.4`. Reopen OFFGRID and check that protection and policy are still active.
- [ ] Install an unrelated harmless package in a separate transaction. Check that the OFFGRID guard does not block it.

## Removal and reinstall

- [ ] With protection active, direct `sudo apt remove offgrid` is refused. Check that OFFGRID still opens.
- [ ] Request removal. The UI must refuse early confirmation. After the timer expires, check that package removal and reinstall are still refused without authorization and completed removal.
- [ ] Confirm removal authorization. Run `sudo /usr/libexec/offgrid/removal-coordinator prepare && sudo apt remove offgrid` within five minutes. Check that owned web settings are cleaned up and private policy and vault are kept.
- [ ] Reinstall with the same package command after removal. Check that OFFGRID opens and the retained policy, vault, and removal protection are available.
- [ ] Restore the unprotected snapshot. Confirm `sudo apt remove offgrid` succeeds without a countdown. Save the output and record the result for this guest.
