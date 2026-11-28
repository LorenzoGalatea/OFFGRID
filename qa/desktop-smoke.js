// Runs only inside the separate QA executable, against a disposable service.
(async () => {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const waitFor = async (predicate) => {
    const end = Date.now() + 12000;
    while (Date.now() < end) {
      if (predicate()) return;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error(`Timed out waiting for React content: ${predicate.toString()}`);
  };
  const report = (pass, detail) => location.assign(`offgrid-smoke://${pass ? 'pass' : 'fail'}/?detail=${encodeURIComponent(detail)}`);
  try {
    await waitFor(() => document.querySelector('h1') && document.body.textContent.includes('Service connected'));
    await waitFor(() => [...document.images].some(image => image.src.endsWith('/offgrid-logo-v2.png') && image.naturalWidth > 0));
    const invoke = window.__TAURI_INTERNALS__.invoke;
    const initial = await invoke('offgrid_request', {request: {action: 'snapshot'}});
    assert(initial.ok && initial.data.schema_version === 1, 'Invalid IPC snapshot');
    assert(initial.data.policy.app_limits.every(rule => !rule.enabled) && !initial.data.pending.length, 'Empty test state required');
    assert(initial.data.diagnostics.enforcement_available === false, 'Enforcement unexpectedly enabled');
    assert(document.querySelectorAll('.app-card').length === 0, 'Application cards not rendered');
    for (const label of ['Time & breaks', 'Workstation', 'Web filter', 'Password handler', 'Settings', 'Overview']) {
      const button = [...document.querySelectorAll('.nav-item')].find(element => element.textContent.includes(label));
      assert(button, `Missing navigation: ${label}`);
      button.click();
      await waitFor(() => document.querySelector('.nav-item.selected')?.textContent.includes(label));
      assert(document.querySelector('h1'), `Missing page content: ${label}`);
      if (label === 'Workstation') {
        const panel = document.querySelector('.workstation-panel');
        assert(panel, 'Missing dedicated Workstation page');
        const picker = panel.querySelector('details.workstation-picker');
        assert(picker && !picker.open, 'Workstation picker should start collapsed');
        picker.querySelector('summary').click();
        assert(picker.open, 'Workstation dropdown did not open');
        const options = panel.querySelector('.workstation-options');
        assert(options && getComputedStyle(options).overflowY === 'auto', 'Workstation dropdown is not scrollable');
        assert(panel.textContent.includes('Checked = allowed'), 'Selection meaning missing');
      }
      if (label === 'Settings') {
        assert(!document.querySelector('.workstation-panel'), 'Workstation still inside Settings');
        assert(!document.body.textContent.includes('Legacy policy delay'), 'Legacy delay section is still visible');
        assert(!document.querySelector('.delay-input'), 'Obsolete settings timer is still visible');
      }
      if (label === 'Password handler') {
        assert(initial.data.password_handler_available, 'Password handler service contract missing');
        assert(document.querySelectorAll('.password-handler textarea').length === 1, 'Expected one multiline password container');
        assert(!document.body.textContent.includes('Add another password'), 'Per-password controls still visible');
        assert(document.querySelectorAll('.password-handler .delay-input').length === 1, 'Expected one delay for the entire password list');
        assert(!document.querySelector('.master-input'), 'New lists should use the encrypted keyring by default');
        let refused=false;
        try { await invoke('offgrid_password_request',{request:{action:'store',entries:[{title:'Fixture',password:'fixture'}],unlock_delay_minutes:1}}); }
        catch { refused=true; }
        assert(refused, 'Missing isolated keyring must refuse plaintext fallback');
        const stored = await invoke('offgrid_request', {request: {action:'store_passwords',
          master_password:'disposable smoke master passphrase', entries:[{title:'Smoke fixture',password:'disposable fixture secret'}],unlock_delay_minutes:1}});
        assert(stored.ok && stored.data.passwords_stored, 'Encrypted vault IPC save failed');
        assert(!stored.data.revealed_passwords && !stored.data.password_vault, 'Vault leaked into ordinary snapshot');
        const denied = await invoke('offgrid_request', {request:{action:'read_passwords',master_password:'disposable smoke master passphrase'}});
        assert(!denied.ok, 'Locked vault returned secrets');
        await waitFor(() => document.body.textContent.includes('Passwords locked.'));
        assert(!document.body.textContent.includes('disposable fixture secret'), 'Secret visible while locked');
      }

      if (label === 'Time & breaks') {
        const zone=document.querySelector('.timezone-field select');
        assert(zone && initial.data.timezones.includes('America/New_York') && initial.data.timezones.includes('America/Los_Angeles'), 'International timezone choices missing');
        assert(zone.value === initial.data.policy.evening.timezone, 'Selected setup timezone differs from the service');
      }
      if (label === 'Time & breaks' && initial.data.applications.length) {
        const picker=document.querySelector(".app-picker details");
        assert(picker && !picker.open, "Application picker should start collapsed");
        picker.querySelector("summary").click();
        assert(!document.body.textContent.includes("Website daily limits"), "Removed website timer is still visible");
        const candidate = initial.data.applications.find(app => app.supported);
        assert(candidate, 'No supported catalogue app');
        const add = [...document.querySelectorAll('button')].find(button => button.getAttribute('aria-label') === `Add ${candidate.name}`);
        assert(add && !add.disabled, 'App picker unavailable');
        add.click();
        await waitFor(() => [...document.querySelectorAll('button')].some(button => button.getAttribute('aria-label') === `Remove ${candidate.name}`));
        const save = [...document.querySelectorAll('button')].find(button => button.textContent.trim() === 'Save and activate');
        assert(save && !save.disabled, 'Catalogue save unavailable');
        save.click();
        await waitFor(() => document.body.textContent.includes('Settings synchronized'));
        const persisted = await invoke('offgrid_request', {request: {action: 'snapshot'}});
        assert(persisted.data.policy.app_limits.some(rule => rule.id === candidate.id), 'Added app not persisted');
      }
    }
    const policy = (await invoke('offgrid_request', {request: {action: 'snapshot'}})).data.policy;
    const brand = document.querySelector('.wordmark').getBoundingClientRect();
    const nav = document.querySelector('nav').getBoundingClientRect();
    assert(nav.top >= brand.bottom + 20, 'Navigation overlaps the logo');
    policy.app_limits.push({id:'telegram',enabled:true,daily_limit_minutes:60,unlock_delay_minutes:30});

    const saved = await invoke('offgrid_request', {request: {action: 'save_policy', policy}});
    assert(saved.ok, 'IPC save failed');
    const pending = await invoke('offgrid_request', {request: {action: 'request_unlock', scope: 'telegram'}});
    assert(pending.ok && pending.data.pending[0].remaining_seconds > 0, 'Timer not registered');
    const early = await invoke('offgrid_request', {request: {action: 'confirm_unlock', request_id: pending.data.pending[0].id}});
    assert(!early.ok, 'Early unlock accepted');
    await waitFor(() => document.body.textContent.includes('Unlock in'));
    const confirm = [...document.querySelectorAll('button')].find(button => button.textContent === 'Confirm unlock');
    assert(confirm?.disabled, 'UI allows early confirmation');
    assert(!document.querySelector('[role="alert"]'), 'Visible UI error');
    const cancel=[...document.querySelectorAll('button')].find(button=>button.textContent==='Cancel countdown');
    assert(cancel&&!cancel.disabled,'Countdown cancellation unavailable');cancel.click();
    await waitFor(()=>document.body.textContent.includes('No pending requests'));
    const cancelled=await invoke('offgrid_request',{request:{action:'snapshot'}});
    assert(cancelled.data.policy.app_limits.find(rule=>rule.id==='telegram').enabled,'Cancellation removed the lock');
    const restarted=await invoke('offgrid_request',{request:{action:'request_unlock',scope:'telegram'}});
    assert(restarted.data.pending[0].id!==pending.data.pending[0].id && restarted.data.pending[0].remaining_seconds===30*60,'Cancellation did not restore the original full wait');
    // UI-only offline fixture in the separate QA executable. The real temporary
    // service keeps enforcement disabled; no personal app or network is changed.
    try {
      await invoke('offgrid_request', {request:{action:'snapshot'},simulateTimeOutage:true});
      await waitFor(() => document.querySelector('[role="alertdialog"]'));
      const dialog = document.querySelector('[role="alertdialog"]');
      assert(dialog.textContent.includes('Internet connection required'), 'Offline time popup missing');
      assert(dialog.textContent.includes('Wi-Fi or network settings'), 'Network recovery guidance missing');
      assert(document.activeElement === dialog, 'Offline popup did not receive keyboard focus');
      [...dialog.querySelectorAll('button')].find(button => button.textContent === 'Got it').click();
      await waitFor(() => !document.querySelector('[role="alertdialog"]'));
      assert([...document.querySelectorAll('[role="status"]')].some(node => node.textContent.includes('Internet time is not verified')), 'Acknowledgement removed the restriction notice');
    } finally { await invoke('offgrid_request', {request:{action:'snapshot'},simulateTimeOutage:false}); }
    report(true, 'Logo, catalogue, six pages, real IPC, vault, timers and offline time popup fixture');
  } catch (error) {
    report(false, error instanceof Error ? error.message : String(error));
  }
})();
