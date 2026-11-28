/* GNOME Shell 46, 50 and 51. Same bounded, private IPC schema as GNOME 42. */
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

const decoder = new TextDecoder('utf-8');
const encoder = new TextEncoder();
const ByteArray = {toString: bytes => decoder.decode(bytes), fromString: text => encoder.encode(text)};

export default class ForegroundObserver extends Extension {
    enable() {
        this._timer = 0;
        this._focusSignal = 0;
        this._sessionSignal = 0;
        this._lastError = null;
        this._directory = GLib.build_filenamev([GLib.get_user_runtime_dir(), 'offgrid']);
        this._file = Gio.File.new_for_path(GLib.build_filenamev([this._directory, 'foreground.json']));
        const [ok, bytes] = GLib.file_get_contents('/proc/sys/kernel/random/boot_id');
        if (!ok)
            throw new Error('OFFGRID cannot read the boot identifier');
        this._boot = ByteArray.toString(bytes).trim();
        this._focusSignal = global.display.connect('notify::focus-window', () => this._publish());
        this._sessionSignal = Main.sessionMode.connect('updated', () => this._publish());
        this._timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1000, () => {
            this._publish();
            return GLib.SOURCE_CONTINUE;
        });
        this._publish();
    }

    _privateDirectory(path) {
        const info = Gio.File.new_for_path(path).query_info('standard::type,unix::uid,unix::mode', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
        if (info.get_file_type() !== Gio.FileType.DIRECTORY)
            throw new Error('Unsafe OFFGRID runtime directory type');
        // The runtime root belongs to the login user; check the owner against it.
        const root = Gio.File.new_for_path(GLib.get_user_runtime_dir()).query_info('unix::uid', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
        if (info.get_attribute_uint32('unix::uid') !== root.get_attribute_uint32('unix::uid') || (info.get_attribute_uint32('unix::mode') & 0o077) !== 0)
            throw new Error('OFFGRID runtime directory must be private and user-owned');
    }

    _publish(forceLocked = false) {
        try {
            this._privateDirectory(GLib.get_user_runtime_dir());
            if (GLib.mkdir_with_parents(this._directory, 0o700) !== 0)
                throw new Error('Cannot create the OFFGRID runtime directory');
            this._privateDirectory(this._directory);
            const locked = forceLocked || Main.sessionMode.isLocked;
            const window = locked ? null : global.display.focus_window;
            const app = window ? Shell.WindowTracker.get_default().get_window_app(window) : null;
            const desktopId = app && !app.is_window_backed() ? app.get_id() : '';
            let pid = window ? Math.max(0, window.get_pid()) : 0;
            let startTime = '';
            if (pid > 0) {
                try {
                    const [ok, bytes] = GLib.file_get_contents(`/proc/${pid}/stat`);
                    if (!ok)
                        throw new Error('Process is no longer available');
                    const stat = ByteArray.toString(bytes);
                    startTime = stat.slice(stat.lastIndexOf(')') + 1).trim().split(/\s+/)[19];
                    if (!/^\d+$/.test(startTime))
                        throw new Error('Invalid focused process start time');
                } catch (_) {
                    pid = 0;
                    startTime = '';
                }
            }
            const observation = {
                schema_version: 1,
                pid,
                start_time: startTime,
                boot_id: this._boot,
                monotonic_ms: Math.floor(GLib.get_monotonic_time() / 1000),
                updated_at_ms: Date.now(),
                locked: Boolean(locked),
            };
            if (/^[a-zA-Z0-9._-]{1,192}\.desktop$/.test(desktopId))
                observation.desktop_id = desktopId;
            this._file.replace_contents(ByteArray.fromString(JSON.stringify(observation)), null, false,
                Gio.FileCreateFlags.PRIVATE | Gio.FileCreateFlags.REPLACE_DESTINATION, null);
            this._lastError = null;
        } catch (error) {
            if (this._lastError !== error.message) {
                console.error('OFFGRID foreground observation unavailable', error);
                this._lastError = error.message;
            }
        }
    }

    disable() {
        if (this._timer) GLib.source_remove(this._timer);
        if (this._focusSignal) global.display.disconnect(this._focusSignal);
        if (this._sessionSignal) Main.sessionMode.disconnect(this._sessionSignal);
        this._publish(true);
        try { this._file.delete(null); } catch (_) { /* Missing file is safe. */ }
        this._timer = this._focusSignal = this._sessionSignal = 0;
    }
}

