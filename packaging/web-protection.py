#!/usr/bin/python3 -I
"""Reviewable system web policy helper. --apply requires explicit admin execution.

No daemon, no browser automation, no downloads, no TLS interception.
The CLI never accepts alternate filesystem roots; a temporary root is available
only through the Python functions for tests.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import fcntl
import hashlib
import http.client
import subprocess
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import tempfile
import time
from typing import Callable
import uuid

BEGIN = "# BEGIN OFFGRID WEB PROTECTION v1"
END = "# END OFFGRID WEB PROTECTION v1"
STATUS_PATH = "/var/lib/offgrid/web-status.json"
ADULT_PATH = "/usr/local/share/offgrid/adult-domains.txt"
GOOGLE_DOMAINS = (
    "google.com", "google.it", "google.co.uk", "google.fr", "google.de",
    "google.es", "google.pt", "google.nl", "google.be", "google.ch",
    "google.at", "google.ie", "google.ca", "google.com.au", "google.co.nz",
    "google.co.in", "google.com.br", "google.com.mx", "google.co.jp",
)
# Native browser paths only. Snap/Flatpak policy integration is not assumed.
BROWSERS = {
    "Google Chrome": (("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/opt/google/chrome/chrome"),
                      "/etc/opt/chrome/policies/managed/offgrid.json"),
    "Chromium": (("/usr/bin/chromium",), "/etc/chromium/policies/managed/offgrid.json"),
    "Brave": (("/usr/bin/brave-browser", "/opt/brave.com/brave/brave"),
              "/etc/brave/policies/managed/offgrid.json"),
    "Microsoft Edge": (("/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable", "/opt/microsoft/msedge/msedge"),
                       "/etc/opt/edge/policies/managed/offgrid.json"),
}
FIREFOX_POLICY_PATH = "/etc/firefox/policies/policies.json"
KNOWN_POLICY_PATHS = frozenset(value[1] for value in BROWSERS.values()) | {FIREFOX_POLICY_PATH}
LOCAL_PROXY = "127.0.0.1:38181"
MAX_STDIN = 300_000
MAX_HOSTS = 64 * 1024 * 1024
MAX_ADULT_BYTES = 16 * 1024 * 1024
MAX_ADULT_DOMAINS = 200_000


class PolicyError(ValueError):
    """Policy, ownership, or consistency validation failed."""


@dataclass(frozen=True)
class SystemPaths:
    root: Path = Path("/")
    owner_uid: int = 0

    def path(self, absolute: str) -> Path:
        if not absolute.startswith("/") or ".." in Path(absolute).parts:
            raise PolicyError("Invalid internal path.")
        return self.root / absolute.lstrip("/")


@dataclass
class FileSnapshot:
    data: bytes
    mode: int
    uid: int
    gid: int
    atime_ns: int
    mtime_ns: int
    xattrs: dict[str, bytes]


def normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise PolicyError("Each domain must be a string.")
    domain = value.strip().rstrip(".").lower()
    if len(domain) > 253 or "." not in domain:
        raise PolicyError("Use ASCII/punycode DNS names, without URLs or IP addresses.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise PolicyError("IP addresses are not domain names.")
    labels = domain.split(".")
    if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
           for label in labels):
        raise PolicyError("Invalid domain: URLs, paths, wildcards and control characters are forbidden.")
    # Do not let a custom block shadow local system names or our resolver target.
    if domain.endswith((".localhost", ".local", ".invalid")) or domain == "forcesafesearch.google.com":
        raise PolicyError("Local or reserved domain not allowed.")
    return domain


def validate_policy(raw: object) -> dict:
    keys = {"enabled", "adult_content", "safe_search", "domains", "unlock_delay_minutes"}
    if not isinstance(raw, dict) or set(raw) != keys:
        raise PolicyError("Invalid web policy fields.")
    for key in ("enabled", "adult_content", "safe_search"):
        if type(raw[key]) is not bool:
            raise PolicyError(f"{key} must be a boolean.")
    delay = raw["unlock_delay_minutes"]
    if type(delay) is not int or not 1 <= delay <= 1440:
        raise PolicyError("The delay must be between 1 and 1440 minutes.")
    domains = raw["domains"]
    if not isinstance(domains, list) or len(domains) > 1000:
        raise PolicyError("At most 1000 custom domains are allowed.")
    result = dict(raw)
    result["domains"] = sorted(set(normalize_domain(domain) for domain in domains))
    if result["enabled"] and not result["safe_search"]:
        raise PolicyError("An enabled web policy requires SafeSearch.")
    return result


def _secure_components(paths: SystemPaths, target: Path, *, include_target: bool = False) -> None:
    """Reject links and writable/unowned directory ancestors under the fixed root."""
    try:
        relative = target.relative_to(paths.root)
    except ValueError as error:
        raise PolicyError("Path outside the system root.") from error
    current = paths.root
    components = relative.parts if include_target else relative.parts[:-1]
    to_check = [current]
    for component in components:
        current = current / component
        to_check.append(current)
    for candidate in to_check:
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            break
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != paths.owner_uid or info.st_mode & 0o022:
            raise PolicyError(f"Unsafe directory: {candidate}")


def _mkdir(paths: SystemPaths, directory: Path) -> None:
    _secure_components(paths, directory, include_target=True)
    relative = directory.relative_to(paths.root)
    current = paths.root
    for component in relative.parts:
        current /= component
        try:
            info = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=0o755)
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != paths.owner_uid or info.st_mode & 0o022:
            raise PolicyError(f"Unsafe directory: {current}")


def _read(paths: SystemPaths, target: Path, max_size: int = MAX_HOSTS) -> FileSnapshot | None:
    _secure_components(paths, target)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise PolicyError(f"Cannot securely open {target}: {error}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != paths.owner_uid or info.st_mode & 0o022:
            raise PolicyError(f"Unsafe file: {target}")
        if info.st_size > max_size:
            raise PolicyError(f"File too large: {target}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(max_size + 1)
        if len(data) > max_size:
            raise PolicyError(f"File too large: {target}")
        attrs = {name: os.getxattr(fd, name) for name in os.listxattr(fd)}
        return FileSnapshot(data, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid,
                            info.st_atime_ns, info.st_mtime_ns, attrs)
    finally:
        os.close(fd)


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(paths: SystemPaths, target: Path, data: bytes, previous: FileSnapshot | None = None,
           *, restore_times: bool = False, mode: int = 0o644) -> None:
    _mkdir(paths, target.parent)
    fd, name = tempfile.mkstemp(prefix=".offgrid-web-", dir=target.parent)
    temporary = Path(name)
    try:
        os.fchmod(fd, previous.mode if previous else mode)
        if previous:
            current = os.fstat(fd)
            if (current.st_uid, current.st_gid) != (previous.uid, previous.gid):
                os.fchown(fd, previous.uid, previous.gid)
            for key, value in previous.xattrs.items():
                os.setxattr(fd, key, value)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
        if restore_times and previous:
            os.utime(fd, ns=(previous.atime_ns, previous.mtime_ns))
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temporary, target)
        _sync_directory(target.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _without_section(content: str) -> tuple[str, str | None]:
    lines = content.splitlines(keepends=True)
    beginnings = [i for i, line in enumerate(lines) if line.rstrip("\r\n") == BEGIN]
    endings = [i for i, line in enumerate(lines) if line.rstrip("\r\n") == END]
    if not beginnings and not endings:
        return content, None
    if len(beginnings) != 1 or len(endings) != 1 or beginnings[0] >= endings[0]:
        raise PolicyError("Damaged or duplicate OFFGRID markers in /etc/hosts; no changes applied.")
    start, end = beginnings[0], endings[0]
    return "".join(lines[:start] + lines[end + 1:]), "".join(lines[start:end + 1])


def _hash(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def _load_status(paths: SystemPaths) -> dict | None:
    snapshot = _read(paths, paths.path(STATUS_PATH), max_size=1_000_000)
    if snapshot is None:
        return None
    try:
        status = json.loads(snapshot.data)
    except (ValueError, UnicodeError) as error:
        raise PolicyError("Invalid OFFGRID web state; manual recovery required.") from error
    if not isinstance(status, dict) or status.get("manager") != "offgrid-web-v1":
        raise PolicyError("The state file is not owned by this helper.")
    owned = status.get("managed_files", {})
    if not isinstance(owned, dict) or not set(owned).issubset(KNOWN_POLICY_PATHS):
        raise PolicyError("Invalid managed file list.")
    if any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in owned.values() if isinstance(value, str)) or any(not isinstance(value, str) for value in owned.values()):
        raise PolicyError("Invalid managed file hashes.")
    return status


def installed_browsers(paths: SystemPaths) -> dict[str, str]:
    installed = {}
    for name, (binaries, policy_path) in BROWSERS.items():
        # Installation probes do not execute binaries or trust PATH.
        if any(paths.path(binary).is_file() for binary in binaries):
            installed[name] = policy_path
    if any(paths.path(binary).is_file() for binary in ("/usr/lib/firefox/firefox", "/opt/firefox/firefox")):
        installed["Firefox"] = FIREFOX_POLICY_PATH
    elif paths.path("/snap/firefox/current/usr/lib/firefox/firefox").is_file():
        installed["Firefox (Snap, connection required)"] = FIREFOX_POLICY_PATH
    return installed


def sandbox_warnings(paths: SystemPaths, local_proxy: bool = False) -> list[str]:
    warnings = []
    if paths.path("/snap/bin/brave").exists():
        warnings.append("Brave Snap is installed: its confinement has no verified host-policy access. Native Brave policies must not be reported as effective for that Snap.")
    if paths.path("/snap/bin/firefox").exists() or paths.path("/snap/firefox/current/usr/lib/firefox/firefox").is_file():
        warnings.append("Firefox Snap requires the firefox:etc-firefox system-files connection. Check snap connections firefox and verify about:policies after a full restart; no connection is changed by this helper.")
    warnings.append("Managed browsers use the local proxy before system VPN routing. Verify actual VPN egress, especially with split tunneling." if local_proxy else "Firefox DNS-over-HTTPS is disabled and locked. Existing Chrome encrypted-DNS settings are preserved; other supported native browsers may enforce system DNS. VPNs, proxies and other resolvers remain outside coverage.")
    return warnings


def _adult_domains(paths: SystemPaths) -> list[str]:
    snapshot = _read(paths, paths.path(ADULT_PATH), MAX_ADULT_BYTES)
    if snapshot is None:
        raise PolicyError(f"Adult filter unavailable: missing managed list {ADULT_PATH}.")
    try:
        text = snapshot.data.decode("utf-8")
    except UnicodeError as error:
        raise PolicyError("The adult list is not valid UTF-8.") from error
    result = []
    for line in text.splitlines():
        value = line.partition("#")[0].strip()
        if value:
            result.append(normalize_domain(value))
            if len(result) > MAX_ADULT_DOMAINS:
                raise PolicyError("The adult list exceeds 200000 domains.")
    if not result:
        raise PolicyError("The adult list is empty; filtering was not enabled.")
    return sorted(set(result))


def plan_policy(raw: object, paths: SystemPaths = SystemPaths(), *, local_proxy: bool = False) -> dict:
    policy = validate_policy(raw)
    browsers = installed_browsers(paths)
    operations = [{"path": "/etc/hosts", "operation": "replace_offgrid_section" if policy["enabled"] else "remove_offgrid_section"}]
    operations += [{"path": path, "operation": "write_managed_policy"} for path in browsers.values()] if policy["enabled"] else []
    operations += [{"path": STATUS_PATH, "operation": "write_status_after_success"}]
    warnings = ["SafeSearch supports Google and Bing through the managed local proxy, not every search engine." if local_proxy else "SafeSearch covers Google on the listed domains, not every search engine.",
                "Local proxy policies require browser restart and verification; unmanaged or confined browsers may remain outside coverage." if local_proxy else "Encrypted DNS, VPNs, proxies, caches and sandboxed browsers may bypass or delay hosts filtering.",
                "Removal requires administrator authorization and must be gated by the OFFGRID service timer."]
    ready = True
    adult_count = 0
    if policy["enabled"] and policy["adult_content"]:
        try:
            adult_count = len(_adult_domains(paths))
        except PolicyError as error:
            ready = False
            warnings.append(str(error))
    return {"schema_version": 1, "requires_admin": True, "ready": ready, "policy": policy,
            "operations": operations, "installed_native_browsers": [name for name in browsers if "Snap" not in name], "detected_browsers": list(browsers),
            "google_domains": list(GOOGLE_DOMAINS), "adult_domains_count": adult_count,
            "dns_lookup_on_apply": "forcesafesearch.google.com" if policy["enabled"] and policy["safe_search"] else None,
            "local_proxy": local_proxy and policy["enabled"], "proxy_address": LOCAL_PROXY if local_proxy and policy["enabled"] else None,
            "warnings": warnings + sandbox_warnings(paths, local_proxy)}


def resolve_safesearch() -> list[str]:
    try:
        records = socket.getaddrinfo("forcesafesearch.google.com", 443, type=socket.SOCK_STREAM)
    except OSError as error:
        raise PolicyError(f"SafeSearch resolution failed; no changes: {error}") from error
    by_version = {}
    for record in records:
        value = ipaddress.ip_address(record[4][0])
        if value.is_global:
            by_version.setdefault(value.version, str(value))
    if not by_version:
        raise PolicyError("SafeSearch resolution did not return valid global addresses.")
    return [by_version[key] for key in sorted(by_version)]


def _hosts_section(policy: dict, adult_domains: list[str], addresses: list[str]) -> str:
    if not policy["enabled"]:
        return ""
    blocked = set(policy["domains"]) | set(adult_domains)
    names = set(blocked) | {f"www.{domain}" for domain in blocked if not domain.startswith("www.")}
    safe_names = set(GOOGLE_DOMAINS) | {f"www.{domain}" for domain in GOOGLE_DOMAINS}
    if names & safe_names:
        raise PolicyError("Cannot block a Google domain used by the SafeSearch mapping.")
    lines = [BEGIN + "\n"]
    for domain in sorted(names):
        lines += [f"0.0.0.0 {domain}\n", f":: {domain}\n"]
    if policy["safe_search"]:
        if not addresses:
            raise PolicyError("Resolved SafeSearch addresses are missing.")
        for address in addresses:
            ip = ipaddress.ip_address(address)
            if not ip.is_global:
                raise PolicyError("SafeSearch address is not global.")
            for domain in sorted(safe_names):
                lines.append(f"{ip} {domain}\n")
    lines.append(END + "\n")
    return "".join(lines)


def _assert_no_conflicts(base: str, section: str) -> None:
    generated = set()
    for line in section.splitlines():
        if not line.startswith("#"):
            generated.update(line.split()[1:])
    for line in base.splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) > 1 and generated.intersection(fields[1:]):
            raise PolicyError("A managed domain already exists outside the OFFGRID hosts section; resolve the conflict before applying.")


def _backup_record(snapshot: FileSnapshot | None) -> object:
    if snapshot is None:
        return None
    return {"data_base64": base64.b64encode(snapshot.data).decode(), "mode": snapshot.mode,
            "uid": snapshot.uid, "gid": snapshot.gid, "atime_ns": snapshot.atime_ns, "mtime_ns": snapshot.mtime_ns,
            "xattrs_base64": {key: base64.b64encode(value).decode() for key, value in snapshot.xattrs.items()}}


def _apply_locked(raw: object, paths: SystemPaths, *, resolver: Callable[[], list[str]],
                  writer: Callable = _write, local_proxy: bool | None = None) -> dict:
    policy = validate_policy(raw)
    previous_status = _load_status(paths)
    previous_proxy = previous_status.get("proxy_mode_requested", previous_status.get("local_proxy", False)) if previous_status else False
    if type(previous_proxy) is not bool or (local_proxy is not None and type(local_proxy) is not bool):
        raise PolicyError("Invalid local proxy state.")
    proxy_requested = previous_proxy if local_proxy is None else local_proxy
    use_proxy = policy["enabled"] and proxy_requested
    previous_owned = previous_status.get("managed_files", {}) if previous_status else {}
    original_files = previous_status.get("original_policy_files", {}) if previous_status else {}
    if not isinstance(original_files, dict) or not set(original_files).issubset({FIREFOX_POLICY_PATH}):
        raise PolicyError("Invalid original policy file manifest.")
    original_files = dict(original_files)
    hosts_path = paths.path("/etc/hosts")
    hosts = _read(paths, hosts_path)
    if hosts is None:
        raise PolicyError("/etc/hosts does not exist; no changes applied.")
    try:
        base, old_section = _without_section(hosts.data.decode("utf-8"))
    except UnicodeError as error:
        raise PolicyError("/etc/hosts is not valid UTF-8; no changes applied.") from error
    if old_section is not None:
        if not previous_status or _hash(old_section) != previous_status.get("hosts_section_sha256"):
            raise PolicyError("The OFFGRID hosts section is unknown or was externally modified.")
    elif previous_status and previous_status.get("hosts_section_sha256"):
        raise PolicyError("The OFFGRID hosts section was externally removed; review recovery first.")

    if old_section is not None and previous_status.get("hosts_separator_added"):
        if not base.endswith("\n"):
            raise PolicyError("Inconsistent OFFGRID hosts separator.")
        base = base[:-1]
    installed = installed_browsers(paths)
    desired_policy_paths = set(installed.values()) if policy["enabled"] else set()
    # Collision checks occur before DNS and before any system writes.
    policy_snapshots = {}
    for absolute in sorted(KNOWN_POLICY_PATHS):
        if absolute == FIREFOX_POLICY_PATH and absolute not in desired_policy_paths and absolute not in previous_owned:
            continue  # An unrelated shared Firefox policy is not ours to inspect or replace.
        snapshot = _read(paths, paths.path(absolute), max_size=300_000)
        if snapshot is not None:
            expected = previous_owned.get(absolute)
            if expected is None and absolute == FIREFOX_POLICY_PATH and policy["enabled"] and absolute in desired_policy_paths:
                try:
                    document = json.loads(snapshot.data)
                    if not isinstance(document, dict) or not isinstance(document.get("policies", {}), dict):
                        raise ValueError("invalid policy object")
                except (ValueError, UnicodeError) as error:
                    raise PolicyError("Existing Firefox policies cannot be safely merged.") from error
                original_files[absolute] = base64.b64encode(snapshot.data).decode()
            elif expected is None or _hash(snapshot.data) != expected:
                raise PolicyError(f"Collision with an unowned or modified policy: {absolute}")
        elif absolute in previous_owned:
            raise PolicyError(f"OFFGRID policy externally removed: {absolute}")
        policy_snapshots[absolute] = snapshot

    adults = _adult_domains(paths) if policy["enabled"] and policy["adult_content"] else []
    addresses = resolver() if policy["enabled"] and policy["safe_search"] else []
    section = _hosts_section(policy, adults, addresses)
    _assert_no_conflicts(base, section)
    # Appending needs a newline boundary; preserve the original prefix on removal.
    separator = "\n" if section and base and not base.endswith(("\n", "\r")) else ""
    contents = base + separator + section
    if len(contents.encode()) > MAX_HOSTS:
        raise PolicyError("The generated hosts section exceeds the safe size limit.")
    browser_policy = {"ForceGoogleSafeSearch": policy["safe_search"], "DnsOverHttpsMode": "off", "URLBlocklist": policy["domains"]}
    encoded_policy = (json.dumps(browser_policy, indent=2, sort_keys=True) + "\n").encode()
    policy_contents = {path: encoded_policy for path in desired_policy_paths}
    # Do not expand the earlier Chrome approval to a new encrypted-DNS change.
    chrome_path = BROWSERS["Google Chrome"][1]
    if chrome_path in policy_contents:
        chrome_policy = {"ForceGoogleSafeSearch": policy["safe_search"], "URLBlocklist": policy["domains"]}
        previous_chrome = policy_snapshots.get(chrome_path)
        if previous_chrome:
            existing_chrome = json.loads(previous_chrome.data)
            if "DnsOverHttpsMode" in existing_chrome:
                chrome_policy["DnsOverHttpsMode"] = existing_chrome["DnsOverHttpsMode"]
        policy_contents[chrome_path] = (json.dumps(chrome_policy, indent=2, sort_keys=True) + "\n").encode()

    if use_proxy:
        for path in policy_contents:
            if path == FIREFOX_POLICY_PATH: continue
            settings = json.loads(policy_contents[path])
            settings.update({"ForceGoogleSafeSearch":policy["safe_search"],"DnsOverHttpsMode":"off","QuicAllowed":False,
                "ProxySettings":{"ProxyMode":"fixed_servers","ProxyServer":LOCAL_PROXY,"ProxyBypassList":"localhost;127.0.0.1;[::1]"}})
            policy_contents[path] = (json.dumps(settings,indent=2,sort_keys=True)+"\n").encode()

    if FIREFOX_POLICY_PATH in desired_policy_paths:
        original = original_files.get(FIREFOX_POLICY_PATH)
        document = json.loads(base64.b64decode(original, validate=True)) if original else {"policies": {}}
        firefox_policies = document.setdefault("policies", {})
        previous_dns = firefox_policies.get("DNSOverHTTPS", {})
        if not isinstance(previous_dns, dict):
            raise PolicyError("Existing Firefox DNSOverHTTPS policy must be an object.")
        firefox_policies["DNSOverHTTPS"] = dict(previous_dns, Enabled=False, Locked=True)
        if use_proxy:
            preferences = firefox_policies.get("Preferences", {})
            if not isinstance(preferences, dict):
                raise PolicyError("Existing Firefox Preferences policy must be an object.")
            # The Mozilla VPN preference works across the versions in which
            # the feature appeared, including before IPProtectionAvailable.
            firefox_policies["Preferences"] = {
                **preferences, "browser.ipProtection.enabled": {"Value": False, "Status": "locked"},
            }
            if "IPProtectionAvailable" in firefox_policies:
                firefox_policies["IPProtectionAvailable"] = False
            # An extension can make per-request proxy decisions. Block them
            # while the filter is active, including any prior per-ID exceptions.
            firefox_policies["ExtensionSettings"] = {"*": {"installation_mode": "blocked"}}
            firefox_policies["Proxy"] = {"Mode":"manual","HTTPProxy":LOCAL_PROXY,"SSLProxy":LOCAL_PROXY,
                "UseHTTPProxyForAllProtocols":True,"Locked":True,"UseProxyForDNS":False,
                "Passthrough":"localhost,127.0.0.1,[::1]"}
            if policy["domains"]:
                website_filter=firefox_policies.get("WebsiteFilter",{})
                if not isinstance(website_filter,dict) or not isinstance(website_filter.get("Block",[]),list):
                    raise PolicyError("Existing Firefox WebsiteFilter cannot be safely merged.")
                patterns=list(dict.fromkeys(website_filter.get("Block",[])+["*://*."+d+"/*" for d in policy["domains"]]))
                if len(patterns)>1000: raise PolicyError("Firefox WebsiteFilter exceeds the 1000-pattern policy limit.")
                firefox_policies["WebsiteFilter"] = dict(website_filter,Block=patterns)
        policy_contents[FIREFOX_POLICY_PATH] = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    managed = {path: _hash(data) for path, data in sorted(policy_contents.items())}
    warnings = ["Configuration applied; verify effectiveness in the browser at google.com/safesearch.",
                "SafeSearch is limited to Google on the listed domains; Bing and other engines are not configured.",
                "Encrypted DNS, VPNs, proxies, caches and sandboxes may bypass or delay hosts filtering.",
                "Native policies do not guarantee coverage of Snap, Flatpak or portable browsers."]
    if use_proxy:
        warnings = ["Local proxy configured for managed browsers; verify Google and Bing SafeSearch in each browser after restarting it.",
                    "Domain filtering happens before DNS/connection setup and covers subdomains. Allowed traffic uses system routing, including a full-system VPN.",
                    "The built-in VPN and extensions are disabled in managed Firefox while filtering is active. Unmanaged browsers, remote web proxies and unclassified domains remain outside coverage.",
                    "Proxy destinations must be public addresses; private VPN intranets may need a separately reviewed compatibility exception."]
    status = {"schema_version": 1, "manager": "offgrid-web-v1", "web_policy": policy, "active": policy["enabled"],
              "safe_search": policy["enabled"] and policy["safe_search"],
              "proxy_mode_requested":proxy_requested,"local_proxy":use_proxy,"proxy_address":LOCAL_PROXY if use_proxy else None,
              "safesearch_engines":(["Google","Bing"] if use_proxy else ["Google"]) if policy["enabled"] and policy["safe_search"] else [],
              "domains_count": len(set(policy["domains"]) | set(adults)) if policy["enabled"] else 0,
              "adult_filter": policy["enabled"] and policy["adult_content"] and bool(adults),
              "coverage": {"hosts": True, "google_domains": list(GOOGLE_DOMAINS) if policy["enabled"] else [],
                           "managed_native_browsers": [name for name in installed if "Snap" not in name] if policy["enabled"] else [],
                           "managed_browsers": list(installed) if policy["enabled"] else [],
                           "sandbox_policy_preconditions": sandbox_warnings(paths,use_proxy) if policy["enabled"] else []},
              "warnings": warnings + sandbox_warnings(paths,use_proxy) if policy["enabled"] else [], "managed_files": managed,
              "original_policy_files": original_files if policy["enabled"] else {},
              "hosts_section_sha256": _hash(section) if section else None,
              "hosts_separator_added": bool(separator),
              "updated_at_unix": int(time.time())}
    changes: list[tuple[str, bytes | None]] = [("/etc/hosts", contents.encode())]
    for absolute in sorted(set(previous_owned) | desired_policy_paths):
        if absolute in desired_policy_paths:
            data = policy_contents[absolute]
        elif absolute in original_files:
            try:
                data = base64.b64decode(original_files[absolute], validate=True)
                if len(data) > 300_000: raise ValueError("oversized policy")
            except (ValueError, TypeError) as error:
                raise PolicyError("Invalid original Firefox policy backup.") from error
        else:
            data = None
        changes.append((absolute, data))
    changes.append((STATUS_PATH, (json.dumps(status, indent=2, sort_keys=True) + "\n").encode()))
    snapshots = {absolute: _read(paths, paths.path(absolute)) for absolute, _ in changes}
    backup = paths.path(f"/var/lib/offgrid/backups/web-{time.time_ns()}-{uuid.uuid4().hex}.json")
    backup_data = {"schema_version": 1, "manager": "offgrid-web-v1", "files": {key: _backup_record(value) for key, value in snapshots.items()}}
    _write(paths, backup, (json.dumps(backup_data, sort_keys=True) + "\n").encode(), mode=0o600)
    completed = []
    try:
        for absolute, data in changes:
            target = paths.path(absolute)
            # Add before changing so rollback covers a write that renamed then failed fsync.
            completed.append(absolute)
            if data is None:
                if snapshots[absolute] is not None:
                    target.unlink()
                    _sync_directory(target.parent)
            else:
                writer(paths, target, data, snapshots[absolute])
    except Exception as error:
        failures = []
        for absolute in reversed(completed):
            target = paths.path(absolute)
            original = snapshots[absolute]
            try:
                if original is None:
                    target.unlink(missing_ok=True)
                    if target.parent.is_dir():
                        _sync_directory(target.parent)
                else:
                    _write(paths, target, original.data, original, restore_times=True)
            except Exception as restore_error:
                failures.append(f"{absolute}: {restore_error}")
        suffix = f" Incomplete recovery: {'; '.join(failures)}." if failures else " Changes rolled back."
        raise PolicyError(f"Application failed: {error}.{suffix} Backup: {backup}") from error
    return status


def apply_policy(raw: object, paths: SystemPaths = SystemPaths(), *,
                 resolver: Callable[[], list[str]] = resolve_safesearch,
                 writer: Callable = _write, local_proxy: bool | None = None) -> dict:
    """Filesystem transaction. Tests pass an isolated SystemPaths root/owner."""
    # Validate before creating the lock directory or any artifacts.
    validate_policy(raw)
    directory = paths.path("/var/lib/offgrid")
    _mkdir(paths, directory)
    lock_path = directory / "web-protection.lock"
    _secure_components(paths, lock_path)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != paths.owner_uid or info.st_mode & 0o022:
            raise PolicyError("Unsafe web lock.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise PolicyError("Another web policy application is in progress.") from error
        return _apply_locked(raw, paths, resolver=resolver, writer=writer, local_proxy=local_proxy)
    finally:
        os.close(fd)


def verify_proxy_ready() -> None:
    # Root socket unit reserves the endpoint even while the worker restarts.
    result=subprocess.run(["/usr/bin/systemctl","is-active","--quiet","offgrid-web-proxy.socket"],capture_output=True)
    if result.returncode:raise PolicyError("Install and start the reviewed OFFGRID proxy socket before enforcing browser proxy policies.")
    connection=http.client.HTTPConnection("127.0.0.1",38181,timeout=5)
    try:
        connection.request("GET","http://offgrid-filter.local/health")
        response=connection.getresponse();raw=response.read(4097)
        status=json.loads(raw) if len(raw)<=4096 else {}
        if response.status!=200 or status.get("manager")!="offgrid-local-proxy-v1" or status.get("ready") is not True or status.get("adult_list_ready") is not True:
            raise PolicyError("Local browser filter is not ready; no policy was changed.")
    except (OSError,ValueError,http.client.HTTPException) as error:
        raise PolicyError("Cannot verify the local browser filter; no policy was changed.") from error
    finally:connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare or apply OFFGRID web policy; arbitrary CLI paths are not accepted.")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--plan", action="store_true")
    action.add_argument("--apply", action="store_true")
    parser.add_argument("--with-local-proxy",action="store_true",help="Enforce the reviewed local filter in supported browsers; socket service must be ready.")
    arguments = parser.parse_args()
    try:
        if arguments.apply and os.geteuid() != 0:
            raise PolicyError("--apply requires explicit administrator authorization (euid 0).")
        raw = sys.stdin.buffer.read(MAX_STDIN + 1)
        if len(raw) > MAX_STDIN:
            raise PolicyError("Policy too large.")
        policy = json.loads(raw)
        local_proxy=True if arguments.with_local_proxy else None
        if arguments.apply:
            previous=_load_status(SystemPaths())
            if validate_policy(policy)["enabled"] and (local_proxy or (previous and previous.get("proxy_mode_requested", previous.get("local_proxy")))):verify_proxy_ready()
        result = plan_policy(policy,local_proxy=arguments.with_local_proxy) if arguments.plan else apply_policy(policy,local_proxy=local_proxy)
        print(json.dumps({"ok": True, "data": result}, ensure_ascii=False))
        return 0
    except (PolicyError, OSError, ValueError, UnicodeError) as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
