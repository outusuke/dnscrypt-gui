#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import base64
import glob
import hashlib
import importlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.request

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk


APP_NAME = "DNSCrypt Proxy"
VERSION = "1.0.0"
AUTHOR = "outusuke"
AUTHOR_URL = "https://github.com/outusuke"
REPO_URL = "https://github.com/outusuke/dnscrypt-gui"
SERVICE = "dnscrypt-proxy"
CONFIG_PATHS = [
    "/etc/dnscrypt-proxy/dnscrypt-proxy.toml",
    "/etc/dnscrypt-proxy.toml",
    "/usr/local/etc/dnscrypt-proxy.toml",
]
CACHE_DIRS = ["/var/cache/dnscrypt-proxy", "/var/lib/dnscrypt-proxy", "/usr/share/dnscrypt-proxy"]
USER_CACHE = os.path.join(GLib.get_user_cache_dir(), "dnscrypt-gui", "verified")
DEFAULT_SOURCE = (
    "public-resolvers",
    ["https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md",
     "https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md",
     "https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/public-resolvers.md"],
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
    "public-resolvers.md",
)


def official_source(name):
    return (name,
            [f"https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/{name}.md",
             f"https://download.dnscrypt.info/resolvers-list/v3/{name}.md",
             f"https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/{name}.md"],
            DEFAULT_SOURCE[2], f"{name}.md")


EXTRA_SOURCES = [official_source(n) for n in ("odoh-servers", "relays", "odoh-relays")]
PROTOCOLS = {0: "DNS", 1: "DNSCrypt", 2: "DoH", 3: "DoT", 4: "DoQ", 5: "ODoH",
             0x81: "Relay", 0x85: "ODoH relay"}
RELAY_PROTOS = ("Relay", "ODoH relay")
RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]
DNS_DROPIN = "/etc/systemd/resolved.conf.d/99-dnscrypt-gui.conf"

RULES = [
    ("Blocked names", "blocked-names.txt", "blocked_names", "blocked_names_file",
     "One name or pattern per line, e.g. ads.example.com, *.tracker.net, ads*"),
    ("Allowed names", "allowed-names.txt", "allowed_names", "allowed_names_file",
     "Names listed here are never blocked. Same pattern syntax as blocked names"),
    ("Blocked IPs", "blocked-ips.txt", "blocked_ips", "blocked_ips_file",
     "One IP or prefix per line, e.g. 192.0.2.1 or 203.0.113.*"),
    ("Allowed IPs", "allowed-ips.txt", "allowed_ips", "allowed_ips_file",
     "Answers with these IPs are never blocked"),
    ("Cloaking rules", "cloaking-rules.txt", "", "cloaking_rules",
     "Override answers locally: name  address, e.g. router.lan 192.168.1.1"),
    ("Forwarding rules", "forwarding-rules.txt", "", "forwarding_rules",
     "Send a domain to specific servers: domain  server[,server], e.g. corp.example 10.0.0.1"),
]

QUERY_LOG_FILE = "/var/log/dnscrypt-proxy/query.log"
QUERY_TAIL = 2000
GRANT_READ = 'command -v setfacl >/dev/null 2>&1 && setfacl -m "u:{u}:rx" "{d}" && setfacl -d -m "u:{u}:rx" "{d}"'
QUERY_ROWS = 300
QUERY_BLOCKED = {"REJECT", "DROP"}
QUERY_FAILED = {"SERVFAIL", "NETWORK_ERROR", "SERVER_TIMEOUT", "RESPONSE_ERROR", "PARSE_ERROR", "NOT_READY"}
QUERY_RESULTS = {"PASS": "Answered", "FORWARD": "Forwarded", "REJECT": "Blocked", "DROP": "Blocked",
                 "SYNTH": "Local answer", "CLOAK": "Cloaked", "NXDOMAIN": "No such name",
                 "SERVER_TIMEOUT": "Timed out"}


def quote(v):
    if "'" not in v:
        return f"'{v}'"
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def toml_list(items):
    return "[" + ", ".join(quote(i) for i in items) + "]"


def set_key(text, key, literal):
    line = f"{key} = {literal}"
    m = re.search(r"^\[", text, re.M)
    idx = m.start() if m else len(text)
    for pattern in (rf"^{re.escape(key)}\s*=.*$", rf"^#\s*{re.escape(key)}\s*=.*$"):
        rx = re.compile(pattern, re.M)
        if rx.search(text[:idx]):
            return rx.sub(lambda m: line, text[:idx], count=1) + text[idx:]
    # top-level keys have to precede the first [section]
    if idx == len(text) and text and not text.endswith("\n"):
        text += "\n"
        idx += 1
    return text[:idx] + line + "\n" + text[idx:]


def check_problem(out):
    for line in reversed(out.splitlines()):
        m = re.search(r"\[(?:FATAL|ERROR|CRITICAL)\]\s*(.*)", line)
        if m:
            return m.group(1)
    return out.splitlines()[-1] if out else "the check failed"

def merge_logs(old, new, cap=5000):
    if not old:
        return new
    if not new:
        return old
    last = old[-1]
    for i in range(len(new) - 1, -1, -1):
        if new[i] == last and (i == 0 or len(old) < 2 or new[i - 1] == old[-2]):
            merged = old + new[i + 1:]
            return merged[-(cap // 2):] if len(merged) > cap else merged
    return new


def value_end(text, i):
    depth, q = 0, None
    while i < len(text):
        c = text[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "#":
            j = text.find("\n", i)
            i = len(text) if j < 0 else j
            continue
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def set_routes(text, routes):
    body = ",\n".join(f"    {{ server_name = {quote(r['server_name'])}, via = {toml_list(r['via'])} }}"
                      for r in routes)
    line = f"routes = [\n{body},\n]" if routes else "routes = []"
    sec = re.search(r"^\[anonymized_dns\][^\n]*(\n|$)", text, re.M)
    if not sec:
        return text.rstrip("\n") + f"\n\n[anonymized_dns]\n{line}\n"
    nxt = re.compile(r"^\[", re.M).search(text, sec.end())
    m = re.compile(r"^routes\s*=\s*", re.M).search(text, sec.end(), nxt.start() if nxt else len(text))
    if not m:
        head = sec.group(0) if sec.group(0).endswith("\n") else sec.group(0) + "\n"
        return text[:sec.start()] + head + line + "\n" + text[sec.end():]
    stop = value_end(text, m.end()) if text.startswith("[", m.end()) else text.find("\n", m.end())
    return text[:m.start()] + line + text[len(text) if stop < 0 else stop:]

def remove_sources(text, names):
    if not text.endswith("\n"):
        text += "\n"
    for name in names:
        n = re.escape(name)
        rx = re.compile(rf"^[ \t]*\[sources\.(?:{n}|'{n}'|\"{n}\")\][^\n]*\n(?:(?![ \t]*\[)[^\n]*\n)*", re.M)
        text = rx.sub("", text, count=1)
    return text


def set_section_key(text, section, key, literal):
    line = f"{key} = {literal}"
    sec = re.search(rf"^\[{re.escape(section)}\][^\n]*(\n|$)", text, re.M)
    if not sec:
        return text.rstrip("\n") + f"\n\n[{section}]\n{line}\n"
    nxt = re.compile(r"^\[", re.M).search(text, sec.end())
    end = nxt.start() if nxt else len(text)
    for pattern in (rf"^{re.escape(key)}\s*=.*$", rf"^#\s*{re.escape(key)}\s*=.*$"):
        m = re.compile(pattern, re.M).search(text, sec.end(), end)
        if m:
            return text[:m.start()] + line + text[m.end():]
    head = sec.group(0) if sec.group(0).endswith("\n") else sec.group(0) + "\n"
    return text[:sec.start()] + head + line + "\n" + text[sec.end():]


def parse_resolved(text):
    sections, cur, last = [], None, None
    for line in text.splitlines():
        if not line.strip():
            continue
        m = re.match(r"Link \d+ \((.+)\)", line)
        if m or line.strip() == "Global":
            cur = {"link": m.group(1) if m else None, "servers": [], "domains": [], "default": False}
            sections.append(cur)
            last = None
            continue
        if cur is None:
            continue
        key, sep, val = line.strip().partition(": ")
        if not sep:
            if last == "DNS Servers":
                cur["servers"] += line.split()
            elif last == "DNS Domain":
                cur["domains"] += line.split()
            continue
        last = key
        if key == "DNS Servers":
            cur["servers"] = val.split()
        elif key == "DNS Domain":
            cur["domains"] = val.split()
        elif key == "Default Route":
            cur["default"] = val == "yes"
    return sections


def is_proxy_addr(addr, hosts):
    a = addr.split("#")[0]
    if a.startswith("["):
        a = a[1:].split("]")[0]
    elif a.count(":") == 1:
        a = a.split(":")[0]
    return a in hosts


def link_restore_cmds(links):
    cmds = []
    for x in links:
        link = shlex.quote(x["link"])
        if x["servers"]:
            cmds.append(f"resolvectl dns {link} " + " ".join(shlex.quote(a) for a in x["servers"]))
        if x["domains"]:
            cmds.append(f"resolvectl domain {link} " + " ".join(shlex.quote(d) for d in x["domains"]))
        cmds.append(f"resolvectl default-route {link} {'yes' if x['default'] else 'no'}")
    return cmds


def saved_links():
    try:
        with open(DNS_DROPIN, encoding="utf-8") as f:
            m = re.search(r"^# dnscrypt-gui-links: (.*)$", f.read(), re.M)
        links = json.loads(m.group(1)) if m else []
    except (OSError, ValueError):
        return []

    def safe(v):
        return isinstance(v, str) and re.fullmatch(r"[\w.:%#\[\]~@-]+", v) is not None

    return [x for x in links if isinstance(x, dict) and safe(x.get("link"))
            and isinstance(x.get("default"), bool)
            and all(isinstance(x.get(k), list) and all(safe(v) for v in x[k]) for k in ("servers", "domains"))]

def make_entry(name, desc, stamp):
    s = stamp.strip()
    try:
        raw = base64.urlsafe_b64decode(s[7:] + "=" * (-len(s[7:]) % 4))
        proto, props = raw[0], int.from_bytes(raw[1:9], "little")
    except (ValueError, IndexError):
        return None
    if proto not in PROTOCOLS:
        return None
    if PROTOCOLS[proto] in RELAY_PROTOS:
        props = 0  # relay stamps have no properties field
    return dict(name=name, desc=desc[:300], proto=PROTOCOLS[proto],
                dnssec=bool(props & 1), nolog=bool(props & 2), nofilter=bool(props & 4))


def parse_resolvers(text):
    out, name, desc = [], None, []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("## "):
            name, desc = s[3:].strip(), []
        elif s.startswith("sdns://") and name:
            entry = make_entry(name, " ".join(desc), s)
            if entry:
                out.append(entry)
        elif name and s and not s.startswith("#"):
            desc.append(s)
    return out


def parse_query_log(lines):
    out = []
    for line in lines:
        f = line.rstrip("\n").split("\t")
        if f[0].startswith("time:"):
            kv = dict(p.split(":", 1) for p in f if ":" in p)
            try:
                when = time.strftime("[%Y-%m-%d %H:%M:%S]", time.localtime(int(kv["time"])))
            except (KeyError, ValueError, OverflowError, OSError):
                continue
            ms = kv.get("duration")
            f = [when, kv.get("host", ""), kv.get("message", ""), kv.get("type", ""), kv.get("return", ""),
                 f"{ms}ms" if ms else "-", kv.get("server", "-"), kv.get("relay", "-")]
        if len(f) < 5:
            continue
        f += ["-"] * (8 - len(f))  # older versions write fewer columns
        out.append(dict(time=f[0].strip("[]"), client=f[1], name=f[2], qtype=f[3], result=f[4],
                        ms=f[5], server=f[6], relay=f[7]))
    return out


def parse_block_log(lines):
    why = {}
    for line in lines:
        f = line.rstrip("\n").split("\t")
        if f[0].startswith("time:"):
            kv = dict(p.split(":", 1) for p in f if ":" in p)
            name, reason = kv.get("qname", ""), kv.get("message", "")
        elif len(f) >= 4:
            name, reason = f[2], f[3]
        else:
            continue
        if name:
            why[name] = reason
    return why


def summarize_queries(entries, top=5):
    def ranked(counts):
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top]

    names, blocked, devices, types, speeds = {}, {}, {}, {}, {}
    for e in entries:
        names[e["name"]] = names.get(e["name"], 0) + 1
        devices[e["client"]] = devices.get(e["client"], 0) + 1
        types[e["qtype"]] = types.get(e["qtype"], 0) + 1
        if e["result"] in QUERY_BLOCKED:
            blocked[e["name"]] = blocked.get(e["name"], 0) + 1
        elif e["result"] in ("PASS", "FORWARD") and e["server"] != "-" and e["ms"][:-2].isdigit():
            speeds.setdefault(e["server"], []).append(int(e["ms"][:-2]))
    servers = sorted(((s, sum(v) // len(v), len(v)) for s, v in speeds.items()), key=lambda x: x[1])
    return dict(domains=ranked(names), blocked=ranked(blocked), devices=ranked(devices),
                types=ranked(types), servers=servers[:top])


class VerifyError(Exception):
    pass


class VerifyUnavailable(Exception):
    pass


def _b64(text):
    text = text.strip()
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def parse_minisign_key(key):
    try:
        raw = _b64(key)
    except ValueError:
        raise VerifyError("the minisign_key in your config is not valid base64")
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise VerifyError("the minisign_key in your config uses an unsupported format")
    return raw[2:10], raw[10:]


def parse_minisig(text):
    lines = [l.rstrip("\r") for l in text.split("\n")]
    prefix = "trusted comment: "
    try:
        sig, gsig = _b64(lines[1]), _b64(lines[3])
        trusted = lines[2]
    except (IndexError, ValueError):
        raise VerifyError("the signature file is malformed")
    if len(sig) != 74 or sig[:2] not in (b"Ed", b"ED") or len(gsig) != 64 or not trusted.startswith(prefix):
        raise VerifyError("the signature file is malformed")
    return sig[:2], sig[2:10], sig[10:], trusted[len(prefix):], gsig


def ed25519_verify(pub, sig, msg):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        pass
    else:
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except InvalidSignature:
            return False
    try:
        from nacl.exceptions import BadSignatureError
        from nacl.signing import VerifyKey
    except ImportError:
        raise VerifyUnavailable()
    try:
        VerifyKey(pub).verify(msg, sig)
        return True
    except BadSignatureError:
        return False


def cli_verify(data, sig_text, key):
    binary = shutil.which("minisign")
    if not binary:
        raise VerifyUnavailable()
    with tempfile.TemporaryDirectory() as d:
        mp, sp = os.path.join(d, "list"), os.path.join(d, "list.minisig")
        with open(mp, "wb") as f:
            f.write(data)
        with open(sp, "w") as f:
            f.write(sig_text)
        return subprocess.run([binary, "-V", "-q", "-P", key, "-m", mp, "-x", sp],
                              capture_output=True, timeout=30).returncode == 0


def check_signature(data, sig_text, key):
    key_id, pub = parse_minisign_key(key)
    algo, sig_id, sig, comment, gsig = parse_minisig(sig_text)
    if sig_id != key_id:
        raise VerifyError(f"signed with key {sig_id[::-1].hex().upper()}, "
                          f"but your config trusts {key_id[::-1].hex().upper()}")
    message = hashlib.blake2b(data, digest_size=64).digest() if algo == b"ED" else data
    try:
        ok = ed25519_verify(pub, sig, message) and ed25519_verify(pub, gsig, sig + comment.encode())
    except VerifyUnavailable:
        ok = cli_verify(data, sig_text, key)
    if not ok:
        raise VerifyError("the signature does not match, so the list may have been tampered with")


def verification_available():
    for mod in ("cryptography.hazmat.primitives.asymmetric.ed25519", "nacl.signing"):
        try:
            importlib.import_module(mod)
            return True
        except ImportError:
            pass
    return shutil.which("minisign") is not None


def http_get(url, limit=10_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "dnscrypt-gui"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise OSError("response too large")
    return data


def save_atomic(path, data):
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def fetch_sources(sources, dest):
    ok, errors = [], []
    os.makedirs(dest, exist_ok=True)
    for name, urls, key, cache_file in sources:
        last = "no usable URL"
        for url in urls:
            try:
                data = http_get(url)
                sig = http_get(url + ".minisig").decode("utf-8")
                check_signature(data, sig, key)
            except (OSError, ValueError, VerifyError) as e:
                last = f"{url.split('/')[2]}: {e}"
                continue
            save_atomic(os.path.join(dest, cache_file), data)
            save_atomic(os.path.join(dest, cache_file + ".minisig"), sig.encode())
            ok.append(name)
            break
        else:
            errors.append(f"{name}: {last}")
    return ok, errors


def run(cmd, done=None, timeout=300, stdin=None):
    def work():
        try:
            p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
            rc, out = p.returncode, (p.stdout + p.stderr).strip()
        except (OSError, subprocess.TimeoutExpired) as e:
            rc, out = 1, str(e)
        if done:
            def call():
                done(rc, out)
                return False
            GLib.idle_add(call)

    threading.Thread(target=work, daemon=True).start()


def after(ms, fn):
    def call():
        fn()
        return False
    GLib.timeout_add(ms, call)


def find_config():
    return next((p for p in CONFIG_PATHS if os.path.exists(p)), CONFIG_PATHS[0])

def clear_rows(box):
    # the placeholder is also a child, and remove() would destroy it
    while (row := box.get_row_at_index(0)) is not None:
        box.remove(row)


def list_rows(box):
    i = 0
    while (row := box.get_row_at_index(i)) is not None:
        yield row
        i += 1


LAUNCHER_ID = "local.DnscryptGui"


def launcher_path():
    return os.path.join(GLib.get_user_data_dir(), "applications", LAUNCHER_ID + ".desktop")


def command_path():
    return os.path.join(os.path.expanduser("~"), ".local", "bin", "dnscrypt-gui")


def exec_quote(arg):
    # quoting rules from the Desktop Entry spec: Exec is escaped once for the command and once for the file
    arg = arg.replace("%", "%%")
    if not re.search(r"[\s\"'\\<>~|&;$*?#()`]", arg):
        return arg
    return '"' + re.sub(r'(["`$\\])', r"\\\1", arg).replace("\\", "\\\\") + '"'


def install_launcher():
    path, command = launcher_path(), command_path()
    entry = "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        f"Name={APP_NAME}",
        "Comment=Configure and manage dnscrypt-proxy",
        f"Exec={exec_quote(sys.executable)} {exec_quote(command)}",
        "Icon=security-high-symbolic",
        "Terminal=false",
        "Categories=Settings;Security;GTK;",
        "Keywords=dns;dnscrypt;privacy;doh;",
        ""])
    try:
        with open(os.path.abspath(__file__), "rb") as f:
            code = f.read()
        os.makedirs(os.path.dirname(command), exist_ok=True)
        save_atomic(command, code)
        os.chmod(command, 0o755)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        save_atomic(path, entry.encode())
    except OSError as e:
        print(f"Install failed: {e}", file=sys.stderr)
        return 1
    print(f"Copied the app to {command}")
    print(f"Added the menu entry {path}")
    return 0


def uninstall_launcher():
    removed = False
    for path in (launcher_path(), command_path()):
        try:
            os.unlink(path)
        except FileNotFoundError:
            continue
        except OSError as e:
            print(f"Could not remove {path}: {e}", file=sys.stderr)
            return 1
        print(f"Removed {path}")
        removed = True
    if not removed:
        print("Nothing installed")
    return 0


class Field:
    def __init__(self, key, kind, title, default, hint="", options=None, rng=(0, 1000000, 1)):
        self.key, self.kind, self.default, self.options = key, kind, default, options
        if kind == "bool":
            self.row, self.signal = Adw.SwitchRow(title=title), "notify::active"
        elif kind == "int":
            self.row = Adw.SpinRow.new_with_range(*rng)
            self.row.set_title(title)
            self.signal = "notify::value"
        elif kind == "choice":
            self.row = Adw.ComboRow(title=title, model=Gtk.StringList.new([o[1] for o in options]))
            self.signal = "notify::selected"
        else:
            self.row, self.signal = Adw.EntryRow(title=title), "changed"
        if kind == "choice" and any(len(o) > 2 for o in options):
            self.row.connect("notify::selected", lambda *_: self.describe())
            self.describe()
        if hint:
            if kind in ("bool", "int", "choice"):
                self.row.set_subtitle(hint)
            else:
                self.row.set_tooltip_text(hint)
                self.row.add_suffix(Gtk.Image(icon_name="dialog-information-symbolic", tooltip_text=hint,
                                              css_classes=["dim-label"]))

    def connect(self, cb):
        self.row.connect(self.signal, lambda *_: cb())

    def describe(self):
        i = self.row.get_selected()
        if i < len(self.options) and len(self.options[i]) > 2:
            self.row.set_subtitle(self.options[i][2])

    def get(self):
        if self.kind == "bool":
            return self.row.get_active()
        if self.kind == "int":
            return int(self.row.get_value())
        if self.kind == "choice":
            return self.options[self.row.get_selected()][0]
        text = self.row.get_text()
        if self.kind == "list":
            return [s.strip() for s in text.split(",") if s.strip()]
        return text

    def set(self, v):
        try:
            if self.kind == "bool":
                self.row.set_active(bool(v))
            elif self.kind == "int":
                self.row.set_value(int(v))
            elif self.kind == "choice":
                self.row.set_selected([o[0] for o in self.options].index(v))
            elif self.kind == "list":
                self.row.set_text(", ".join(str(x) for x in v))
            else:
                self.row.set_text(str(v))
        except (ValueError, TypeError):
            pass

    def literal(self, v):
        if self.kind == "bool":
            return "true" if v else "false"
        if self.kind == "int":
            return str(v)
        if self.kind == "list":
            return toml_list(v)
        if self.kind == "choice" and isinstance(v, int):
            return str(v)
        return quote(v)


def B(key, title, default, hint=""):
    return Field(key, "bool", title, default, hint)


def I(key, title, default, lo, hi, step=1, hint=""):
    return Field(key, "int", title, default, hint, rng=(lo, hi, step))


def S(key, title, default, hint=""):
    return Field(key, "text", title, default, hint)


def L(key, title, default, hint=""):
    return Field(key, "list", title, default, hint)


def C(key, title, default, options, hint=""):
    return Field(key, "choice", title, default, hint, options=options)


def build_groups():
    log_levels = [(0, "0 – Debug"), (1, "1 – Info"), (2, "2 – Notice"), (3, "3 – Warning"),
                  (4, "4 – Error"), (5, "5 – Critical"), (6, "6 – Fatal")]
    lb = [("wp2", "wp2 (default)", "Weighted power of two: favors faster servers while still spreading load"),
          ("p2", "p2", "Picks randomly between the 2 fastest servers"),
          ("ph", "ph", "Picks randomly among the fastest half of the servers"),
          ("p3", "p3", "Picks randomly between the 3 fastest servers"),
          ("first", "first", "Always uses the fastest server"),
          ("random", "random", "Picks any server, ignoring speed")]
    return [
        ("General", "", [
            L("listen_addresses", "Listen addresses", ["127.0.0.1:53"],
              "Comma-separated, e.g. 127.0.0.1:53, [::1]:53"),
            I("max_clients", "Max simultaneous clients", 250, 1, 100000),
            C("log_level", "Log level", 2, log_levels),
            B("use_syslog", "Log to syslog", False),
            S("log_file", "Log file", "", "Leave empty to log to stdout / the journal"),
        ]),
        ("Resolver selection", "Which kinds of servers dnscrypt-proxy may use", [
            B("ipv4_servers", "IPv4 servers", True),
            B("ipv6_servers", "IPv6 servers", False, "Only enable if you have working IPv6"),
            B("dnscrypt_servers", "DNSCrypt servers", True),
            B("doh_servers", "DNS-over-HTTPS servers", True),
            B("odoh_servers", "Oblivious DoH servers", False, "Needs relays configured on the Advanced page"),
            B("require_dnssec", "Require DNSSEC", False),
            B("require_nolog", "Require no-logging policy", True),
            B("require_nofilter", "Require no filtering", True, "Excludes resolvers that block malware or ads"),
            C("lb_strategy", "Load balancing", "wp2", lb),
            B("lb_estimator", "Keep latency estimates up to date", True),
            L("disabled_server_names", "Never use these servers", [],
              "Comma-separated resolver names to exclude"),
        ]),
        ("Network", "", [
            B("force_tcp", "Force TCP", False, "Slower, but helps on networks that drop UDP"),
            B("http3", "Use HTTP/3 for DoH when available", False),
            I("timeout", "Query timeout (ms)", 5000, 500, 60000, 500),
            I("keepalive", "HTTP keepalive (s)", 30, 0, 600),
            S("proxy", "Upstream SOCKS proxy", "", "e.g. socks5://127.0.0.1:9050 to go through Tor"),
            S("http_proxy", "Upstream HTTP proxy", "", "e.g. http://127.0.0.1:8888"),
            L("bootstrap_resolvers", "Bootstrap resolvers", ["8.8.8.8:53", "1.1.1.1:53"],
              "Plain DNS servers used once to fetch the resolver lists"),
            B("ignore_system_dns", "Ignore system DNS for bootstrap", True),
            I("netprobe_timeout", "Network probe timeout (s)", 60, -1, 600, 1,
              "Wait this long for connectivity at startup; -1 never waits"),
            S("netprobe_address", "Network probe address", "8.8.8.8:53"),
        ]),
        ("Cache", "", [
            B("cache", "Enable cache", True),
            I("cache_size", "Cache entries", 4096, 0, 10000000, 256),
            I("cache_min_ttl", "Minimum TTL (s)", 2400, 0, 604800, 60),
            I("cache_max_ttl", "Maximum TTL (s)", 86400, 0, 604800, 60),
            I("cache_neg_min_ttl", "Minimum negative TTL (s)", 60, 0, 604800, 10),
            I("cache_neg_max_ttl", "Maximum negative TTL (s)", 600, 0, 604800, 10),
        ]),
        ("Blocking", "", [
            B("block_ipv6", "Block AAAA (IPv6) queries", False),
            B("block_unqualified", "Block single-label names", True, "Names without a dot, such as “printer”"),
            B("block_undelegated", "Block undelegated zones", True, "Local zones that should never leave the network"),
            I("reject_ttl", "TTL of blocked answers (s)", 10, 0, 86400),
        ]),
    ]


class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title=APP_NAME, default_width=1200, default_height=740)
        self.set_size_request(480, 400)
        self.config_path = find_config()
        self.config_text = ""
        self.cfg = {}
        self.loading = False
        self.active = False
        self.original = {}
        self.original_selected = set()
        self.selected = set()
        self.resolvers = []
        self.relays = []
        self.relay_sel = set()
        self.original_relay_sel = set()
        self.resolver_note = ""
        self.fields = {}
        self.log_lines = []
        self.shown_logs = None
        self.dns_local = True
        self.conflict = None
        self.resolved_ok = False
        self.hijack = []
        self.cache_files = []
        self.cache_names = []
        self.cache_missing = []

        self.stack = Adw.ViewStack()
        self.toasts = Adw.ToastOverlay()
        self.banner = Adw.Banner(use_markup=False)
        self.banner_action = None
        self.banner.connect("button-clicked", lambda _b: self.banner_action and self.banner_action())

        header = Adw.HeaderBar()
        switcher = Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)
        reload_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Reload config from disk")
        reload_btn.connect("clicked", lambda _b: self.reload())
        header.pack_start(reload_btn)
        about_btn = Gtk.Button(icon_name="help-about-symbolic", tooltip_text="About")
        about_btn.connect("clicked", lambda _b: self.show_about())
        header.pack_end(about_btn)
        self.apply_btn = Gtk.Button(label="Apply", visible=False, css_classes=["suggested-action"],
                                    tooltip_text="Write changes and restart the service (Ctrl+S)")
        self.apply_btn.connect("clicked", lambda _b: self.apply())
        self.revert_btn = Gtk.Button(label="Revert", visible=False)
        self.revert_btn.connect("clicked", lambda _b: self.fill())
        header.pack_end(self.apply_btn)
        header.pack_end(self.revert_btn)

        for page, name, title, icon in (
            (self.build_status(), "status", "Status", "security-high-symbolic"),
            (self.build_servers(), "servers", "Servers", "network-server-symbolic"),
            (self.build_relays(), "relays", "Relays", "network-workgroup-symbolic"),
            (self.build_settings(), "settings", "Settings", "emblem-system-symbolic"),
            (self.build_rules(), "rules", "Filters", "action-unavailable-symbolic"),
            (self.build_logs(), "logs", "Logs", "text-x-generic-symbolic"),
            (self.build_raw(), "raw", "Advanced", "document-edit-symbolic"),
        ):
            self.stack.add_titled_with_icon(page, name, title, icon)
        self.stack.connect("notify::visible-child-name", self.on_page_changed)

        view = Adw.ToolbarView()
        view.add_top_bar(header)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.stack.set_vexpand(True)
        body.append(self.banner)
        body.append(self.stack)
        view.set_content(body)
        switcher_bar = Adw.ViewSwitcherBar(stack=self.stack)
        view.add_bottom_bar(switcher_bar)
        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 1140sp"))
        narrow.add_setter(switcher, "visible", False)
        narrow.add_setter(switcher_bar, "reveal", True)
        self.add_breakpoint(narrow)
        self.toasts.set_child(view)
        self.set_content(self.toasts)
        self.connect("close-request", self.on_close_request)
        keys = Gtk.ShortcutController()
        keys.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string("<Control>s"),
                                           Gtk.CallbackAction.new(self.on_save_shortcut)))
        for combo, on in (("<Control>a", True), ("<Control><Shift>a", False)):
            keys.add_shortcut(Gtk.Shortcut.new(Gtk.ShortcutTrigger.parse_string(combo),
                                               Gtk.CallbackAction.new(lambda *_, on=on: self.select_shown(on, True))))
        self.add_controller(keys)

        self.load_config()
        self.refresh_status()
        binary = shutil.which(SERVICE)
        self.version_row.set_subtitle("dnscrypt-proxy not found in PATH")
        if binary:
            run([binary, "-version"], lambda rc, out: self.version_row.set_subtitle(out.splitlines()[0] if out else "unknown"))
        self.probe_cache()
        GLib.timeout_add_seconds(30, self.probe_cache)
        GLib.timeout_add_seconds(4, self.refresh_status)
        GLib.timeout_add_seconds(3, self.follow_tick)

    def toast(self, text, button=None, cb=None):
        long = len(text) > 60
        t = Adw.Toast(title=text, timeout=12 if long else 6)
        t.set_use_markup(False)
        if long:
            t.set_custom_title(Gtk.Label(label=text, wrap=True, max_width_chars=48, xalign=0))
        if button:
            t.set_button_label(button)
            t.connect("button-clicked", lambda _t: cb())
        self.toasts.add_toast(t)

    def mark_dirty(self):
        if not self.loading:
            self.apply_btn.set_visible(True)
            self.revert_btn.set_visible(True)
            self.update_warnings()

    def clear_dirty(self):
        self.apply_btn.set_visible(False)
        self.revert_btn.set_visible(False)

    def on_save_shortcut(self, *_):
        if self.apply_btn.get_visible() and self.apply_btn.get_sensitive():
            self.apply()
        return True

    def select_shown(self, on, shortcut=False):
        page = self.stack.get_visible_child_name()
        if shortcut and (isinstance(self.get_focus(), Gtk.Editable) or page not in ("servers", "relays")):
            return False
        if page == "relays":
            names = {r.res["name"] for r in list_rows(self.relay_list) if self.relay_filter(r)}
            self.set_relay_selection(self.relay_sel | names if on else self.relay_sel - names)
        else:
            names = {r.res["name"] for r in list_rows(self.server_list) if self.server_filter(r)}
            self.set_selection(self.selected | names if on else self.selected - names)
        return True

    def on_close_request(self, _w):
        if not self.apply_btn.get_visible():
            return False
        self.confirm_discard(self.destroy)
        return True

    def reload(self):
        if self.apply_btn.get_visible():
            self.confirm_discard(self.load_config)
        else:
            self.load_config()

    def confirm_discard(self, proceed):
        dialog = Adw.MessageDialog(transient_for=self, heading="Discard unsaved changes?",
                                   body="Changes you have not applied will be lost.")
        dialog.add_response("cancel", "Keep Editing")
        dialog.add_response("discard", "Discard")
        dialog.set_response_appearance("discard", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: proceed() if r == "discard" else None)
        dialog.present()

    def show_about(self):
        about = Adw.AboutDialog(
            application_name=APP_NAME,
            application_icon="security-high-symbolic",
            developer_name=AUTHOR,
            version=VERSION,
            developers=[AUTHOR + " " + AUTHOR_URL],
            comments="GTK4/libadwaita GUI for configuring and managing dnscrypt-proxy",
            website=REPO_URL,
            issue_url=REPO_URL + "/issues",
            copyright="\u00a9 2026 " + AUTHOR,
            license_type=Gtk.License.GPL_3_0,  # GPL_3_0 means "3 or later"; GPL_3_0_ONLY is the strict one
        )
        about.present(self)

    def on_page_changed(self, *_):
        if self.stack.get_visible_child_name() == "logs":
            self.refresh_logs()
            self.refresh_queries(True)

    def build_status(self):
        self.status_page = Adw.StatusPage(icon_name="network-offline-symbolic", title="Checking…")
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24)

        buttons = Gtk.Box(spacing=12, halign=Gtk.Align.CENTER)
        self.toggle_btn = Gtk.Button(label="Start", css_classes=["pill", "suggested-action"])
        self.toggle_btn.connect("clicked", lambda _b: self.service_action("stop" if self.active else "start"))
        self.restart_btn = Gtk.Button(label="Restart", css_classes=["pill"])
        self.restart_btn.connect("clicked", lambda _b: self.service_action("restart"))
        buttons.append(self.toggle_btn)
        buttons.append(self.restart_btn)
        body.append(buttons)

        self.fix_btn = Gtk.Button(label="Listen on localhost only", halign=Gtk.Align.CENTER, visible=False,
                                  css_classes=["pill", "suggested-action"])
        self.fix_btn.connect("clicked", lambda _b: self.fix_listen())
        body.append(self.fix_btn)

        self.use_btn = Gtk.Button(label="Use for system DNS", halign=Gtk.Align.CENTER, visible=False,
                                  css_classes=["pill", "suggested-action"],
                                  tooltip_text="Route all lookups on this computer through dnscrypt-proxy")
        self.use_btn.connect("clicked", lambda _b: self.confirm_system_dns())
        self.undo_btn = Gtk.Button(label="Restore previous system DNS", halign=Gtk.Align.CENTER, visible=False,
                                   css_classes=["pill"])
        self.undo_btn.connect("clicked", lambda _b: self.restore_system_dns())
        body.append(self.use_btn)
        body.append(self.undo_btn)

        info = Adw.PreferencesGroup()
        self.boot_row = Adw.SwitchRow(title="Start at boot")
        self.boot_handler = self.boot_row.connect("notify::active", self.on_boot_toggled)
        info.add(self.boot_row)
        self.listen_row = Adw.ActionRow(title="Listening on", css_classes=["property"])
        self.sys_row = Adw.ActionRow(title="System DNS", css_classes=["property"])
        self.sys_fix = Gtk.Button(label="Fix", valign=Gtk.Align.CENTER, visible=False, css_classes=["flat"],
                                  tooltip_text="Stop other connections from overriding dnscrypt-proxy")
        self.sys_fix.connect("clicked", lambda _b: self.confirm_system_dns())
        self.sys_row.add_suffix(self.sys_fix)
        self.servers_row = Adw.ActionRow(title="Resolvers", css_classes=["property"])
        self.version_row = Adw.ActionRow(title="Version", css_classes=["property"])
        for r in (self.listen_row, self.sys_row, self.servers_row, self.version_row):
            info.add(r)
        body.append(info)

        test = Adw.PreferencesGroup(title="Test a lookup")
        self.test_name = Adw.EntryRow(title="Domain name", text="example.com", show_apply_button=True)
        self.test_name.connect("apply", lambda _r: self.run_test())
        self.test_type = Adw.ComboRow(title="Record type", model=Gtk.StringList.new(RECORD_TYPES))
        self.test_via = Adw.ComboRow(title="Ask", model=Gtk.StringList.new(["dnscrypt-proxy", "System resolver"]))
        for r in (self.test_name, self.test_type, self.test_via):
            test.add(r)
        body.append(test)
        self.test_out = Gtk.Label(xalign=0, wrap=True, selectable=True, css_classes=["monospace", "card"],
                                  visible=False)
        for m in ("top", "bottom", "start", "end"):
            getattr(self.test_out, f"set_margin_{m}")(0)
        self.test_out.set_margin_bottom(24)
        body.append(self.test_out)

        self.status_page.set_child(Adw.Clamp(maximum_size=620, child=body))
        return self.status_page

    def refresh_status(self):
        run(["systemctl", "is-active", SERVICE], self.on_active)
        run(["systemctl", "is-enabled", SERVICE], self.on_enabled)
        text = self.system_dns()
        if text:
            self.resolved_ok = False
            self.sys_row.set_subtitle(text)
        else:
            run(["resolvectl", "status", "--no-pager"], self.on_resolved, timeout=15)
        return True

    def on_resolved(self, rc, out):
        if rc:
            self.resolved_ok = False
            self.sys_row.set_subtitle("systemd-resolved is not responding")
            self.update_dns_buttons()
            return
        hosts = {"127.0.0.1", "::1", self.listen_target()[0]}

        def mine(addrs):
            return bool(addrs) and all(is_proxy_addr(a, hosts) for a in addrs)

        secs = parse_resolved(out)
        glob = next((x for x in secs if x["link"] is None), None)
        via = bool(glob) and mine(glob["servers"])
        self.hijack = [x for x in secs if x["link"] and x["servers"] and not mine(x["servers"])
                       and (x["default"] or "~." in x["domains"])]
        self.resolved_ok = True
        self.dns_via = via
        self.dns_local = via and not self.hijack
        if self.dns_local:
            text = "Routed through dnscrypt-proxy"
        else:
            parts = ["Global DNS goes to dnscrypt-proxy" if via else "Global DNS uses other servers"]
            if self.hijack:
                parts.append("overridden by " + ", ".join(x["link"] for x in self.hijack))
            text = "; ".join(parts)
        self.sys_row.set_subtitle(GLib.markup_escape_text(text))
        self.update_dns_buttons()

    def update_dns_buttons(self):
        self.use_btn.set_visible(self.resolved_ok and self.active and not self.dns_via)
        self.sys_fix.set_visible(self.resolved_ok and self.active and self.dns_via and not self.dns_local)
        self.undo_btn.set_visible(os.path.exists(DNS_DROPIN))

    def system_dns_target(self):
        host, port = self.listen_target()
        try:
            ip = ipaddress.ip_address(host)
            port = str(int(port))
            if not 0 < int(port) < 65536 or getattr(ip, "scope_id", None):
                return None
        except ValueError:
            return None
        host = str(ip)
        if port == "53":
            return host
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    def confirm_system_dns(self):
        target = self.system_dns_target()
        if not target:
            self.toast("The listen address has to be a plain IP and port to use it for system DNS")
            return
        lines = [f"All lookups on this computer will go to dnscrypt-proxy ({target}).",
                 "DNS servers set in systemd-resolved are replaced, and DNS-over-TLS is turned off for the "
                 "local hop only."]
        if self.hijack:
            lines.append("DNS from these connections is switched off for general lookups: "
                         + ", ".join(x["link"] for x in self.hijack) + ". Tools such as wg-quick set it "
                         "again when they reconnect.")
        lines.append("If dnscrypt-proxy doesn't answer a test lookup afterwards, the previous settings are "
                     "put back automatically. Stopping it later makes lookups fail until you restore them.")
        dialog = Adw.MessageDialog(transient_for=self, heading="Use dnscrypt-proxy for system DNS?",
                                   body="\n\n".join(lines))
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("apply", "Apply")
        dialog.set_response_appearance("apply", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: self.apply_system_dns() if r == "apply" else None)
        dialog.present()

    def apply_system_dns(self):
        dig = shutil.which("dig")
        if not dig:
            self.run_system_dns()
            return
        host, port = self.listen_target()

        def got(rc, out):
            if rc or not out.strip():
                self.toast("dnscrypt-proxy did not answer a test lookup, so system DNS was left unchanged")
            else:
                self.run_system_dns()

        run([dig, "+time=3", "+tries=1", "+short", "example.com", f"@{host}", "-p", port], got, timeout=15)
    def on_active(self, rc, out):
        self.active = out == "active"
        listen = ", ".join(self.current("listen_addresses"))
        if self.active:
            self.status_page.set_icon_name("security-high-symbolic")
            self.status_page.set_title("Running")
            self.status_page.set_description(
                f"Encrypting DNS queries on {listen}" if self.dns_local
                else f"Running on {listen}" if self.dns_via
                else f"Running on {listen}, but system DNS may not be pointed at it, "
                     "so some queries could bypass it")
            self.conflict = None
            self.fix_btn.set_visible(False)
            self.toggle_btn.set_label("Stop")
            self.toggle_btn.remove_css_class("suggested-action")
            self.toggle_btn.add_css_class("destructive-action")
        else:
            failed = out == "failed"
            if failed:
                self.probe_conflict()
            else:
                self.conflict = None
            self.show_stopped(failed)
            self.toggle_btn.set_label("Start")
            self.toggle_btn.remove_css_class("destructive-action")
            self.toggle_btn.add_css_class("suggested-action")
        self.update_dns_buttons()

    def show_stopped(self, failed):
        icon, title, desc = "network-offline-symbolic", "Stopped", "DNS queries are not being encrypted by this service"
        fixable = False
        if failed:
            icon, title, desc = "dialog-warning-symbolic", "Failed to start", "See the Logs page for details"
            if self.conflict:
                fixable = self.loopback_listen() != self.current("listen_addresses")
                title = "Port already in use"
                desc = (f"{self.conflict} is taken by another program, often systemd-resolved. "
                        + ("Listening on localhost only usually avoids the clash" if fixable
                           else "Pick a different address or port under Settings → General"))
        if os.path.exists(DNS_DROPIN):
            desc += ". System DNS still points at it, so lookups fail until you restore it"
        self.status_page.set_icon_name(icon)
        self.status_page.set_title(title)
        self.status_page.set_description(desc)
        self.fix_btn.set_visible(fixable)

    def probe_conflict(self):
        def got(rc, out):
            m = re.search(r"listen (?:udp|tcp) (\S+): bind: address already in use", out)
            found = m.group(1) if m else None
            if found != self.conflict:
                self.conflict = found
                if not self.active:
                    self.show_stopped(True)

        run(["journalctl", "-u", SERVICE, "-n", "30", "--no-pager", "-o", "cat"], got, timeout=20)

    def loopback_listen(self):
        out = []
        for a in self.current("listen_addresses"):
            host, sep, port = a.rpartition(":")
            if not sep:
                host, port = "", a
            host = host.strip("[]")
            if host in ("", "0.0.0.0"):
                a = f"127.0.0.1:{port}"
            elif host == "::":
                a = f"[::1]:{port}"
            if a not in out:
                out.append(a)
        return out

    def fix_listen(self):
        self.fields["listen_addresses"].set(self.loopback_listen())
        self.apply()

    def on_enabled(self, rc, out):
        self.boot_row.handler_block(self.boot_handler)
        self.boot_row.set_active(out == "enabled")
        self.boot_row.handler_unblock(self.boot_handler)
    def system_dns(self):
        self.dns_local = self.dns_via = True  # unknown or empty shouldn't trigger the warning
        try:
            with open("/etc/resolv.conf") as f:
                ns = [l.split()[1] for l in f if l.startswith("nameserver") and len(l.split()) > 1]
        except OSError:
            return "unknown"
        if not ns:
            return "none configured"
        if ns == ["127.0.0.53"] and shutil.which("resolvectl"):
            return None
        local = any(n in ("127.0.0.1", "::1") for n in ns)
        self.dns_local = self.dns_via = local
        return f"{', '.join(ns)} — " + ("local resolver" if local else "may not be using dnscrypt-proxy")

    def listen_target(self):
        addr = (self.current("listen_addresses") or ["127.0.0.1:53"])[0]
        host, _, port = addr.rpartition(":")
        host = host.strip("[]")
        if host in ("", "0.0.0.0"):
            host = "127.0.0.1"
        elif host == "::":
            host = "::1"
        return host, port or "53"

    def run_test(self):
        name = self.test_name.get_text().strip()
        if not name:
            return
        rtype = RECORD_TYPES[self.test_type.get_selected()]
        local = self.test_via.get_selected() == 0
        self.test_out.set_visible(True)
        self.test_out.set_text("Querying…")
        dig = shutil.which("dig")
        if dig:
            cmd = [dig, "+time=3", "+tries=1", "+noall", "+answer", "+stats", name, rtype]
            if local:
                host, port = self.listen_target()
                cmd += [f"@{host}", "-p", port]
            run(cmd, lambda rc, out: self.test_out.set_text(out or "No answer"), timeout=15)
            return
        if local:
            self.toast("Install dig (dnsutils / bind-utils) to query dnscrypt-proxy directly")

        def work():
            t0 = time.monotonic()
            try:
                infos = socket.getaddrinfo(name, None)
                result = ", ".join(sorted({i[4][0] for i in infos}))
                result += f"\n{(time.monotonic() - t0) * 1000:.0f} ms (system resolver)"
            except OSError as e:
                result = f"Failed: {e}"

            def show():
                self.test_out.set_text(result)
                return False

            GLib.idle_add(show)

        threading.Thread(target=work, daemon=True).start()

    def build_servers(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        top = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "start", "end"):
            getattr(top, f"set_margin_{m}")(18)

        self.search = Gtk.SearchEntry(placeholder_text="Search resolvers")
        self.search.connect("search-changed", lambda _s: self.server_list.invalidate_filter())
        top.append(self.search)

        chips = Gtk.Box(spacing=6)
        self.chip = {}
        for key, label in (("dnssec", "DNSSEC"), ("nolog", "No logging"), ("nofilter", "No filtering"),
                           ("selected", "Selected only")):
            b = Gtk.ToggleButton(label=label)
            b.connect("toggled", lambda _b: self.server_list.invalidate_filter())
            chips.append(b)
            self.chip[key] = b
        top.append(chips)

        protos = Gtk.Box(spacing=6)
        for name in ("DNSCrypt", "DoH", "ODoH", "DoT", "DoQ"):
            b = Gtk.ToggleButton(label=name, tooltip_text="Show only the selected protocols")
            b.connect("toggled", lambda _b: self.server_list.invalidate_filter())
            protos.append(b)
            self.chip[f"proto:{name}"] = b
        top.append(protos)

        summary = Gtk.Box(spacing=8)
        self.server_summary = Gtk.Label(xalign=0, hexpand=True, wrap=True, css_classes=["dim-label"])
        clear = Gtk.Button(label="Clear selection", css_classes=["flat"])
        clear.connect("clicked", lambda _b: self.set_selection(set()))
        self.refresh_btn = Gtk.Button(label="Download full list", css_classes=["flat"],
                                      tooltip_text="Fetch the signed resolver list so every server can be browsed")
        self.refresh_btn.connect("clicked", lambda _b: self.download_resolvers())
        summary.append(self.server_summary)
        pick = Gtk.Button(label="Select all shown", css_classes=["flat"],
                          tooltip_text="Select every resolver matching the search and filters (Ctrl+A)")
        pick.connect("clicked", lambda _b: self.select_shown(True))
        summary.append(self.refresh_btn)
        summary.append(pick)
        summary.append(clear)
        top.append(summary)
        self.server_source = Gtk.Label(xalign=0, wrap=True, css_classes=["dim-label", "caption"])
        top.append(self.server_source)
        box.append(top)

        self.server_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        self.server_list.set_filter_func(self.server_filter)
        self.server_list.set_placeholder(Gtk.Label(label="No resolvers match your filters", margin_top=24,
                                                   margin_bottom=24, css_classes=["dim-label"]))
        clamp = Adw.Clamp(maximum_size=760, child=self.server_list)
        for m in ("bottom", "start", "end"):
            getattr(clamp, f"set_margin_{m}")(18)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(clamp)

        self.download_btn = Gtk.Button(label="Download resolver list", halign=Gtk.Align.CENTER,
                                       css_classes=["pill", "suggested-action"])
        self.download_btn.connect("clicked", lambda _b: self.download_resolvers())
        empty = Adw.StatusPage(
            icon_name="system-search-symbolic", title="No resolver list found",
            description="dnscrypt-proxy has not downloaded its list yet, or it is not readable by your user. "
                        "A download is checked against the minisign key in your config before it is saved.")
        empty.set_child(self.download_btn)
        if not verification_available():
            empty.set_description("Downloads are checked against the minisign key in your config, which needs "
                                  "python3-cryptography (or the minisign tool). Install one to enable this.")
            for b in (self.download_btn, self.refresh_btn):
                b.set_sensitive(False)
                b.set_tooltip_text("Install python3-cryptography or minisign to verify downloads")

        self.server_stack = Gtk.Stack(vexpand=True)
        self.server_stack.add_named(scroll, "list")
        self.server_stack.add_named(empty, "empty")
        box.append(self.server_stack)
        return box

    def missing_odoh_sources(self):
        have = {os.path.basename(src.get("cache_file", "")) for src in self.cfg.get("sources", {}).values()}
        return [t for t in EXTRA_SOURCES if t[0].startswith("odoh") and t[3] not in have]

    def warnings(self):
        out = []
        by_name = {r["name"]: r for r in self.resolvers}
        protos = {by_name[n]["proto"] for n in self.selected if n in by_name}
        if self.current("odoh_servers"):
            missing = self.missing_odoh_sources()
            if missing:
                names = " or ".join(t[0] for t in missing)
                out.append((f"Oblivious DoH is on, but your config has no {names} source, so it won't work",
                            "Add sources and apply", self.add_odoh_sources))
        if self.relay_sel and protos and not protos & {"DNSCrypt", "ODoH"}:
            out.append((f"Relays only work with DNSCrypt and ODoH resolvers. Your selected resolvers use "
                        f"{', '.join(sorted(protos))}, so they connect directly", None, None))
        if not self.current("listen_addresses"):
            out.append(("No listen address is set, so dnscrypt-proxy has nothing to listen on", None, None))
        if self.cache_missing:
            out.insert(0, (f"{self.cache_missing[0]} doesn't exist, so dnscrypt-proxy can't save its resolver lists",
                           "Create it", self.create_cache_dir))
        elif self.cache_files:
            unused = self.unused_sources()
            if unused:
                out.append((f"{', '.join(unused)} can't be cached and isn't used while Oblivious DoH is off",
                            "Remove", self.confirm_remove_sources))
            else:
                out.append((f"dnscrypt-proxy can't save {', '.join(self.cache_files)}; "
                            "the first download error in the logs shows why", "Open logs",
                            lambda: self.stack.set_visible_child_name("logs")))
        if self.current("cache_min_ttl") > self.current("cache_max_ttl"):
            out.append(("Minimum cache TTL is higher than the maximum", None, None))
        relay_proto = {r["name"]: r["proto"] for r in self.relays}
        own_routes = [r for r in self.routes() if r.get("server_name") != "*"]
        if ("ODoH" in protos and not own_routes
                and not any(relay_proto.get(n, "ODoH relay") == "ODoH relay" for n in self.relay_sel)):
            out.append(("ODoH resolvers need an ODoH relay, and none is selected" if self.relay_sel
                        else "ODoH resolvers need a relay in front of them", "Choose relays",
                        lambda: self.stack.set_visible_child_name("relays")))
        return out

    def update_warnings(self):
        found = self.warnings()
        self.banner_action = found[0][2] if found else None
        if found:
            msg, label, _action = found[0]
            self.banner.set_title(msg + (f" (+{len(found) - 1} more)" if len(found) > 1 else ""))
            self.banner.set_button_label(label or "")
        self.banner.set_revealed(bool(found))

    def unused_sources(self):
        if self.current("odoh_servers"):
            return []
        return [n for n in self.cache_names if n.lower().startswith("odoh")]

    def probe_cache(self):
        def got_log(rc, out):
            paths = sorted(set(re.findall(r"Couldn't (?:write|update) cache file \[([^\]]+)\]", out)))
            files = sorted({os.path.basename(f) for f in paths})
            sources = self.cfg.get("sources", {})
            by_file = {os.path.basename(src.get("cache_file", "")): name for name, src in sources.items()}
            names = [by_file[f] for f in files if f in by_file]
            known = set(CACHE_DIRS) | {os.path.dirname(src["cache_file"]) for src in sources.values()
                                       if os.path.isabs(src.get("cache_file", ""))}
            missing = sorted({d for d in map(os.path.dirname, paths) if d in known and os.path.normpath(d) == d
                       and d.startswith(("/var/cache/", "/var/lib/")) and not os.path.isdir(d)})
            if (files, names, missing) != (self.cache_files, self.cache_names, self.cache_missing):
                self.cache_files, self.cache_names, self.cache_missing = files, names, missing
                self.update_warnings()

        def got_id(rc, out):
            inv = out.strip()
            # only the current run counts, so a fixed config stops warning
            cmd = ["journalctl", f"_SYSTEMD_INVOCATION_ID={inv}"] if rc == 0 and inv else ["journalctl", "-u", SERVICE]
            run(cmd + ["-n", "300", "--no-pager", "-o", "cat"], got_log, timeout=20)

        run(["systemctl", "show", SERVICE, "-p", "InvocationID", "--value"], got_id)
        return True
    def confirm_remove_sources(self):
        names = self.unused_sources()
        if not names:
            return
        dialog = Adw.MessageDialog(
            transient_for=self, heading="Remove unused ODoH sources?",
            body=f"{', '.join(names)} will be removed from your config. dnscrypt-proxy keeps failing to "
                 "cache them and doesn't use them while Oblivious DoH is off. A backup of the config is kept.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("remove", "Remove")
        dialog.set_response_appearance("remove", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: self.remove_unused_sources(names) if r == "remove" else None)
        dialog.present()

    def remove_unused_sources(self, names):
        text, _ = self.pending_text()
        self.cache_files, self.cache_names = [], []
        self.write_main(remove_sources(text, names))
        after(15000, self.probe_cache)

    def add_odoh_sources(self):
        text, _ = self.pending_text()
        cache_dir = next((os.path.dirname(s["cache_file"]) for s in self.cfg.get("sources", {}).values()
                          if os.path.isabs(s.get("cache_file", ""))), "")
        blocks = [f"[sources.{name}]\n  urls = {toml_list(urls[:2])}\n"
                  f"  cache_file = {quote(os.path.join(cache_dir, cf))}\n"
                  f"  minisign_key = {quote(key)}\n  refresh_delay = 24\n  prefix = ''\n"
                  for name, urls, key, cf in self.missing_odoh_sources()]
        self.write_main(text.rstrip("\n") + "\n\n" + "\n".join(blocks))

    def build_relays(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        top = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "start", "end"):
            getattr(top, f"set_margin_{m}")(18)
        self.relay_search = Gtk.SearchEntry(placeholder_text="Search relays")
        self.relay_search.connect("search-changed", lambda _s: self.relay_list.invalidate_filter())
        self.relay_summary = Gtk.Label(xalign=0, wrap=True, css_classes=["dim-label"])
        top.append(self.relay_search)
        top.append(self.relay_summary)
        actions = Gtk.Box(spacing=8)
        pick = Gtk.Button(label="Select all shown", css_classes=["flat"],
                          tooltip_text="Select every relay matching the search (Ctrl+A)")
        pick.connect("clicked", lambda _b: self.select_shown(True))
        clear = Gtk.Button(label="Clear selection", css_classes=["flat"])
        clear.connect("clicked", lambda _b: self.set_relay_selection(set()))
        actions.append(pick)
        actions.append(clear)
        top.append(actions)
        box.append(top)

        self.relay_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        self.relay_list.set_filter_func(self.relay_filter)
        self.relay_list.set_placeholder(Gtk.Label(
            label="No relays match your search", margin_top=24,
            margin_bottom=24, css_classes=["dim-label"]))
        clamp = Adw.Clamp(maximum_size=760, child=self.relay_list)
        for m in ("bottom", "start", "end"):
            getattr(clamp, f"set_margin_{m}")(18)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(clamp)

        self.relay_download_btn = Gtk.Button(label="Download relay lists", halign=Gtk.Align.CENTER,
                                             css_classes=["pill", "suggested-action"])
        self.relay_download_btn.connect("clicked", lambda _b: self.download_resolvers())
        empty = Adw.StatusPage(
            icon_name="network-workgroup-symbolic", title="No relay list found",
            description="The relay lists have not been downloaded yet, or are not readable by your user. "
                        "Each download is checked against the minisign key in your config before it is saved.")
        empty.set_child(self.relay_download_btn)
        if not verification_available():
            self.relay_download_btn.set_sensitive(False)
            self.relay_download_btn.set_tooltip_text("Install python3-cryptography or minisign to verify downloads")

        self.relay_stack = Gtk.Stack(vexpand=True)
        self.relay_stack.add_named(scroll, "list")
        self.relay_stack.add_named(empty, "empty")
        box.append(self.relay_stack)
        return box

    def relay_filter(self, row):
        q = self.relay_search.get_text().lower()
        return not q or q in row.res["name"].lower() or q in row.res["desc"].lower()

    def rebuild_relays(self):
        clear_rows(self.relay_list)
        for r in self.relays:
            row = Adw.ActionRow(title=GLib.markup_escape_text(r["name"]),
                                subtitle=GLib.markup_escape_text(r["desc"]), subtitle_lines=2,
                                tooltip_text=r["desc"] or None)
            row.res = r
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER, active=r["name"] in self.relay_sel)
            check.connect("toggled", self.on_relay_toggled, r["name"])
            row.add_prefix(check)
            row.set_activatable_widget(check)
            row.add_suffix(Gtk.Label(label=r["proto"], css_classes=["dim-label", "caption"]))
            self.relay_list.append(row)
        self.update_relay_summary()

    def on_relay_toggled(self, check, name):
        if self.loading:
            return
        (self.relay_sel.add if check.get_active() else self.relay_sel.discard)(name)
        self.update_relay_summary()
        self.mark_dirty()

    def set_relay_selection(self, names):
        self.relay_sel = set(names)
        self.loading = True
        for row in list_rows(self.relay_list):
            row.get_activatable_widget().set_active(row.res["name"] in self.relay_sel)
        self.loading = False
        self.update_relay_summary()
        self.mark_dirty()

    def update_relay_summary(self):
        n = len(self.relay_sel)
        self.relay_stack.set_visible_child_name("list" if self.relays else "empty")
        self.relay_summary.set_text(
            "No relays selected: resolvers see your IP address directly" if not n
            else f"{n} selected. DNSCrypt and ODoH resolvers connect through these; DoH resolvers always connect directly")

    def routes(self):
        return self.cfg.get("anonymized_dns", {}).get("routes", [])

    def wildcard_via(self):
        return next((r.get("via", []) for r in self.routes() if r.get("server_name") == "*"), [])

    def new_routes(self):
        # Per-server routes are left alone; the GUI only manages the "*" route
        keep = [r for r in self.routes() if r.get("server_name") != "*"]
        if self.relay_sel:
            keep.append({"server_name": "*", "via": sorted(self.relay_sel)})
        return keep

    def server_filter(self, row):
        r = row.res
        q = self.search.get_text().lower()
        if q and q not in r["name"].lower() and q not in r["desc"].lower() and q not in r["proto"].lower():
            return False
        wanted = [k[6:] for k, b in self.chip.items() if k.startswith("proto:") and b.get_active()]
        if wanted and r["proto"] not in wanted:
            return False
        for key in ("dnssec", "nolog", "nofilter"):
            if self.chip[key].get_active() and not r[key]:
                return False
        return not (self.chip["selected"].get_active() and r["name"] not in self.selected)

    def load_resolvers(self):
        cfg_dir = os.path.dirname(self.config_path)
        dirs = [cfg_dir] + CACHE_DIRS + [USER_CACHE]
        candidates = []
        for src in self.cfg.get("sources", {}).values():
            cf = src.get("cache_file")
            if cf:
                candidates += [cf] if os.path.isabs(cf) else [os.path.join(d, cf) for d in dirs]
        for d in dirs:
            candidates += sorted(glob.glob(os.path.join(d, "*.md")))

        seen_files, seen, out, used = set(), set(), [], []
        for p in candidates:
            real = os.path.realpath(p)
            if real in seen_files or not os.path.isfile(real) or not os.access(real, os.R_OK):
                continue
            seen_files.add(real)
            try:
                with open(real, encoding="utf-8", errors="replace") as f:
                    found = parse_resolvers(f.read())
            except OSError:
                continue
            fresh = [r for r in found if r["name"] not in seen]
            for r in fresh:
                if r["name"] not in seen:
                    seen.add(r["name"])
                    out.append(r)
            if any(r["proto"] not in RELAY_PROTOS for r in fresh):
                used.append(real)

        for name, entry in self.cfg.get("static", {}).items():
            r = make_entry(name, "Static entry from your config", entry.get("stamp", ""))
            if r and name not in seen:
                seen.add(name)
                out.append(r)
                used.append("[static]")

        self.relays = sorted((r for r in out if r["proto"] in RELAY_PROTOS), key=lambda r: r["name"].lower())
        out = [r for r in out if r["proto"] not in RELAY_PROTOS]
        unreadable = [d for d in CACHE_DIRS if os.path.isdir(d) and not os.access(d, os.R_OK | os.X_OK)]
        if out:
            note = f"{len(out)} resolvers from {', '.join(dict.fromkeys(used))}"
        elif unreadable:
            note = f"No list found; {unreadable[0]} is not readable by your user"
        else:
            note = "No resolver list found on this system"
        return sorted(out, key=lambda r: r["name"].lower()), note

    def fetch_targets(self):
        out = []
        for name, src in self.cfg.get("sources", {}).items():
            urls = src.get("urls") or ([src["url"]] if src.get("url") else [])
            urls = [u for u in urls if u.startswith("https://")]
            key = src.get("minisign_key")
            cache_file = os.path.basename(src.get("cache_file", ""))
            if urls and key and cache_file:
                out.append((name, urls, key, cache_file))
        have = {t[3] for t in out}
        out += [d for d in (DEFAULT_SOURCE, *EXTRA_SOURCES) if d[3] not in have]
        return out

    def set_download_busy(self, busy):
        usable = verification_available() and not busy
        for b in (self.download_btn, self.refresh_btn, self.relay_download_btn):
            b.set_sensitive(usable)
        self.download_btn.set_label("Downloading…" if busy else "Download resolver list")
        self.relay_download_btn.set_label("Downloading…" if busy else "Download relay lists")

    def download_resolvers(self):
        if not verification_available():
            self.toast("Install python3-cryptography or minisign to verify downloads")
            return
        sources = self.fetch_targets()
        self.set_download_busy(True)

        def work():
            try:
                ok, errors = fetch_sources(sources, USER_CACHE)
            except (OSError, VerifyUnavailable) as e:
                ok, errors = [], [str(e) or "no signature verifier available"]

            def finish():
                self.set_download_busy(False)
                if ok:
                    self.resolvers, self.resolver_note = self.load_resolvers()
                    self.rebuild_servers()
                    self.rebuild_relays()
                if errors:
                    self.toast(f"Not saved, verification failed — {errors[0]}")
                elif ok:
                    self.toast(f"Downloaded and verified: {', '.join(ok)}")
                return False

            GLib.idle_add(finish)

        threading.Thread(target=work, daemon=True).start()

    def rebuild_servers(self):
        clear_rows(self.server_list)
        for r in self.resolvers:
            row = Adw.ActionRow(title=GLib.markup_escape_text(r["name"]),
                                subtitle=GLib.markup_escape_text(r["desc"]), subtitle_lines=2,
                                tooltip_text=r["desc"] or None)
            row.res = r
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER, active=r["name"] in self.selected)
            check.connect("toggled", self.on_server_toggled, r["name"])
            row.add_prefix(check)
            row.set_activatable_widget(check)
            tags = [r["proto"]]
            if r["dnssec"]:
                tags.append("DNSSEC")
            if r["nolog"]:
                tags.append("no logs")
            if r["nofilter"]:
                tags.append("unfiltered")
            row.add_suffix(Gtk.Label(label=" · ".join(tags), css_classes=["dim-label", "caption"]))
            self.server_list.append(row)
        # The official lists carry no DoT/DoQ stamps, so those chips end up disabled
        present = {r["proto"] for r in self.resolvers}
        for name in ("DNSCrypt", "DoH", "ODoH", "DoT", "DoQ"):
            b = self.chip[f"proto:{name}"]
            if name not in present:
                b.set_active(False)
            b.set_sensitive(name in present)
            b.set_tooltip_text("Show only the selected protocols" if name in present
                               else f"No {name} resolvers in the loaded lists")
        self.update_server_summary()

    def on_server_toggled(self, check, name):
        if self.loading:
            return
        (self.selected.add if check.get_active() else self.selected.discard)(name)
        self.update_server_summary()
        self.mark_dirty()
        if self.chip["selected"].get_active():
            self.server_list.invalidate_filter()

    def set_selection(self, names):
        self.selected = set(names)
        self.loading = True
        for row in list_rows(self.server_list):
            row.get_activatable_widget().set_active(row.res["name"] in self.selected)
        self.loading = False
        self.update_server_summary()
        self.mark_dirty()
        self.server_list.invalidate_filter()

    def update_server_summary(self):
        n = len(self.selected)
        self.server_stack.set_visible_child_name("list" if self.resolvers else "empty")
        self.server_source.set_text(self.resolver_note)
        self.server_summary.set_text(
            "Automatic: dnscrypt-proxy picks the fastest resolver that matches your filters" if not n
            else f"{n} selected: {', '.join(sorted(self.selected)[:4])}{'…' if n > 4 else ''}")
        self.servers_row.set_subtitle("Automatic (fastest matching your filters)" if not n
                                      else f"{n} chosen — {', '.join(sorted(self.selected)[:3])}{'…' if n > 3 else ''}")

    def build_settings(self):
        page = Adw.PreferencesPage()
        for title, desc, fields in build_groups():
            group = Adw.PreferencesGroup(title=title, description=desc)
            for f in fields:
                self.fields[f.key] = f
                f.connect(self.mark_dirty)
                group.add(f.row)
            page.add(group)
        return page

    def current(self, key):
        f = self.fields.get(key)
        return f.get() if f else self.cfg.get(key, [])

    def build_rules(self):
        page = Adw.PreferencesPage()
        group = Adw.PreferencesGroup(title="Name and IP lists",
                                     description="Plain-text files that dnscrypt-proxy reads from its config folder")
        self.rule_combo = Adw.ComboRow(title="List", model=Gtk.StringList.new([r[0] for r in RULES]))
        self.rule_combo.connect("notify::selected", lambda *_: self.load_rule())
        self.rule_hint = Adw.ActionRow(title="Format", css_classes=["property"], subtitle_lines=0)
        self.rule_state = Adw.ActionRow(title="Status", css_classes=["property"])
        self.rule_enable = Gtk.Button(label="Enable", valign=Gtk.Align.CENTER, css_classes=["suggested-action"])
        self.rule_enable.connect("clicked", lambda _b: self.enable_rule())
        self.rule_state.add_suffix(self.rule_enable)
        for r in (self.rule_combo, self.rule_hint, self.rule_state):
            group.add(r)
        page.add(group)

        editor = Adw.PreferencesGroup(title="Contents")
        self.rule_view = Gtk.TextView(monospace=True, top_margin=8, bottom_margin=8, left_margin=8, right_margin=8)
        scroll = Gtk.ScrolledWindow(min_content_height=320, css_classes=["card"])
        scroll.set_child(self.rule_view)
        editor.add(scroll)
        page.add(editor)

        actions = Adw.PreferencesGroup()
        row = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        discard = Gtk.Button(label="Discard changes")
        discard.connect("clicked", lambda _b: self.load_rule())
        save = Gtk.Button(label="Save and restart", css_classes=["suggested-action"])
        save.connect("clicked", lambda _b: self.save_rule())
        row.append(discard)
        row.append(save)
        actions.add(row)
        page.add(actions)
        return page

    def rule_info(self):
        title, fname, section, key, hint = RULES[self.rule_combo.get_selected()]
        val = self.cfg.get(key) if not section else self.cfg.get(section, {}).get(key)
        path = val or fname
        if not os.path.isabs(path):
            path = os.path.join(os.path.dirname(self.config_path), path)
        return fname, section, key, hint, bool(val), path

    def load_rule(self):
        fname, section, key, hint, enabled, path = self.rule_info()
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except FileNotFoundError:
            text = ""
        except OSError as e:
            text = ""
            self.toast(f"Cannot read {path}: {e}")
        self.rule_view.get_buffer().set_text(text)
        self.rule_hint.set_subtitle(GLib.markup_escape_text(hint))
        self.rule_state.set_subtitle(GLib.markup_escape_text(
            path if enabled else f"Not enabled in the config yet ({path})"))
        self.rule_enable.set_visible(not enabled)

    def save_rule(self):
        path = self.rule_info()[5]
        buf = self.rule_view.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)

        def done(rc, out):
            if rc:
                self.toast(f"Save failed: {out or 'cancelled'}")
                return
            self.toast("List saved, service restarted")
            self.after_restart()

        self.priv_write(path, text, done, backup=False)

    def enable_rule(self):
        fname, section, key, hint, enabled, path = self.rule_info()
        if section:
            if section in self.cfg:
                self.toast(f"[{section}] already exists without {key}; add the key on the Advanced page")
                return
            text = self.config_text.rstrip("\n") + f"\n\n[{section}]\n{key} = {quote(fname)}\n"
        else:
            text = set_key(self.config_text, key, quote(fname))
        self.write_main(text)

    def build_service_log(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(12)
        bar = Gtk.Box(spacing=8)
        self.log_search = Gtk.SearchEntry(placeholder_text="Filter log lines", hexpand=True)
        self.log_search.connect("search-changed", lambda _s: self.show_logs())
        self.log_level = Gtk.DropDown.new_from_strings(["All messages", "Warnings and errors"])
        self.log_level.connect("notify::selected", lambda *_: self.show_logs())
        self.follow = Gtk.CheckButton(label="Follow", active=True)
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda _b: self.refresh_logs())
        for w in (self.log_search, self.log_level, self.follow, refresh):
            bar.append(w)
        box.append(bar)
        self.log_view = Gtk.TextView(monospace=True, editable=False, cursor_visible=False,
                                     top_margin=8, bottom_margin=8, left_margin=8, right_margin=8)
        self.log_scroll = Gtk.ScrolledWindow(vexpand=True, css_classes=["card"])
        self.log_scroll.set_child(self.log_view)
        box.append(self.log_scroll)
        return box

    def refresh_logs(self):
        def done(rc, out):
            new = out.splitlines() if out else []
            if rc and not new:
                new = ["Could not read the journal (you may need to be in the systemd-journal group)."]
            self.log_lines = merge_logs(self.log_lines, new)
            self.show_logs()

        run(["journalctl", "-u", SERVICE, "-n", "1000", "--no-pager", "-o", "short-iso"], done, timeout=20)

    def show_logs(self):
        q = self.log_search.get_text().lower()
        only_bad = self.log_level.get_selected() == 1
        bad = ("[WARNING]", "[ERROR]", "[CRITICAL]", "[FATAL]")
        lines = [l for l in self.log_lines
                 if (not q or q in l.lower()) and (not only_bad or any(b in l for b in bad))]
        if lines == self.shown_logs:
            return
        prev, self.shown_logs = self.shown_logs, lines
        buf = self.log_view.get_buffer()
        adj = self.log_scroll.get_vadjustment()
        follow = self.follow.get_active() and adj.get_value() + adj.get_page_size() >= adj.get_upper() - 24

        def scroll_end():
            mark = buf.get_mark("log-end") or buf.create_mark("log-end", buf.get_end_iter(), False)
            buf.move_mark(mark, buf.get_end_iter())
            self.log_view.scroll_to_mark(mark, 0, False, 0, 0)
            return False

        if prev and lines[:len(prev)] == prev:
            buf.insert(buf.get_end_iter(), "\n" + "\n".join(lines[len(prev):]))
            if follow:
                GLib.idle_add(scroll_end)
            return
        anchor = None
        if not follow and prev:
            idx = self.log_view.get_line_at_y(int(self.log_view.get_visible_rect().y))[0].get_line()
            if idx < len(prev):
                top = prev[idx]
                anchor = len(lines) - 1 - lines[::-1].index(top) if top in lines else min(idx, max(len(lines) - 1, 0))
        buf.set_text("\n".join(lines))

        def restore():
            if anchor is None:
                return scroll_end()
            it = buf.get_start_iter()
            it.set_line(anchor)
            self.log_view.scroll_to_iter(it, 0, True, 0, 0)
            return False

        GLib.idle_add(restore)

    def follow_tick(self):
        if self.stack.get_visible_child_name() == "logs":
            if self.log_modes.get_visible_child_name() == "queries":
                if self.q_live.get_active():
                    self.refresh_queries()
            elif self.follow.get_active():
                self.refresh_logs()
        return True

    def build_raw(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(18)

        group = Adw.PreferencesGroup()
        self.path_row = Adw.ActionRow(title="Config file", css_classes=["property"])
        browse = Gtk.Button(label="Browse…", valign=Gtk.Align.CENTER)
        browse.connect("clicked", lambda _b: self.choose_config())
        self.path_row.add_suffix(browse)
        group.add(self.path_row)
        box.append(group)

        self.raw_view = Gtk.TextView(monospace=True, top_margin=8, bottom_margin=8, left_margin=8, right_margin=8)
        scroll = Gtk.ScrolledWindow(vexpand=True, css_classes=["card"])
        scroll.set_child(self.raw_view)
        box.append(scroll)

        row = Gtk.Box(spacing=8)
        validate = Gtk.Button(label="Validate saved file")
        validate.connect("clicked", lambda _b: self.validate())
        restore = Gtk.Button(label="Restore backup")
        restore.connect("clicked", lambda _b: self.restore_backup())
        save = Gtk.Button(label="Save and restart", css_classes=["suggested-action"], halign=Gtk.Align.END, hexpand=True)
        save.connect("clicked", lambda _b: self.save_raw())
        for w in (validate, restore, save):
            row.append(w)
        box.append(row)
        return box

    def choose_config(self):
        dialog = Gtk.FileDialog(title="Choose dnscrypt-proxy.toml")

        def done(d, result):
            try:
                f = d.open_finish(result)
            except GLib.Error:
                return
            self.config_path = f.get_path()
            self.load_config()

        dialog.open(self, None, done)

    def validate(self):
        binary = shutil.which(SERVICE)
        if not binary:
            self.toast("dnscrypt-proxy binary not found in PATH")
            return
        run([binary, "-check", "-config", self.config_path],
            lambda rc, out: self.toast("Config is valid" if rc == 0 else f"Invalid: {out.splitlines()[-1] if out else 'unknown error'}"),
            timeout=30)
    def save_raw(self):
        buf = self.raw_view.get_buffer()
        self.write_main(buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False))

    def load_config(self):
        self.path_row.set_subtitle(GLib.markup_escape_text(self.config_path))
        try:
            with open(self.config_path, encoding="utf-8") as f:
                self.config_text = f.read()
        except OSError as e:
            self.config_text = ""
            self.toast(f"Cannot read {self.config_path}: {e.strerror}. Pick the file on the Advanced page.")
        self.raw_view.get_buffer().set_text(self.config_text)
        self.fill()

    def fill(self):
        try:
            self.cfg = tomllib.loads(self.config_text)
        except tomllib.TOMLDecodeError as e:
            self.cfg = {}
            self.toast(f"Config does not parse: {e}")
        self.loading = True
        for f in self.fields.values():
            f.set(self.cfg.get(f.key, f.default))
            self.original[f.key] = f.get()
        self.selected = set(self.cfg.get("server_names", []))
        self.original_selected = set(self.selected)
        self.relay_sel = set(self.wildcard_via())
        self.original_relay_sel = set(self.relay_sel)
        self.resolvers, self.resolver_note = self.load_resolvers()
        self.rebuild_servers()
        self.rebuild_relays()
        self.load_rule()
        self.listen_row.set_subtitle(", ".join(self.current("listen_addresses")))
        self.loading = False
        self.clear_dirty()
        self.update_warnings()
        self.refresh_queries(True)

    def pending_text(self):
        text = self.config_text
        changed = 0
        for key, f in self.fields.items():
            val = f.get()
            if val != self.original.get(key):
                text = set_key(text, key, f.literal(val))
                changed += 1
        if self.selected != self.original_selected:
            text = set_key(text, "server_names", toml_list(sorted(self.selected)))
            changed += 1
        if self.relay_sel != self.original_relay_sel:
            text = set_routes(text, self.new_routes())
            changed += 1
        return text, changed

    def apply(self):
        text, changed = self.pending_text()
        if not changed:
            self.clear_dirty()
            self.toast("No changes to apply")
            return
        self.write_main(text)

    def write_main(self, text, folder=("", "", "")):
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            self.toast(f"Not saved, invalid TOML: {e}")
            return

        def done(rc, out):
            self.apply_btn.set_sensitive(True)
            if rc:
                self.toast(f"Save failed: {out or 'cancelled'}")
                return
            self.config_text = text
            self.raw_view.get_buffer().set_text(text)
            self.fill()
            self.toast("Saved, service restarted")
            self.after_restart(offer_restore=True)

        def save():
            self.apply_btn.set_sensitive(False)
            self.priv_write(self.config_path, text, done, backup=text != self.config_text, folder=folder)

        self.check_config(text, save)

    def run_check(self, binary, body, done):
        name = os.path.basename(self.config_path)
        tmp = tempfile.mkdtemp(prefix="dnscrypt-gui-")
        # relative paths in the config resolve against its own folder, so mirror that folder
        try:
            for entry in os.listdir(os.path.dirname(self.config_path)):
                if entry != name:
                    os.symlink(os.path.join(os.path.dirname(self.config_path), entry), os.path.join(tmp, entry))
        except OSError:
            pass
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(body)

        def finished(rc, out):
            shutil.rmtree(tmp, ignore_errors=True)
            done(rc, out)

        run([binary, "-check", "-config", path], finished, timeout=20)

    def check_config(self, text, proceed):
        binary = shutil.which(SERVICE)
        if not binary:
            proceed()
            return
        results = {}

        def got(label):
            def cb(rc, out):
                results[label] = (rc, out)
                if len(results) < 2:
                    return
                # Only complain when the current config passes, so a setup that already fails the
                # check (unreadable cache, old binary) doesn't nag on every save
                (old_rc, _), (new_rc, new_out) = results["old"], results["new"]
                if new_rc and not old_rc and "timed out" not in new_out:
                    self.confirm_save(check_problem(new_out), proceed)
                else:
                    proceed()
            return cb

        self.run_check(binary, self.config_text, got("old"))
        self.run_check(binary, text, got("new"))

    def confirm_save(self, problem, proceed):
        dialog = Adw.MessageDialog(transient_for=self, heading="dnscrypt-proxy rejected this config",
                                   body=f"{problem}\n\nYour current config passes the same check, "
                                        "so this change is the likely cause.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("save", "Save anyway")
        dialog.set_response_appearance("save", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: proceed() if r == "save" else None)
        dialog.present()
    def after_restart(self, offer_restore=False):
        def check():
            def got(rc, out):
                self.refresh_status()
                if out != "active":
                    if offer_restore:
                        self.toast("dnscrypt-proxy is not running after that change", "Restore backup", self.restore_backup)
                    else:
                        self.toast("dnscrypt-proxy is not running after that change")

            run(["systemctl", "is-active", SERVICE], got)

        after(2500, check)

    def run_system_dns(self):
        target = self.system_dns_target()
        if not target:
            return
        snapshot = [{k: x[k] for k in ("link", "servers", "domains", "default")} for x in self.hijack]
        conf = (f"[Resolve]\nDNS=\nDNS={target}\nDomains=~.\nDNSOverTLS=no\nFallbackDNS=\n"
                f"# dnscrypt-gui-links: {json.dumps(snapshot)}\n")
        link_cmds = []
        for x in self.hijack:
            link = shlex.quote(x["link"])
            rest = [d for d in x["domains"] if d != "~."]
            if "~." in x["domains"] and not rest:
                link_cmds.append(f"resolvectl revert {link}")
                continue
            link_cmds.append(f"resolvectl default-route {link} no")
            if "~." in x["domains"]:
                link_cmds.append(f"resolvectl domain {link} " + " ".join(shlex.quote(d) for d in rest))
        # restarting resolved drops runtime link settings, so links are adjusted afterwards
        dropin = shlex.quote(DNS_DROPIN)
        script = "\n".join([
            f"d={shlex.quote(os.path.dirname(DNS_DROPIN))}",
            'install -d -m 755 "$d" && t=$(mktemp "$d/.tmp.XXXXXX") || exit 1',
            f'if cat > "$t" && chmod 644 "$t" && mv -f "$t" {dropin} && systemctl restart systemd-resolved; '
            'then :; else rm -f "$t"; exit 1; fi',
            "sleep 1", *[f"{c} || true" for c in link_cmds],
            "ok=0",
            "for i in 1 2 3 4 5; do getent ahosts example.com >/dev/null 2>&1 && ok=1 && break; sleep 2; done",
            'if [ "$ok" = 0 ]; then',
            f"  rm -f {dropin}; systemctl restart systemd-resolved; sleep 1",
            *[f"  {c} || true" for c in link_restore_cmds(snapshot)],
            "  exit 3",
            "fi"])

        def finished(rc, out):
            if rc == 3:
                self.toast("Lookups failed after the change, so your previous DNS settings were put back")
            elif rc:
                self.toast(f"Could not change system DNS: {out or 'cancelled'}")
            else:
                self.toast("System DNS now goes through dnscrypt-proxy", "Undo", self.restore_system_dns)
            self.refresh_status()

        run(["pkexec", "sh", "-c", script], finished, stdin=conf)

    def restore_system_dns(self):
        def done(rc, out):
            if rc:
                self.toast(f"Restore failed: {out or 'cancelled'}")
            else:
                self.toast("Previous system DNS settings restored")
            self.refresh_status()

        script = "\n".join([f"rm -f {shlex.quote(DNS_DROPIN)} && systemctl restart systemd-resolved || exit 1",
                            "sleep 1", *[f"{c} || true" for c in link_restore_cmds(saved_links())]])
        run(["pkexec", "sh", "-c", script], done)
    def on_boot_toggled(self, row, _p):
        verb = "enable" if row.get_active() else "disable"

        def done(rc, out):
            if rc:
                self.toast(f"Could not {verb}: {out or 'cancelled'}")
                self.refresh_status()
            else:
                self.toast(f"Service {verb}d")

        run(["pkexec", "systemctl", verb, SERVICE], done)

    def service_action(self, action):
        def done(rc, out):
            for b in (self.toggle_btn, self.restart_btn):
                b.set_sensitive(True)
            if rc:
                self.toast(f"systemctl {action} failed: {out or 'cancelled'}")
            self.refresh_status()
            self.refresh_logs()

        for b in (self.toggle_btn, self.restart_btn):
            b.set_sensitive(False)
        run(["pkexec", "systemctl", action, SERVICE], done)
        after(1500, self.refresh_status)
    def create_cache_dir(self):
        dirs = " ".join(shlex.quote(d) for d in self.cache_missing)

        def got_user(rc, out):
            user = out.strip() if rc == 0 else ""
            owner = f"-o {shlex.quote(user)} " if user else ""
            script = (f"install -d -m 755 {owner}{dirs} && (restorecon {dirs} 2>/dev/null || true) "
                      f"&& systemctl restart {shlex.quote(SERVICE)}")

            def done(rc, out):
                if rc:
                    self.toast(f"Could not create the folder: {out or 'cancelled'}")
                    return
                self.cache_files, self.cache_names, self.cache_missing = [], [], []
                self.update_warnings()
                self.toast("Cache folder created, service restarted")
                self.after_restart()
                after(20000, self.probe_cache)

            run(["pkexec", "sh", "-c", script], done)

        run(["systemctl", "show", SERVICE, "-p", "User", "--value"], got_user)
    def restore_backup(self):
        script = 'cp -f "$1.bak" "$1" && systemctl restart "$2"'

        def done(rc, out):
            if rc:
                self.toast(f"Restore failed: {out or 'no backup or cancelled'}")
                return
            self.toast("Previous config restored")
            self.load_config()
            self.after_restart()

        run(["pkexec", "sh", "-c", script, "sh", self.config_path, SERVICE], done)
    def priv_write(self, path, text, done, backup, folder=("", "", "")):
        script = ('f=$1; if [ -n "$4" ]; then install -d -m 755 "$4" && { [ -z "$5" ] || chown "$5" "$4"; } '
                  '&& { restorecon "$4" 2>/dev/null || true; } || exit 1; '
                  'if [ -n "$6" ]; then ' + GRANT_READ.format(u="$6", d="$4") + ' || true; fi; fi; '
                  'if [ "$2" = 1 ] && [ -e "$f" ]; then cp -f --remove-destination "$f" "$f.bak" || exit 1; fi; '
                  't=$(mktemp "$f.XXXXXX") || exit 1; '
                  'if cat > "$t" && chmod 644 "$t" && mv -f "$t" "$f" && systemctl restart "$3"; '
                  'then :; else rm -f "$t"; exit 1; fi')
        run(["pkexec", "sh", "-c", script, "sh", path, "1" if backup else "0", SERVICE, *folder], done, stdin=text)

    def allow_query_log(self, path):
        grant = GRANT_READ.format(u="$3", d="$1")
        script = (f'{grant} && {{ [ ! -e "$2" ] || setfacl -m "u:$3:r" "$2"; }} '
                  '|| { chmod 755 "$1" && { [ ! -e "$2" ] || chmod 644 "$2"; }; }')

        def done(rc, out):
            self.toast("You can read the query log now" if rc == 0 else f"Could not change access: {out or 'cancelled'}")
            self.refresh_queries(True)

        run(["pkexec", "sh", "-c", script, "sh", os.path.dirname(path), path, str(os.getuid())], done)

    def build_logs(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        service = Gtk.ToggleButton(label="Service log", active=True)
        queries = Gtk.ToggleButton(label="DNS queries", group=service)
        modes = Gtk.Box(css_classes=["linked"], halign=Gtk.Align.CENTER, margin_top=12)
        modes.append(service)
        modes.append(queries)
        self.log_modes = Gtk.Stack(vexpand=True)
        self.log_modes.add_named(self.build_service_log(), "service")
        self.log_modes.add_named(self.build_queries(), "queries")
        queries.connect("toggled", lambda b: self.pick_log_mode("queries" if b.get_active() else "service"))
        box.append(modes)
        box.append(self.log_modes)
        return box

    def pick_log_mode(self, name):
        self.log_modes.set_visible_child_name(name)
        if name == "queries":
            self.refresh_queries(True)
        else:
            self.refresh_logs()

    def build_queries(self):
        self.q_all, self.q_shown, self.q_type_names = [], None, []
        self.q_stick = self.q_busy = False
        self.q_pin_id = self.q_frames = 0
        off = Adw.StatusPage(icon_name="system-search-symbolic", title="Query log is off",
                             description="See every name looked up through dnscrypt-proxy and whether it was "
                                         "blocked. Entries are stored as plain text on this computer.")
        turn_on = Gtk.Button(label="Turn on query log", halign=Gtk.Align.CENTER,
                             css_classes=["pill", "suggested-action"])
        turn_on.connect("clicked", lambda _b: self.confirm_query_log())
        off.set_child(turn_on)
        self.q_empty = Adw.StatusPage(icon_name="system-search-symbolic")
        self.q_fix = Gtk.Button(label="Create folder and restart", halign=Gtk.Align.CENTER, visible=False,
                                css_classes=["pill", "suggested-action"])
        self.q_fix.connect("clicked", lambda _b: self.set_query_log(self.query_log_path()))
        self.q_allow = Gtk.Button(label="Allow reading", halign=Gtk.Align.CENTER, visible=False,
                                  css_classes=["pill", "suggested-action"])
        self.q_allow.connect("clicked", lambda _b: self.allow_query_log(self.query_log_path()))
        fixes = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        fixes.append(self.q_fix)
        fixes.append(self.q_allow)
        self.q_empty.set_child(fixes)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(12)
        self.q_banner = Adw.Banner(title="Turn on the block log to see which rule blocked each name",
                                   button_label="Turn on", use_markup=False)
        self.q_banner.connect("button-clicked", lambda _b: self.enable_block_log())
        box.append(self.q_banner)

        top = Gtk.Box(spacing=8)
        self.q_search = Gtk.SearchEntry(placeholder_text="Filter by name or device", hexpand=True)
        self.q_search.connect("search-changed", lambda _s: self.show_queries())
        top.append(self.q_search)
        top.append(self.build_summary())
        box.append(top)

        bar = Gtk.Box(spacing=8)
        self.q_kind = Gtk.DropDown.new_from_strings(["All results", "Blocked", "Failed"])
        self.q_kind.connect("notify::selected", lambda *_: self.show_queries())
        self.q_type = Gtk.DropDown.new_from_strings(["All types"])
        self.q_type.connect("notify::selected", lambda *_: self.q_busy or self.show_queries())
        self.q_live = Gtk.CheckButton(label="Follow", active=True, tooltip_text="Keep the newest query in view")
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda _b: self.refresh_queries(True))
        for w in (self.q_kind, self.q_type, Gtk.Box(hexpand=True), self.q_live, refresh):
            bar.append(w)
        box.append(bar)

        info = Gtk.Box(spacing=8)
        self.q_count = Gtk.Label(xalign=0, hexpand=True, css_classes=["dim-label"])
        self.q_latest = Gtk.Button(icon_name="go-bottom-symbolic", visible=False, css_classes=["flat"],
                                   tooltip_text="Jump to the newest query")
        self.q_latest.connect("clicked", lambda _b: self.refresh_queries(True))
        stop = Gtk.Button(label="Turn off", css_classes=["flat"], tooltip_text="Stop recording queries")
        stop.connect("clicked", lambda _b: self.set_query_log(""))
        for w in (self.q_count, self.q_latest, stop):
            info.append(w)
        box.append(info)

        self.q_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        clamp = Adw.Clamp(maximum_size=900, child=self.q_list)
        for m in ("top", "bottom", "start", "end"):
            getattr(clamp, f"set_margin_{m}")(4)
        self.q_scroll = Gtk.ScrolledWindow(vexpand=True)
        self.q_scroll.set_child(clamp)
        adj = self.q_scroll.get_vadjustment()
        adj.connect("changed", lambda _a: self.q_stick and self.q_to_end())
        adj.connect("value-changed", lambda _a: self.q_latest.set_visible(not self.q_near_end()))
        box.append(self.q_scroll)

        self.q_stack = Gtk.Stack(vexpand=True)
        self.q_stack.add_named(off, "off")
        self.q_stack.add_named(box, "list")
        self.q_stack.add_named(self.q_empty, "empty")
        return self.q_stack

    def q_near_end(self):
        adj = self.q_scroll.get_vadjustment()
        return adj.get_value() + adj.get_page_size() >= adj.get_upper() - 24

    def q_to_end(self):
        adj = self.q_scroll.get_vadjustment()
        adj.set_value(adj.get_upper() - adj.get_page_size())

    def q_pin(self):
        # keep pinning to the end until a few frames have laid out the new rows
        self.q_frames = 4
        if self.q_pin_id:
            return

        def tick(_w, _clock):
            self.q_to_end()
            self.q_frames -= 1
            if self.q_frames > 0:
                return GLib.SOURCE_CONTINUE
            self.q_stick = False
            self.q_pin_id = 0
            return GLib.SOURCE_REMOVE

        self.q_pin_id = self.q_scroll.add_tick_callback(tick)

    def build_summary(self):
        self.q_sum = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, margin_top=8, margin_bottom=8,
                             margin_start=8, margin_end=8)
        scroll = Gtk.ScrolledWindow(propagate_natural_height=True, max_content_height=480, min_content_width=320,
                                    hscrollbar_policy=Gtk.PolicyType.NEVER, child=self.q_sum)
        pop = Gtk.Popover(child=scroll)
        pop.connect("show", lambda p: self.fill_summary(p))
        return Gtk.MenuButton(label="Summary", popover=pop, tooltip_text="Top names, devices and resolver speed")

    def fill_summary(self, pop):
        while (child := self.q_sum.get_first_child()) is not None:
            self.q_sum.remove(child)
        s = summarize_queries(self.q_all)
        self.summary_section(pop, "Top names", s["domains"], self.q_search.set_text)
        self.summary_section(pop, "Top blocked", s["blocked"], self.q_search.set_text)
        self.summary_section(pop, "Top devices", s["devices"], self.q_search.set_text)
        self.summary_section(pop, "Record types", s["types"], self.pick_type)
        self.summary_section(pop, "Resolver speed", [(n, f"{ms} ms · {c}") for n, ms, c in s["servers"]], None)
        if not self.q_sum.get_first_child():
            self.q_sum.append(Gtk.Label(label="Nothing to summarize yet", css_classes=["dim-label"]))

    def summary_section(self, pop, title, pairs, pick):
        if not pairs:
            return
        self.q_sum.append(Gtk.Label(label=title, xalign=0, margin_top=6, css_classes=["heading"]))
        for name, n in pairs:
            row = Gtk.Box(spacing=12)
            row.append(Gtk.Label(label=name if len(name) < 36 else name[:35] + "…", xalign=0, hexpand=True,
                                 tooltip_text=name))
            row.append(Gtk.Label(label=str(n), css_classes=["dim-label"]))
            if pick is None:
                self.q_sum.append(row)
                continue
            btn = Gtk.Button(child=row, css_classes=["flat"])
            btn.connect("clicked", lambda _b, v=name: (pick(v), pop.popdown()))
            self.q_sum.append(btn)

    def pick_type(self, name):
        if name in self.q_type_names:
            self.q_type.set_selected(self.q_type_names.index(name) + 1)

    def query_log_path(self):
        section = self.cfg.get("query_log")
        path = str(section.get("file", "")) if isinstance(section, dict) else ""
        if path and not os.path.isabs(path):
            path = os.path.join(os.path.dirname(self.config_path), path)
        return path

    def query_notice(self, title, text):
        self.q_shown = None
        self.q_fix.set_visible(False)
        self.q_allow.set_visible(False)
        self.q_empty.set_title(title)
        self.q_empty.set_description(GLib.markup_escape_text(text))
        self.q_stack.set_visible_child_name("empty")

    def refresh_queries(self, force=False):
        path = self.query_log_path()
        if not path:
            self.q_stack.set_visible_child_name("off")
            return
        if path.startswith("/dev/"):
            self.query_notice("Queries are not saved to a file",
                              f"They go to {path}. Set a log file path on the Advanced page to browse them here.")
            return
        # leave the list alone while someone is reading further up
        if not force and self.q_stack.get_visible_child_name() == "list" and not self.q_near_end():
            return

        def done(rc, out):
            if path != self.query_log_path():
                return
            if rc and "Permission denied" in out:
                self.query_notice("The query log is private",
                                  "Only the service can read it right now. "
                                  + ("Allow your account to read it?" if "dnscrypt" in os.path.dirname(path)
                                     else f"Change the access of {path} to read it here."))
                self.q_allow.set_visible("dnscrypt" in os.path.dirname(path))
            elif rc and "No such file" not in out:
                self.query_notice("Cannot read the query log", f"{path}\n{out}")
            elif rc:
                missing = not os.path.isdir(os.path.dirname(path))
                self.query_notice("Waiting for the first query",
                                  f"{path} does not exist yet. "
                                  + ("Its folder is missing, so the service cannot create it." if missing else
                                     "If it never appears, the service may not be allowed to write there; "
                                     "the Service log should say why."))
                self.q_fix.set_visible(missing)
            else:
                self.q_all = parse_query_log(out.splitlines())
                self.load_reasons(force)

        run(["tail", "-n", str(QUERY_TAIL), "--", path], done, timeout=10)

    def block_log_path(self):
        section = self.cfg.get("blocked_names")
        path = str(section.get("log_file", "")) if isinstance(section, dict) else ""
        if path and not os.path.isabs(path):
            path = os.path.join(os.path.dirname(self.config_path), path)
        return path

    def load_reasons(self, jump):
        path = self.block_log_path()

        def apply(why):
            for e in self.q_all:
                e["why"] = why.get(e["name"], "") if e["result"] in QUERY_BLOCKED else ""
            self.show_queries(jump)

        if not path or path.startswith("/dev/"):
            apply({})
            return
        run(["tail", "-n", str(QUERY_TAIL), "--", path],
            lambda rc, out: apply(parse_block_log(out.splitlines()) if rc == 0 else {}), timeout=10)

    def sync_type_filter(self):
        names = sorted({e["qtype"] for e in self.q_all})
        if names == self.q_type_names:
            return
        i = self.q_type.get_selected()
        keep = self.q_type_names[i - 1] if 0 < i <= len(self.q_type_names) else None
        self.q_busy = True
        self.q_type_names = names
        self.q_type.set_model(Gtk.StringList.new(["All types", *names]))
        self.q_type.set_selected(names.index(keep) + 1 if keep in names else 0)
        self.q_busy = False

    def show_queries(self, jump=False):
        if not self.q_all:
            self.query_notice("No queries yet", "Look something up and it will show here.")
            return
        self.sync_type_filter()
        q = self.q_search.get_text().lower()
        only = {1: QUERY_BLOCKED, 2: QUERY_FAILED}.get(self.q_kind.get_selected())
        i = self.q_type.get_selected()
        kind = self.q_type_names[i - 1] if 0 < i <= len(self.q_type_names) else None
        rows = [e for e in self.q_all
                if (not q or q in e["name"].lower() or q in e["client"].lower())
                and (only is None or e["result"] in only) and (kind is None or e["qtype"] == kind)]
        shown = rows[-QUERY_ROWS:]
        self.q_stack.set_visible_child_name("list")
        blocked = sum(e["result"] in QUERY_BLOCKED for e in rows)
        text = f"{len(rows)} of the last {len(self.q_all)} queries"
        if blocked:
            text += f" · {blocked} blocked"
        if len(rows) > len(shown):
            text += f" · latest {len(shown)} shown"
        self.q_count.set_label(text)
        section = self.cfg.get("blocked_names")
        names_rule = isinstance(section, dict) and bool(section.get("blocked_names_file"))
        self.q_banner.set_revealed(names_rule and not self.block_log_path()
                                   and any(e["result"] in QUERY_BLOCKED for e in self.q_all))
        prev = self.q_shown
        if shown == prev and not jump:
            return
        grew = prev is not None and shown[:len(prev)] == prev
        stick = jump or not grew or (self.q_live.get_active() and self.q_near_end())
        today = time.strftime("%Y-%m-%d")
        if not grew:
            clear_rows(self.q_list)
        for e in shown[len(prev):] if grew else shown:
            self.q_list.append(self.query_row(e, today))
        self.q_shown = shown
        self.q_stick = stick
        if stick:
            self.q_pin()

    def query_row(self, e, today):
        via = "" if e["server"] == "-" else e["server"] + (f" via {e['relay']}" if e["relay"] != "-" else "")
        when = e["time"][11:] if e["time"].startswith(today) else e["time"]
        why = f"blocked by {e['why']}" if e.get("why") else ""
        parts = (when, e["qtype"], e["client"], e["ms"], via, why)
        row = Adw.ActionRow(title=GLib.markup_escape_text(e["name"]),
                            subtitle=GLib.markup_escape_text(" · ".join(p for p in parts if p and p != "-")))
        kind = "error" if e["result"] in QUERY_BLOCKED else "warning" if e["result"] in QUERY_FAILED else "dim-label"
        label = QUERY_RESULTS.get(e["result"], "Failed" if e["result"] in QUERY_FAILED else e["result"])
        row.add_suffix(Gtk.Label(label=label, css_classes=[kind, "caption"]))
        return row

    def confirm_query_log(self):
        dialog = Adw.MessageDialog(
            transient_for=self, heading="Record DNS queries?",
            body="dnscrypt-proxy will log every name looked up on this computer, with the time and the device "
                 "that asked. The file is plain text and may be readable by other users here. "
                 "You can turn this off again on this page.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("enable", "Turn On")
        dialog.set_response_appearance("enable", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _d, r: self.set_query_log(QUERY_LOG_FILE) if r == "enable" else None)
        dialog.present()

    def set_query_log(self, path):
        self.save_log_path("query_log", "file", path)

    def enable_block_log(self):
        folder = os.path.dirname(self.query_log_path() or QUERY_LOG_FILE)
        self.save_log_path("blocked_names", "log_file", os.path.join(folder, "blocked-names.log"))

    def save_log_path(self, section, key, path):
        if self.apply_btn.get_visible():
            self.toast("Apply or revert your other changes first")
            return
        if not self.config_text.strip():
            self.toast("The config is not loaded; pick the file on the Advanced page")
            return
        text = set_section_key(self.config_text, section, key, quote(path))
        folder = os.path.dirname(path)
        if not path or os.path.isdir(folder):
            self.write_main(text)
            return
        run(["systemctl", "show", SERVICE, "-p", "User", "--value"],
            lambda rc, out: self.write_main(text, (folder, out.strip() if rc == 0 else "", str(os.getuid()))))


class App(Adw.Application):
    def __init__(self):
        super().__init__(application_id="local.DnscryptGui")

    def do_activate(self):
        (self.props.active_window or Window(self)).present()


if __name__ == "__main__":
    if "--install" in sys.argv[1:]:
        sys.exit(install_launcher())
    if "--uninstall" in sys.argv[1:]:
        sys.exit(uninstall_launcher())
    sys.exit(App().run(sys.argv))
