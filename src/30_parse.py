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
