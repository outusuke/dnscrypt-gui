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
