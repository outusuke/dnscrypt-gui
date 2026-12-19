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
