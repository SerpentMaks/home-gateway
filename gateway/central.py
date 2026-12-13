import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile

HP, ROUTER, IFACE, LAN = "GW_ADDRESS", "GW_ROUTER", "GW_DEVICE", "GW_NETWORK"
CLIENTS = "GW_CLIENTS".split(",")
CORE = "hp-vpn-core.service"
OLD = "hp-vpn-gateway.service"
UNIT = "hp-vpn-central.service"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
BASE = Path("/usr/local/lib/hp-vpn-central")
BIN = BASE / "central.py"
CONFIG_DIR = Path("/etc/hp-vpn-central")
CONFIG = CONFIG_DIR / "config.json"
POLICY = Path("/etc/hp-vpn-policy/policy.json")
STATE = Path("/run/hp-vpn-central-state")
TABLE, OLD_TABLE = "hp_vpn_central", "hp_vpn_gateway"
PORT, RT, PREF, MARK = "19481", "19481", "19481", "0x485001"
FAKE_POOL = "198.18.0.0/16"
SYS = Path("/proc/sys/net/ipv4")
VALUES = (f"conf/{IFACE}/forwarding", "conf/all/send_redirects", f"conf/{IFACE}/send_redirects", f"conf/{IFACE}/accept_redirects")
EXCLUDED = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4"
EXCLUDED_NETS = tuple(ipaddress.ip_network(x.strip()) for x in EXCLUDED.split(","))

SERVICE = f'''[Unit]
Description=HP central IPv4 split gateway
Wants=network-online.target {CORE}
After=network-online.target
After={CORE}

[Service]
Type=oneshot
RemainAfterExit=yes
RuntimeDirectory=hp-vpn-central-state
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ExecStart=/usr/bin/python3 {BIN} start
ExecStop=/usr/bin/python3 {BIN} stop
ExecStopPost=/usr/bin/python3 {BIN} stop
TimeoutStartSec=45
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths={STATE}
CapabilityBoundingSet=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
'''


def say(*a):
    print(*a, flush=True)


def run(*a, check=True, timeout=20):
    p = subprocess.run([str(x) for x in a], capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, "LC_ALL": "C"})
    if check and p.returncode:
        raise RuntimeError(f"{Path(a[0]).name} returned {p.returncode}: " + " ".join(p.stderr.split())[:300])
    return p


def active(unit):
    return run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0


def enabled(unit):
    return run("systemctl", "is-enabled", unit, check=False).stdout.strip() == "enabled"


def tables():
    return run("nft", "list", "tables").stdout.splitlines()


def priorities():
    return sorted(x["priority"] for x in json.loads(run("ip", "-j", "-4", "rule", "show").stdout))


def routes19481():
    p = run("ip", "-4", "route", "show", "table", RT, check=False)
    if p.returncode and "FIB table does not exist" not in p.stderr:
        raise RuntimeError("Cannot inspect reserved route table")
    return p.stdout.strip()


def read_sys(k):
    return (SYS / k).read_text().strip()


def write_sys(k, v):
    if k not in VALUES or v not in ("0", "1"):
        raise RuntimeError("Invalid forwarding setting")
    (SYS / k).write_text(v + "\n")
    if read_sys(k) != v:
        raise RuntimeError("Failed to set " + k)


def rule_args():
    return ("pref", PREF, "iif", IFACE, "from", LAN, "fwmark", MARK + "/0xffffffff", "lookup", RT)


def upstream():
    if socket.gethostname() != "GW_HOSTNAME":
        raise RuntimeError("Run on GW_HOSTNAME only")
    a = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", IFACE).stdout)
    if not any(i.get("local") == HP and i.get("prefixlen") == 24 for x in a for i in x.get("addr_info", [])):
        raise RuntimeError("HP LAN address changed")
    r = json.loads(run("ip", "-j", "-4", "route", "get", "1.1.1.1").stdout)[0]
    if r.get("gateway") != ROUTER or r.get("dev") != IFACE:
        raise RuntimeError("HP upstream route is not upstream router")
    if read_sys("ip_forward") != "0" or read_sys(VALUES[0]) != "0":
        raise RuntimeError("Forwarding baseline changed")
    saved = {k: read_sys(k) for k in VALUES}
    if any(v not in ("0", "1") for v in saved.values()):
        raise RuntimeError("Unexpected sysctl baseline")
    return saved


def allowed_net(value):
    n = ipaddress.IPv4Network(value, strict=True)
    if not n.is_global or n.prefixlen < 16 or any(n.overlaps(x) for x in EXCLUDED_NETS):
        raise ValueError("Not a permitted public IPv4 network")
    return n


def validate(cfg):
    if cfg.get("schema") != 1 or cfg.get("clients") != CLIENTS or cfg.get("selected_failure") != "block":
        raise RuntimeError("Unexpected client list")
    if cfg.get("test_vpn_ips") != [] or cfg.get("dns") != "fakedns":
        raise RuntimeError("Unexpected test scope")
    if cfg["dns"] == "fakedns" and cfg.get("fake_pool") != FAKE_POOL:
        raise RuntimeError("Unexpected FakeDNS pool")
    network_values = list(cfg["vpn_networks"]) + [str(ipaddress.IPv4Address(a)) + "/32" for a in cfg["test_vpn_ips"]]
    networks = list(ipaddress.collapse_addresses(allowed_net(x) for x in network_values))
    if not networks or len(networks) > 80:
        raise RuntimeError("Invalid selected network list")
    return [str(x) for x in networks]


def render(cfg):
    nets = ", ".join(validate(cfg))
    fake_rule = (f'  iifname "{IFACE}" ip saddr @clients ip daddr {FAKE_POOL} jump selected\n'
                 if cfg["dns"] == "fakedns" else "")
    dns_guard = (f''' chain dns_input {{
  type filter hook input priority filter; policy accept;
  iifname "lo" ip daddr {HP} meta l4proto {{ tcp, udp }} th dport 53 accept
  iifname "{IFACE}" ip saddr @clients ip daddr {HP} meta l4proto {{ tcp, udp }} th dport 53 counter accept
  ip daddr {HP} meta l4proto {{ tcp, udp }} th dport 53 counter drop
 }}
''' if cfg["dns"] == "fakedns" else "")
    return f'''table ip {TABLE} {{
 set clients {{ type ipv4_addr; elements = {{ {", ".join(CLIENTS)} }}; }}
 set vpn_v4 {{ type ipv4_addr; flags interval; elements = {{ {nets} }}; }}
 chain selected {{
  meta l4proto tcp counter tproxy to 127.0.0.1:{PORT} meta mark set {MARK} accept
  meta l4proto udp counter tproxy to 127.0.0.1:{PORT} meta mark set {MARK} accept
  counter drop
 }}
 chain prerouting {{
  type filter hook prerouting priority mangle; policy accept;
  iifname "{IFACE}" ip saddr @clients fib daddr type local return
{fake_rule}  iifname "{IFACE}" ip saddr @clients ip daddr {{ {EXCLUDED} }} return
  iifname "{IFACE}" ip saddr @clients ip daddr @vpn_v4 jump selected
 }}
 chain direct_forward {{
  type filter hook forward priority filter; policy drop;
  iifname "{IFACE}" oifname "{IFACE}" ip saddr @clients ip daddr @vpn_v4 counter drop
  iifname "{IFACE}" oifname "{IFACE}" ip saddr @clients ip daddr {{ {EXCLUDED} }} counter drop
  iifname "{IFACE}" oifname "{IFACE}" ip saddr @clients ct state new,established,related counter accept
  iifname "{IFACE}" oifname "{IFACE}" ip daddr @clients ct state established,related counter accept
 }}
 chain direct_snat {{
  type nat hook postrouting priority srcnat; policy accept;
  oifname "{IFACE}" ip saddr @clients counter snat to {HP}
 }}
{dns_guard}}}
'''


def cleanup():
    if not STATE.is_dir():
        return
    if (STATE / "sysctl-owned").exists():
        saved = json.loads((STATE / "sysctl.json").read_text())
        if set(saved) != set(VALUES) or saved[VALUES[0]] != "0":
            raise RuntimeError("Invalid saved forwarding settings")
        for k in VALUES:
            write_sys(k, saved[k])
        (STATE / "sysctl-owned").unlink()
    if read_sys(VALUES[0]) != "0" or read_sys("ip_forward") != "0":
        raise RuntimeError("Retain firewall until forwarding is disabled")
    checks = (
        ("nft-owned", ("nft", "delete", "table", "ip", TABLE), lambda: "table ip " + TABLE in tables()),
        ("rule-owned", ("ip", "-4", "rule", "del", *rule_args()), lambda: int(PREF) in priorities()),
        ("route-owned", ("ip", "-4", "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", RT), lambda: bool(routes19481())),
    )
    for name, cmd, exists in checks:
        marker = STATE / name
        if marker.exists():
            if exists():
                run(*cmd, check=False)
            if exists():
                raise RuntimeError("Cleanup incomplete: " + name)
            marker.unlink()
    for name in ("central.nft", "sysctl.json"):
        (STATE / name).unlink(missing_ok=True)
    say("CENTRAL RULES REMOVED; FORWARDING OFF")


def start():
    if not STATE.is_dir() or STATE.stat().st_uid != 0 or STATE.stat().st_mode & 0o077:
        raise RuntimeError("Unsafe runtime directory")
    if any(STATE.glob("*-owned")):
        raise RuntimeError("Previous central state retained; clean up first")
    saved = upstream()
    if tables() or priorities() != [0, 32766, 32767] or routes19481():
        raise RuntimeError("Unexpected firewall or policy routing baseline")
    legacy = shutil.which("iptables-legacy-save")
    if legacy and any(l.startswith("-A ") or re.match(r"^:\S+ (DROP|REJECT) ", l) for l in run(legacy).stdout.splitlines()):
        raise RuntimeError("Existing legacy firewall; stop")
    cfg = json.loads(CONFIG.read_text())
    f = STATE / "central.nft"
    f.write_text(render(cfg))
    (STATE / "sysctl.json").write_text(json.dumps(saved))
    run("nft", "-c", "-f", f)
    try:
        (STATE / "route-owned").touch(exist_ok=False)
        run("ip", "-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", RT)
        (STATE / "rule-owned").touch(exist_ok=False)
        run("ip", "-4", "rule", "add", *rule_args())
        (STATE / "nft-owned").touch(exist_ok=False)
        run("nft", "-f", f)
        (STATE / "sysctl-owned").touch(exist_ok=False)
        for k in VALUES[1:]:
            write_sys(k, "0")
        write_sys(VALUES[0], "1")
        if read_sys("ip_forward") != "0" or tables() != ["table ip " + TABLE]:
            raise RuntimeError("Central forwarding verification failed")
        say("CENTRAL GATEWAY READY: DIRECT DEFAULT")
    except BaseException:
        cleanup()
        raise




if __name__ == "__main__":
    if sys.argv[1:] == ["start"]:
        start()
    elif sys.argv[1:] == ["stop"]:
        cleanup()
    else:
        sys.exit("Use start or stop")
