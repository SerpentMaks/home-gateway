"""Build only from an explicit source allowlist. No shell substitution or secrets."""
import base64
import hashlib
import io
import ipaddress
import json
import re
import runpy
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PANEL = """controller.py domain_editor.py schedules.py telemetry.py web.py
static/index.html static/style.css static/app.js
scripts/vpn-gateway-adblock.py scripts/vpn-gateway-subscription-refresh.py
scripts/vpn-gateway-switch-node.py scripts/vpn-gateway-zapret2-permanent.py
scripts/vpn-pilot-select.py""".split()
MOBILE = "remote_web.py tail_proxy.py mobile.html mobile.js mobile.css icon.png manifest.webmanifest".split()
IP = ipaddress.IPv4Address
NET = ipaddress.IPv4Network


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def settings(c):
    require(type(c) is dict and set(c) == set(read(ROOT/"config/example.json")), "Check fields against config/example.json")
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", c["hostname"]), "Invalid hostname")
    require(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,14}", c["interface"]) and c["interface"] != "lo", "Invalid Ethernet interface")
    require(isinstance(c["address"],str) and isinstance(c["router"],str), "IPv4 strings required")
    ip, router = IP(c["address"]), IP(c["router"])
    lan = NET((ip, 24), strict=False)
    require(any(lan.subnet_of(NET(n)) for n in ("192.168.0.0/16","10.0.0.0/8","172.16.0.0/12")), "Private LAN /24 required")
    require(router != ip and router in lan.hosts() and ip in lan.hosts(), "Invalid gateway or router")
    first, last = c["first"], c["last"]
    require(type(first) is type(last) is int and 1 <= first <= last <= 254, "Invalid DHCP range")
    require(type(c["udp_buffers"]) is bool, "Invalid buffer setting")
    clients = [str(lan[i]) for i in range(first, last+1) if lan[i] not in (ip,router)]
    require(clients and (c["tv"] is None or c["tv"] in clients), "TV must be in authorized pool")
    return {"GW_HOSTNAME": c["hostname"], "GW_DEVICE": c["interface"], "GW_NETWORK": str(lan),
            "GW_ADDRESS": str(ip), "GW_ROUTER": str(router), "GW_CLIENTS": ",".join(clients),
            "GW_SAMPLE": c["tv"] or "0.0.0.0"}


def packed(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, data in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    return repr(base64.b64encode(stream.getvalue()).decode("ascii"))


def render(c, dest):
    values = settings(c)
    data = {n: read(ROOT/f"profiles/{n}.json") for n in ("arguments", "assets", "win_lua")}
    data["domains"] = read(ROOT/"config/direct.json")
    def source(name):
        p = ROOT/name
        if p.suffix == ".png":
            return p.read_bytes()
        s = p.read_text("utf8")
        if not c["tv"] and p.suffix==".html":
            s = re.sub(r'<button class="option" data-mode="tv">.*?</button>', '', s, flags=re.S)
        s = re.sub(r"\bGW_(?:HOSTNAME|DEVICE|NETWORK|ADDRESS|ROUTER|CLIENTS|SAMPLE)\b", lambda m: values[m[0]], s)
        s = s.replace("{'GW_PROFILE':None}",repr(data))
        return s.encode()

    panel = {n: source("panel/"+n) for n in PANEL}
    mobile = {n: source("mobile/"+n) for n in MOBILE}
    importer = hashlib.sha256(panel["scripts/vpn-pilot-select.py"]).hexdigest()
    switch = "scripts/vpn-gateway-switch-node.py"
    panel[switch] = panel[switch].replace(b"GW_IMPORTER_SHA", importer.encode())
    files = {"panel/"+k:v for k,v in panel.items()}
    for key, contents in (("installer",panel),("funnel-installer",mobile)):
        src = source("installers/"+key+"-template.py")
        src = src.replace(b"BUNDLE = None",b"BUNDLE = "+packed(contents).encode())
        src = src.replace(b"APP_HASH = None", b"APP_HASH = "+repr(hashlib.sha256(panel["static/app.js"]).hexdigest()).encode())
        files[key+".py"] = src
    for name in ("central.py","core.py"):
        files[name] = source("gateway/"+name)
    for name in ("core","central-dns","ordinary-cache"):
        unit = "hp-vpn-"+name+".service"
        files[unit] = source("units/"+unit)
    for n, b in files.items():
        if n.endswith(".py"):
            compile(b,n,"exec")
        p = dest/n
        p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as f:
            f.write(b)
    return {n:runpy.run_path(str(dest/n)) for n in ("core.py","central.py","panel/domain_editor.py","panel/scripts/vpn-pilot-select.py","panel/scripts/vpn-gateway-zapret2-permanent.py")}


def configure(mods, outbound):
    editor = mods["panel/domain_editor.py"]
    central = mods["central.py"]
    telegram = read(ROOT/"config/telegram.json")
    direct = read(ROOT/"config/direct.json")
    def service(domains, nets=()):
        return {"domains":list(domains), "networks":list(nets)}
    services = {k:service(d) for k,d in editor["EXISTING_SERVICE_SUFFIXES"].items()}
    services["telegram"]["networks"] = telegram
    folders = {k:list(d) for k,(_,d) in editor["SERVICE_FOLDERS"].items()}
    services["custom"] = service([d for group in folders.values() for d in group])
    direct_services = {k.lower():service(d) for k,d in direct.items()}
    policy = {"schema":1,"revision":1,"default_group":"direct",
              "groups":{"general_vpn":{"on_failure":"block","services":services},
                        "direct":{"services":direct_services},"ai_secure":{"services":{}},"block":{"services":{}}},
              "panel_domain_groups":{"labels":{},"folders":folders}}
    domains = sorted(editor["domains"](policy))
    require(all(re.fullmatch(r"[a-z0-9.-]+", d) for d in domains), "Invalid DNS suffix")
    require(not any(editor["overlap"](a,b) for a in domains for ds in direct.values() for b in ds), "Direct and VPN overlap")
    core = mods["core.py"]["build"](outbound, domains)
    dns = mods["core.py"]["dnsmasq_text"](domains).encode()
    editor["consistent"](policy,core,dns)
    editor["refresh_routes"](core,policy)
    editor["route_domains"](policy)
    gateway = dict(schema=1,clients=central["CLIENTS"],vpn_networks=telegram,
                   test_vpn_ips=[],test_domain=None,selected_failure="block",dns="fakedns",fake_pool=central["FAKE_POOL"])
    central["render"](gateway)
    return policy, core, dns, gateway

