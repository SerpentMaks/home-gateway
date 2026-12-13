"""Fresh-host deployment. Never imports state from another server."""
import getpass
import hashlib
import json
import os
import platform
import re
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from . import buffers, package
from .build import ROOT, IP, read, require, render, settings, configure

STATE = Path("/etc/home-gateway")
SITE = STATE/"site.json"
UNIT = Path("/etc/systemd/system")
LIB = Path("/usr/local/lib")
NODES = Path("/var/lib/hp-vpn-nodes")
FEED = "hp-vpn-feed"
SCRIPT = "panel/scripts/vpn-gateway-"
ZAP = SCRIPT+"zapret2-permanent.py"
AD = SCRIPT+"adblock.py"
SUB = SCRIPT+"subscription-refresh.py"
UNITS = ["hp-vpn-"+n+".service" for n in ("core","ordinary-cache","central","central-dns")]
EXTRA = ["hp-vpn-subscription-refresh.timer","hp-zapret2.service","hp-vpn-adblock-refresh.timer",
         "hp-vpn-panel-control.service","hp-vpn-panel.service"]
XRAY = LIB/"hp-vpn-core/xray"
VERSION = "v26.11.9"


def run(*a, limit=90, strict=True):
    p = subprocess.run(list(map(str,a)), text=True, capture_output=True, timeout=limit,
                       env={**os.environ,"LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1"})
    if strict and p.returncode:
        raise RuntimeError(f"{Path(a[0]).name} {a[1]} exited {p.returncode}")
    return p


def ctl(*a, **kwargs):
    return run("systemctl",*a,**kwargs)


def active(unit):
    return ctl("is-active","--quiet",unit,strict=False).returncode == 0


def detect():
    routes = json.loads(run("ip","-j","-4","route","show","default").stdout)
    require(len(routes)==1 and "gateway" in routes[0],"Expected one IPv4 default via router")
    r = routes[0]
    info = json.loads(run("ip","-j","-4","addr","show","dev",r["dev"]).stdout)[0]
    addrs = [a for a in info["addr_info"] if a["scope"]=="global"]
    require(len(addrs)==1 and addrs[0]["prefixlen"]==24, "Expected one Ethernet LAN /24")
    return dict(hostname=socket.gethostname(),interface=r["dev"],address=addrs[0]["local"],router=r["gateway"])


def check(c, fresh=False):
    require(platform.system()=="Linux" and platform.machine()=="x86_64" and os.geteuid()==0, "Use sudo on Debian amd64")
    require(platform.freedesktop_os_release().get("VERSION_CODENAME")=="trixie" and
            platform.freedesktop_os_release().get("ID")=="debian" and Path("/run/systemd/system").is_dir(),"Debian 13 with systemd required")
    settings(c)
    for name in ("ip","nft","curl","dnsmasq","ss","systemd-run","systemd-analyze","useradd","ping"):
        require(shutil.which(name),"Missing program "+name)
    require(all(v==c[k] for k,v in detect().items()), "Live host or network differs from site.json")
    dev = Path("/sys/class/net")/c["interface"]
    require(not (dev/"wireless").exists() and (dev/"type").read_text().strip()=="1","Use a wired Ethernet interface")
    if run("ip","-6","route","show","default").stdout.strip():
        print("WARNING: IPv6 default present. This gateway covers IPv4 only.")
    if not fresh:
        return
    require(not run("nft","list","tables").stdout.strip(), "Existing nftables tables. Use an isolated host, never flush.")
    resolvers = re.findall(r"(?m)^\s*nameserver\s+(\S+)",Path("/etc/resolv.conf").read_text())
    require(resolvers and c["address"] not in resolvers,"Check server DNS for a loop")
    upstream = runpy.run_path(str(ROOT/AD))["query"]
    upstream.__globals__["HP"] = c["router"]
    require(all(upstream("example.com",tcp)=="PUBLIC" for tcp in (False,True)), "Router must provide DNS over UDP and TCP")
    require(sorted(x["priority"] for x in json.loads(run("ip","-j","-4","rule").stdout))==[0,32766,32767],"Existing policy routing")
    for p in ("/proc/sys/net/ipv4/ip_forward",f"/proc/sys/net/ipv4/conf/{c['interface']}/forwarding"):
        require(Path(p).read_text().strip()=="0","Existing forwarding")
    for port in (53,19480,19481,19553,19554,8765):
        require(not run("ss","-lntuH","sport","=",":"+str(port)).stdout.strip(),f"Port {port} already in use")
    for p in (STATE,NODES,package.BASE, buffers.BUFFERS,Path("/opt/hp-vpn-panel"),Path("/opt/hp-vpn-funnel"),
              LIB/"hp-vpn-core", LIB/"hp-vpn-central", LIB/"hp-zapret2-managed.py", LIB/"hp-vpn-adblock.py",
              LIB/"hp-vpn-subscription-refresh.py",Path("/etc/hp-zapret2-tv-profile.json")):
        require(not os.path.lexists(p),"Already present: "+str(p))
    for folder in ("/var/lib","/opt","/run"):
        require(not list(Path(folder).glob("hp-vpn-*")), "Found prior installation in "+folder)
    require(not list(Path("/etc").glob("hp-vpn-*")), "Found prior installation in /etc")
    for unit in UNITS+EXTRA+["hp-vpn-adblock-refresh.service","hp-vpn-subscription-refresh.service","hp-vpn-gateway.service"]:
        require(not os.path.lexists(UNIT/unit) and ctl("show","-p","LoadState","--value",unit,strict=False).stdout.strip()=="not-found","Existing systemd unit "+unit)
    for name in (FEED,"hp-vpn-panel","hp-vpn-core","hp-vpn-dns","hp-vpn-funnel"):
        for db in ("passwd","group"):
            require(run("getent",db,name,strict=False).returncode==2, "Reserved account "+name)


def put(p, data, mode=0o600):
    if not isinstance(data,bytes):
        data = (json.dumps(data,indent=2)+"\n").encode()
    with p.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    p.chmod(mode)


def xray(d):
    asset = "Xray-linux-64.zip"
    base = "https://github.com/XTLS/Xray-core/releases/download/"+VERSION+"/"+asset
    package.download(base+".dgst",d/"digest",65536)
    package.download(base,d/asset,80000000)
    hashes = re.findall(r"(?i)\b[a-f0-9]{64}\b",(d/"digest").read_text())
    require(hashlib.sha256((d/asset).read_bytes()).hexdigest() in [h.lower() for h in hashes],"Xray SHA256 mismatch")
    with zipfile.ZipFile(d/asset) as archive:
        require(archive.namelist().count("xray")==1 and archive.getinfo("xray").file_size<150000000,"Unexpected archive")
        binary = archive.read("xray")
    require(binary.startswith(b"\x7fELF\x02") and binary[18:20]==b"\x3e\x00","Wrong Xray architecture")
    return binary


def choose(d, mods, nodes, number):
    parser = mods["panel/scripts/vpn-pilot-select.py"]
    probe = runpy.run_path(str(d/(SCRIPT+"switch-node.py")))
    direct = probe["egress"]()
    require(direct is not None, "Direct egress check failed")
    tried = 0
    for i, line in enumerate(nodes,1):
        if number and number != i:
            continue
        try:
            ob = parser["build_outbound"](line)
            cfg = configure(mods,ob)
            s = ob["settings"]
            host = s.get("vnext",[s])[0]["address"]
            ips = socket.getaddrinfo(host,443, socket.AF_INET, socket.SOCK_STREAM)
            if not ips or not all(IP(a[4][0]).is_global for a in ips):
                continue
        except (ValueError,RuntimeError,OSError,parser["Unsupported"]):
            continue
        print("Checking VPN profile",i,flush=True)
        if probe["trial"](ob,d,direct):
            return cfg
        tried += 1
        if tried>=5:
            break
    raise RuntimeError("No suitable VPN profile. Check subscription or try --node N")


def create(c,d,mods,number):
    import pwd
    check(c,True)
    require(sys.stdin.isatty(),"Use an interactive terminal for the subscription")
    sub = runpy.run_path(str(d/SUB))
    url = sub["valid_url"](getpass.getpass("Subscription HTTPS URL (hidden): ").strip())
    nodes = sub["decode"](sub["fetch"](url)[0])
    require(len(nodes)<=10000,"Catalogue too large")
    binary = xray(d)
    central = mods["central.py"]
    made, dirs = [], []
    account = False
    def mkdir(p, mode=0o700):
        p.mkdir(mode=mode)
        dirs.append(p)
        p.chmod(mode)
    def write(p,b,mode=0o600):
        put(p,b,mode)
        made.append(p)
    try:
        mkdir(XRAY.parent,0o755)
        write(XRAY,binary,0o755)
        policy, core, dns, gateway = choose(d,mods,nodes,number)
        mkdir(STATE)
        write(SITE,c)
        mkdir(central["BASE"],0o755)
        write(central["BIN"],(d/"central.py").read_bytes(),0o755)
        for folder in ("core","policy","central","subscription"):
            mkdir(Path("/etc/hp-vpn-"+folder))
        write(Path("/etc/hp-vpn-core/config.json"),core)
        write(central["POLICY"],policy)
        write(central["CONFIG"],gateway)
        write(Path("/etc/hp-vpn-central/dnsmasq.conf"),dns)
        write(sub["SECRET"],(url+"\n").encode())
        run("useradd","--system","--user-group","--no-create-home","--home-dir","/nonexistent","--shell","/usr/sbin/nologin",FEED)
        account = True
        u = pwd.getpwnam(FEED)
        mkdir(NODES)
        write(sub["NODES"],("\n".join(nodes)+"\n").encode())
        for p in (sub["NODES"],NODES):
            os.chown(p,u.pw_uid,u.pw_gid)
        write(sub["BIN"],(d/SUB).read_bytes(),0o755)
        write(sub["SERVICE_PATH"],sub["UNIT"].encode(),0o644)
        write(sub["TIMER_PATH"],sub["CLOCK"].encode(),0o644)
        for unit in UNITS:
            write(UNIT/unit,central["SERVICE"].encode() if unit==central["UNIT"] else (d/unit).read_bytes(),0o644)
        write(d/"test.nft",central["render"](gateway).encode())
        run("nft","-c","-f",d/"test.nft")
        run("dnsmasq","--test","--conf-file=/etc/hp-vpn-central/dnsmasq.conf")
        run(XRAY,"run","-test","-format=json","-config","/etc/hp-vpn-core/config.json")
        run("systemd-analyze","verify",*[UNIT/u for u in UNITS],sub["TIMER_PATH"],sub["SERVICE_PATH"])
        ctl("daemon-reload")
        for unit in UNITS:
            print("Starting",unit,flush=True)
            ctl("start",unit)
        verify(d)
        ctl("enable",*UNITS)
        if c["udp_buffers"]:
            buffers.buffers()
        write(STATE/"base.ready",b"1\n")
    except BaseException:
        print("Base setup failed. Stopping only newly created services.",flush=True)
        for unit in reversed(UNITS):
            if UNIT/unit in made:
                ctl("disable","--now",unit,strict=False)
        if central["BIN"] in made:
            central["cleanup"]()
        if any(active(u) for u in UNITS):
            raise RuntimeError("Incomplete stop. Preserve installed files and inspect systemd.")
        if buffers.BUFFERS.exists() and STATE in dirs:
            buffers.buffers(True)
        for p in reversed(made):
            p.unlink(missing_ok=True)
        for p in reversed(dirs):
            p.rmdir()
        if account:
            run("userdel",FEED)
        ctl("daemon-reload")
        raise
    print("BASE READY. Router unchanged.")


def verify(d):
    ad = runpy.run_path(str(d/AD))
    for unit in UNITS:
        require(active(unit),"Service inactive: "+unit)
    ad["preflight"]()
    _,domains = ad["protected"](set())
    for _ in range(10):
        if ad["query"]("example.com",False)=="PUBLIC":
            break
        time.sleep(1)
    enabled = ad["LINE"] in ad["CONFIG"].read_text().splitlines()
    samples = read(ad["META"])["test_domains"] if enabled else []
    ad["verify"](domains,enabled,samples,{})
    probe = runpy.run_path(str(d/(SCRIPT+"switch-node.py")))
    require(probe["https_all"](19480),"VPN HTTPS unavailable")
    for port in (19481,19553):
        for proto in ("-ltnH","-lunH"):
            require("127.0.0.1:" + str(port) in run("ss",proto,"sport","=",":"+str(port)).stdout,"Missing loopback listener")
    print("BASE CHECK OK. LAN client test still required.")


def execute(path,*args,answer=None):
    cmd = ["/usr/bin/python3","-B",str(path),*args]
    p = subprocess.run(cmd,text=True,input=answer)
    require(p.returncode==0,"Failed: "+path.name)


def extras(d,mods):
    verify(d)
    ctl("enable","--now",EXTRA[0])
    manager = mods[ZAP]
    if not manager["UNIT_PATH"].exists():
        package.install(manager)
        execute(d/ZAP,answer="ENABLE\n")
    if not (STATE/"zap.ready").exists():
        execute(d/ZAP,"all-install",answer="ENABLE\n")
        manager["verify_live"]()
        put(STATE/"zap.ready",b"1\n")
    ad = runpy.run_path(str(d/AD))
    if not ad["META"].exists():
        execute(d/AD,answer="ENABLE\n")
    if not ad["AUTO_CLOCK"].exists():
        execute(d/AD,"auto-install",answer="ENABLE\n")
    if not (UNIT/EXTRA[-1]).exists():
        execute(d/"installer.py",answer="INSTALL\n")
    full_check(d)
    print("LOCAL PANEL READY. Retrieve /etc/hp-vpn-panel/first-code in a private terminal.")
    print("Test ONE client before changing DHCP. Mobile access remains a separate step.")


def full_check(d):
    verify(d)
    for unit in EXTRA:
        require(active(unit),"Inactive: "+unit)
    panel = runpy.run_path(str(d/"installer.py"))
    require(panel["web_probe"]() and panel["unauthorized_probe"](),"Panel health/auth failed")
    print("LOCAL SERVICES OK")


def interrupt(*_):
    raise KeyboardInterrupt()


def manage(a,c):
    import fcntl
    os.umask(0o077)
    signal.signal(signal.SIGHUP,interrupt)
    signal.signal(signal.SIGTERM,interrupt)
    if a.command=="stop" or (a.command=="mobile" and a.action=="stop"):
        require(os.geteuid()==0,"Use sudo")
    else:
        check(c)
    with open("/run/home-gateway.lock","a") as lock, tempfile.TemporaryDirectory(dir="/run",prefix="home-gateway-") as temp:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        d = Path(temp)
        mods = render(c,d)
        if a.command=="preflight":
            check(c,True)
            print("PREFLIGHT OK. Verify static address and upstream DNS before setup.")
            return
        if a.command=="install":
            create(c,d,mods,a.node)
        require((STATE/"base.ready").is_file() and read(SITE)==c,"Site mismatch or incomplete installation")
        if a.command in ("install","resume"):
            extras(d,mods)
        elif a.command=="check":
            full_check(d)
        elif a.command=="mobile":
            execute(d/"funnel-installer.py",a.action)
        elif a.command=="panel":
            execute(d/"installer.py",a.action)
        elif a.command=="stop":
            if Path("/etc/hp-vpn-funnel").exists():
                execute(d/"funnel-installer.py","stop")
            units = [u for u in UNITS+EXTRA if (UNIT/u).exists()]
            put_list = STATE/"restart.json"
            if not put_list.exists():
                put(put_list,[u for u in units if active(u)])
            for u in reversed(units):
                ctl("disable","--now",u)
            for u in ("hp-vpn-adblock-refresh.service","hp-vpn-subscription-refresh.service"):
                if (UNIT/u).exists():
                    ctl("stop",u)
            if c["udp_buffers"]:
                buffers.buffers(True)
            print("Stopped. Settings preserved. Mobile access requires separate reactivation.")
        elif a.command=="start":
            restart = STATE/"restart.json"
            wanted = read(restart)
            require(set(wanted)<=set(UNITS+EXTRA),"Invalid saved units")
            for u in wanted:
                ctl("enable","--now",u)
            if c["udp_buffers"]:
                buffers.buffers()
            verify(d)
            restart.unlink()

