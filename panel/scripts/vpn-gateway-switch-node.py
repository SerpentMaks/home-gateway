#!/usr/bin/env python3
"""Select a saved ordinary VPN node, test it separately, then update Xray only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import types

CORE, CENTRAL, DNS = "hp-vpn-core.service", "hp-vpn-central.service", "hp-vpn-central-dns.service"
CONFIG = Path("/etc/hp-vpn-core/config.json")
GATEWAY = Path("/etc/hp-vpn-central/config.json")
XRAY = Path("/usr/local/lib/hp-vpn-core/xray")
NODES = Path("/var/lib/hp-vpn-nodes/nodes.txt")
IMPORTER = Path(__file__).resolve().with_name("vpn-pilot-select.py")
IMPORTER_SHA = "GW_IMPORTER_SHA"
import statistics
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import domain_editor as de
CHECKS=(("WEB","https://www.google.com/generate_204",(204,)),("CF","https://www.cloudflare.com/cdn-cgi/trace",(200,)))
SITES={"IG":"www.instagram.com","FB":"www.facebook.com","WA":"web.whatsapp.com",
       "GPT":"chatgpt.com","Claude":"claude.ai","Gemini":"gemini.google.com","Grok":"grok.com"}

def say(*x): print(*x,flush=True)


def run(*a,check=True,timeout=25):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True,timeout=timeout,
                     env={**os.environ,"LC_ALL":"C"})
    if check and p.returncode:
        raise RuntimeError(f"{Path(a[0]).name} returned {p.returncode}")
    return p


def active(u): return run("systemctl","is-active","--quiet",u,check=False).returncode==0


def trusted(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_uid!=0 or p.stat().st_mode&0o022:
        raise RuntimeError("Untrusted root config")


def load_importer():
    data=IMPORTER.read_bytes()
    if hashlib.sha256(data).hexdigest()!=IMPORTER_SHA:
        raise RuntimeError("Unexpected subscription importer version")
    mod=types.ModuleType("subscription_importer");mod.__file__=str(IMPORTER)
    exec(compile(data,str(IMPORTER),"exec"),mod.__dict__)
    return mod


def atomic(data):
    trusted(CONFIG)
    fd,name=tempfile.mkstemp(prefix=".hp-node-",dir=CONFIG.parent)
    tmp=Path(name)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        tmp.chmod(0o600);tmp.replace(CONFIG)
    finally: tmp.unlink(missing_ok=True)


def preflight():
    if socket.gethostname()!="GW_HOSTNAME" or not all(active(u) for u in (CORE,CENTRAL,DNS)):
        raise RuntimeError("Expected active HP core, gateway and DNS")
    tables=set(run("nft","list","tables").stdout.splitlines())
    if tables not in ({"table ip hp_vpn_central"},{"table ip hp_vpn_central","table ip hp_zapret2"}) or ("table ip hp_zapret2" in tables)!=active("hp-zapret2.service"):
        raise RuntimeError("Unexpected firewall state")
    if active("hp-vpn-central-e2e.service"):
        raise RuntimeError("Controlled outage test still running")
    trusted(CONFIG);trusted(GATEWAY)
    gw=json.loads(GATEWAY.read_text())
    say("GATEWAY CLIENT COUNT:",len(gw["clients"]))
    if len(gw["clients"])==1:
        say("WARNING: Only one client authorized")
    old=CONFIG.read_bytes();cfg=json.loads(old)
    tags=[x.get("tag") for x in cfg.get("outbounds",[])]
    de.core_lists(cfg)
    if tags[:3]!=["ordinary-vpn","policy-dns-out","policy-fake-reject"] or cfg.get("fakedns",{}).get("ipPool")!="198.18.0.0/16":
        raise RuntimeError("Unexpected existing core layout")
    if set(x.get("tag") for x in cfg["inbounds"])!={"local-check","transparent","policy-fake-dns"}:
        raise RuntimeError("Unexpected core inbounds")
    return old,cfg


def select(mod,lines,idx):
    if idx is not None:
        if not 0<=idx<=len(lines): raise RuntimeError("Invalid profile number")
        return idx
    while True:
        query=input("Filter by node name (Enter = all, 0 = cancel): ").strip()
        if query=="0": return 0
        found=[]
        for i,line in enumerate(lines,1):
            desc=mod.profile_metadata(line)
            if not query or query.casefold() in desc.casefold():
                found.append(i);say(f"{i:4d}. {desc}")
        say("MATCHING:",len(found),"TOTAL:",len(lines))
        if not found: continue
        raw=input("Select profile number (0 = cancel): ").strip()
        if raw.isdecimal():
            idx=int(raw)
            if idx==0 or idx in found: return idx
        say("Invalid selection; try again")


def candidate(cfg,outbound,group,policy,inherit=False):
    new=copy.deepcopy(cfg);o=copy.deepcopy(outbound);o["tag"]="ordinary-vpn"
    settings=o.get("settings",{})
    address=(settings["vnext"][0]["address"] if o["protocol"]=="vless" else settings["address"]).lower().rstrip(".")
    for srv in cfg["dns"]["servers"]:
        if isinstance(srv,dict) and srv.get("address")=="fakedns":
            for d in srv["domains"]:
                if not d.startswith("domain:"): raise RuntimeError("Unexpected DNS policy")
                domain=d.removeprefix("domain:")
                if address==domain or address.endswith("."+domain):
                    raise RuntimeError("Selected VPN endpoint overlaps VPN DNS policy")
    if group=="default":
        # Freeze the original AI endpoint before changing the general route.
        if o!=cfg["outbounds"][0] and not any(x["tag"]=="ai-vpn" for x in cfg["outbounds"]):
            if de.route_domains(policy)["ai"]:
                new["outbounds"].append(dict(cfg["outbounds"][0],tag="ai-vpn"))
        new["outbounds"][0]=o
    else:
        tag=de.ROUTE_TAGS[group]
        new["outbounds"]=[x for x in new["outbounds"] if x["tag"]!=tag]
        if not inherit:new["outbounds"].append(dict(o,tag=tag))
    de.refresh_routes(new,policy)
    return new


def curl(url,port=None,ip=False):
    a=["curl","-q","-4","--http1.1","--proto","=https","--connect-timeout","6","--max-time","14","-sS"]
    a += ["--proxy",f"socks5h://127.0.0.1:{port}","--noproxy",""] if port else ["--noproxy","*"]
    a += ["--max-filesize","256"] if ip else ["-o","/dev/null","-w","%{http_code} %{time_total}"]
    try: return run(*a,url,check=False,timeout=17)
    except subprocess.TimeoutExpired: return types.SimpleNamespace(returncode=28,stdout="")


def egress(port=None):
    for site in ('https://api.ipify.org/','https://ipv4.icanhazip.com/'):
        p=curl(site,port,ip=True)
        if p.returncode:continue
        try:
            a=ipaddress.IPv4Address(p.stdout.strip())
            if a.is_global:return a
        except ValueError:pass
    return None


def https_probe(check,port):
    name,url,valid=check
    p=curl(url,port)
    fields=p.stdout.strip().split()
    code=int(fields[0]) if fields and fields[0].isdecimal() else 0
    return name,p.returncode==0 and code in valid,code,p.returncode,fields[1] if len(fields)>1 else "-"


def https_all(port):
    with ThreadPoolExecutor(max_workers=4) as ex:
        result=list(ex.map(lambda c:https_probe(c,port),CHECKS))
    for name,ok,status,rc,duration in result:
        say(name+":", "OK" if ok else "FAIL",f"HTTP={status} curl={rc} time={duration}s")
    return any(r[1] for r in result)


def udp_probe(port):
    packet=secrets.token_bytes(2)+bytes.fromhex("01000001000000000000076578616d706c6503636f6d0000010001")
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(1.8);s.connect(("127.0.0.1",port));s.send(packet);r=s.recv(4096)
        if len(r)<12 or r[:2]!=packet[:2]: return False
        _,flags,qd,an,_,_=struct.unpack("!6H",r[:12])
        return bool(flags&0x8000 and not flags&0x0200 and not flags&15 and qd==1 and an>0)
    except OSError: return False


def free_ports():
    sockets=[]
    try:
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM,socket.SOCK_DGRAM):
            s=socket.socket(socket.AF_INET,kind);sockets.append(s);s.bind(("127.0.0.1",0))
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:s.close()


def probe_config(outbound,ports):
    socks,*udp=ports
    return {"log":{"loglevel":"warning","access":"none"},"inbounds":[
        {"tag":"test-socks","listen":"127.0.0.1","port":socks,"protocol":"socks","settings":{"auth":"noauth","udp":False}},
        *[{"tag":f"udp-{i}","listen":"127.0.0.1","port":port,"protocol":"tunnel",
           "settings":{"allowedNetwork":"udp","rewriteAddress":target,"rewritePort":53,"followRedirect":False}}
          for i,(port,target) in enumerate(zip(udp,("1.1.1.1","9.9.9.9")))]],"outbounds":[outbound]}


def listeners(unit,ports):
    end=time.monotonic()+12
    while time.monotonic()<end:
        if active(unit):
            pid=run("systemctl","show","--value","--property=MainPID",unit).stdout.strip()
            if pid.isdecimal() and int(pid)>0 and all(re.search(r"127\.0\.0\.1:"+str(p)+r"\s+.*\bpid="+pid+r",",run("ss",mode,"sport","=",f":{p}").stdout)
                for p,mode in ports): return
        time.sleep(.25)
    raise RuntimeError("Xray listener did not become ready")


def transfer(port,url,kind="head"):
    opts=["curl","-q","--proxy",f"socks5h://127.0.0.1:{port}","--noproxy","","--proto","=https",
          "--max-time","8","--connect-timeout","4","--http1.1","-s","-o","/dev/null",
          "-w","%{http_code} %{time_starttransfer} %{time_total} %{size_download} %{size_upload}"]
    body=None
    if kind=="head":opts+=["--head"]
    if kind=="down":opts+=["--max-filesize","2097152"]
    if kind=="up":
        body=b"\0"*524288;opts+=["--data-binary","@-","-H","Content-Type: application/octet-stream","-H","Expect:","--max-filesize","65536"]
    try:
        p=subprocess.run(opts+[url],input=body,capture_output=True,timeout=10)
        if p.returncode:return 0,None,None
        code,ttfb,total,down,up=p.stdout.split()
        n=int(down if kind=="down" else up)
        rate=round(n*8/float(total)/1e6,2) if 200<=int(code)<300 and n=={"down":2097152,"up":524288}.get(kind,-1) and float(total)>0 else None
        return int(code),round(float(ttfb)*1000),rate
    except (OSError,ValueError,subprocess.TimeoutExpired):return 0,None,None

def quality(ports,valid):
    port=ports[0]
    def udp_series(p):
        values=[]
        for i in range(4):
            t=time.monotonic()
            if udp_probe(p):values.append((time.monotonic()-t)*1000)
            time.sleep(.12)
        return values
    def times():
        result=[]
        for _ in range(3):
            code,t,_=transfer(port,"https://www.google.com/generate_204")
            if code==204:result.append(t)
        return result
    with ThreadPoolExecutor(max_workers=6) as pool:
        dns=[pool.submit(udp_series,p) for p in ports[1:]]
        timing=pool.submit(times)
        responses=dict(zip(SITES,pool.map(lambda h:transfer(port,"https://"+h+"/")[0],SITES.values())))
        series=[f.result() for f in dns];samples=timing.result()
    good=sum(series,[])
    changes=[abs(a-b) for seq in series for a,b in zip(seq,seq[1:])]
    # A forwarded packet leaves the same port for both LAN and WAN in this topology.
    load=None
    try:
        tx=Path('/sys/class/net/GW_DEVICE/statistics/tx_bytes')
        t=time.monotonic();start=int(tx.read_text());time.sleep(.8)
        load=round(max(0,int(tx.read_text())-start)*8/(time.monotonic()-t)/1e6,1)
    except (OSError,ValueError):pass
    down=transfer(port,"https://speed.cloudflare.com/__down?bytes=2097152","down")[2]
    up=transfer(port,"https://speed.cloudflare.com/__up","up")[2]
    return dict(exit=valid,load=load,https=round(statistics.median(samples)) if samples else None,
                httpCount=len(samples),udp=len(good),rtt=round(statistics.median(good)) if good else None,
                jitter=round(statistics.mean(changes),1) if changes else None,down=down,up=up,sites=responses)

def trial(outbound,folder,direct,measure=False):
    ports=free_ports();test=folder/"test.json";test.write_text(json.dumps(probe_config(outbound,ports)))
    if run(XRAY,"run","-test","-format=json","-config",test,check=False).returncode:
        say("TEMPORARY PROFILE CONFIG: REJECTED");return False
    unit="hp-vpn-node-trial-"+secrets.token_hex(5)+".service"
    try:
        run("systemd-run","--unit="+unit,"--collect","--expand-environment=yes",
            "--property=Type=exec","--property=DynamicUser=yes","--property=NoNewPrivileges=yes",
            "--property=ProtectSystem=strict","--property=ProtectHome=yes","--property=PrivateTmp=yes",
            "--property=RuntimeMaxSec=125","--property=TimeoutStopSec=5",
            "--property=StandardOutput=null","--property=StandardError=null",
            "--property=LoadCredential=trial.json:"+str(test),XRAY,"run","-format=json","-config","${CREDENTIALS_DIRECTORY}/trial.json")
        listeners(unit,[(ports[0],"-ltnpH"),(ports[1],"-lunpH"),(ports[2],"-lunpH")])
        ip=egress(ports[0]);valid_egress=ip is not None and ip!=direct
        say("VPN EGRESS DISTINCT:","YES" if valid_egress else "NO")
        if measure:
            data=quality(ports,valid_egress)
            data["ok"]=bool(valid_egress and data["udp"] and (data["httpCount"] or any(200<=v<400 for v in data["sites"].values())))
            say("QUALITY",json.dumps(data,separators=(",",":")))
            return data["ok"]
        ok=https_all(ports[0])
        with ThreadPoolExecutor(max_workers=2) as ex: udp=list(ex.map(udp_probe,ports[1:]))
        say("UDP DNS:","OK" if any(udp) else "FAIL",f"({sum(udp)}/2)")
        return bool(valid_egress and ok and any(udp))
    except RuntimeError as e:
        say("TRIAL FAILED:",str(e));return False
    finally:
        run("systemctl","stop",unit,check=False)
        if active(unit): raise RuntimeError("Temporary node still running; refusing switch")


def restart_core():
    run("systemctl","restart",CORE,timeout=50)
    listeners(CORE,[(19480,"-ltnpH"),(19481,"-ltnpH"),(19481,"-lunpH"),(19553,"-ltnpH"),(19553,"-lunpH")])
    if not active(CENTRAL) or not active(DNS): raise RuntimeError("Gateway or DNS unexpectedly stopped")


def main(args):
    old,cfg=preflight();mod=load_importer()
    if NODES.is_symlink() or not NODES.is_file() or NODES.stat().st_size>10_000_000:
        raise RuntimeError("Saved subscription not found; no credentials requested")
    raw=NODES.read_bytes()
    if args.catalogue_sha and hashlib.sha256(raw).hexdigest()!=args.catalogue_sha: raise RuntimeError("Subscription catalogue changed; reload the node list")
    lines=[l for l in raw.decode("utf-8").splitlines() if l.strip()]
    if not lines: raise RuntimeError("Saved subscription is empty")
    de.trusted(de.POLICY);policy=json.loads(de.POLICY.read_bytes())
    de.consistent(policy,cfg,de.DNS.read_bytes())
    inherit=args.id==0 and args.group=="meta" and not args.test_only
    idx=select(mod,lines,args.id)
    if inherit:out=cfg["outbounds"][0]
    else:
        if not idx:raise RuntimeError("No selection")
        try:out=mod.build_outbound(lines[idx-1])
        except Exception:raise RuntimeError("Unsupported profile") from None
    new=candidate(cfg,out,args.group,policy,inherit)
    if new==cfg and not args.test_only: raise RuntimeError("Selected node is already active")
    direct=egress()
    if direct is None: raise RuntimeError("HP direct baseline unavailable")
    if args.group!="default" and not args.test_only and not https_all(19480):raise RuntimeError("General VPN baseline unavailable")
    with tempfile.TemporaryDirectory(prefix="hp-node-trial-",dir="/run") as d:
        folder=Path(d);full=folder/"full.json";new_bytes=(json.dumps(new,indent=2)+"\n").encode();full.write_bytes(new_bytes)
        if run(XRAY,"run","-test","-format=json","-config",full,check=False).returncode:
            raise RuntimeError("Full Xray config rejected; old node unchanged")
        say("NEW NODE TEMPORARY TEST:")
        if not trial(dict(out,tag="ordinary-vpn"),folder,direct,args.test_only):
            say("NODE NOT SWITCHED: selected node did not pass all required tests. Try another number.");return
        if args.test_only:say("NODE TEST: OK; active node unchanged");return
        say("NEW NODE TEST: OK; only Xray restarts, ordinary traffic remains direct.")
        if input("Type SWITCH to apply this node: ").strip()!="SWITCH": return
        old_now,_=preflight()
        if old_now!=old or NODES.read_bytes()!=raw or json.loads(de.POLICY.read_bytes())!=policy: raise RuntimeError("Core config or subscription changed during test")
        b=Path(tempfile.mkdtemp(prefix="hp-vpn-node-",dir="/var/backups"))
        (b/"xray.old.json").write_bytes(old);(b/"xray.new.json").write_bytes(new_bytes)
        (b/"profile-id").write_text(str(idx)+"\n")
        say("BACKUP:",b)
        try:
            atomic(new_bytes);restart_core()
            ip=egress(19480)
            if json.loads(CONFIG.read_bytes())!=new or ip is None or ip==direct or not https_all(19480):
                raise RuntimeError("Installed node service check failed")
            say("VPN NODE SWITCH: OK; PROFILE ID:",idx)
        except BaseException:
            say("SWITCH FAILED; RESTORING OLD NODE")
            atomic(old);restart_core();say("OLD NODE RESTORED")
            raise
    say("ROUTER / DHCP / POLICY / DNS CONFIGURATION: UNCHANGED")
    say("FakeDNS cache was refreshed by restart; reopen browser/apps or reconnect Wi-Fi.")


if __name__=="__main__":
    os.umask(0o077)
    def interrupt(*_): raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,interrupt);signal.signal(signal.SIGHUP,interrupt)
    try:
        if os.geteuid()!=0: raise RuntimeError("Run with sudo on HP")
        p=argparse.ArgumentParser();p.add_argument("--group",choices=["default","ai","meta"],default="default");p.add_argument("--id",type=int);p.add_argument("--catalogue-sha");p.add_argument("--test-only",action="store_true");main(p.parse_args())
    except (Exception,KeyboardInterrupt) as e:
        say("NODE SWITCH ERROR:",str(e) if isinstance(e,RuntimeError) else type(e).__name__);sys.exit(1)
