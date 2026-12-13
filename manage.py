#!/usr/bin/env python3
"""Home Gateway entry point. The default action is offline."""
import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
from gateway import build, install


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="command")
    cmd.add_parser("detect",help="Show detected host information (Linux)")
    init = cmd.add_parser("init",help="Create a local site file from the active Ethernet network")
    init.add_argument("first",type=int)
    init.add_argument("last",type=int)
    init.add_argument("--tv")
    for name in ("plan","preflight","install"):
        p = cmd.add_parser(name)
        p.add_argument("--site",type=Path,default=build.ROOT/"config/site.json")
        if name=="install":
            p.add_argument("--node",type=int,default=0,help="Subscription row (1-based), default: auto")
    for name in ("check","resume","stop","start"):
        cmd.add_parser(name)
    cmd.add_parser("mobile").add_argument("action",choices="login probe resume diagnose repair-cert enable status reset-device update-mobile stop".split())
    cmd.add_parser("panel").add_argument("action",choices="status reset-code update enable disable".split())
    a = parser.parse_args()
    if a.command=="detect":
        print(json.dumps(install.detect(),indent=2))
        return
    if a.command=="init":
        c = dict(install.detect(),first=a.first,last=a.last,tv=a.tv,udp_buffers=True)
        build.settings(c)
        install.put(build.ROOT/"config/site.json",c)
        print("Created config/site.json. Review with python3 manage.py plan.")
        return
    if a.command in (None,"plan"):
        site = getattr(a,"site",build.ROOT/"config/site.json")
        if not site.exists() and site==build.ROOT/"config/site.json":
            site = build.ROOT/"config/example.json"
        c = build.read(site)
        with tempfile.TemporaryDirectory() as tmp:
            mods = build.render(c,Path(tmp))
            dummy = {"protocol":"hysteria","settings":{"address":"node.example.net"}}
            policy,_,dns,gw = build.configure(mods,dummy)
            print("OFFLINE PLAN",site.name)
            print("Router",c["router"],"->",c["hostname"],c["address"],c["interface"])
            print("Authorized client addresses",len(gw["clients"]))
            print("VPN suffixes",dns.count(b"#19553"),"Telegram networks",len(gw["vpn_networks"]))
            print("Direct:",", ".join(policy["groups"]["direct"]["services"]))
            print("No changes. Check router DHCP pool, static IP, upstream DNS and one test client.")
        return
    if a.command=="install" and not 0 <= a.node <= 10000:
        parser.error("Choose a positive subscription row or 0 for automatic selection")
    site = getattr(a,"site",install.SITE)
    build.require(site.is_file(),"Missing site file. See README.md")
    install.manage(a,build.read(site))


if __name__=="__main__":
    try:
        main()
    except (Exception,KeyboardInterrupt) as e:
        print("STOP:",str(e) if isinstance(e,RuntimeError) else type(e).__name__,file=sys.stderr)
        sys.exit(1)

