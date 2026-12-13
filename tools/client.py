"""Compare local DNS and the supplied gateway, without changing client settings."""
import argparse
import ipaddress
import runpy
import socket
import sys
from pathlib import Path

cli = argparse.ArgumentParser(description=__doc__)
cli.add_argument("gateway",type=ipaddress.IPv4Address)
args = cli.parse_args()
ad = runpy.run_path(str(Path(__file__).resolve().parents[1]/"panel/scripts/vpn-gateway-adblock.py"))
ask = ad["query"]
ask.__globals__["HP"] = str(args.gateway)
failed = False
for name,expected in [("example.com","PUBLIC"),("www.youtube.com","PUBLIC"),("discord.com","PUBLIC"),
                      ("telegram.org","FAKE"),("chatgpt.com","FAKE"),("web.whatsapp.com","FAKE")]:
    results = [ask(name,tcp) for tcp in (False,True)]
    try:
        ips = {ipaddress.IPv4Address(x[4][0]) for x in socket.getaddrinfo(name,443,socket.AF_INET)}
        local = "FAKE" if ips and all(i in ipaddress.ip_network("198.18.0.0/16") for i in ips) else "PUBLIC" if ips and all(i.is_global for i in ips) else "OTHER"
    except OSError:
        local = "UNAVAILABLE"
    ok = [*results,local]==[expected]*3
    print(name, "UDP/TCP", *results, "system", local, "OK" if ok else "CHECK")
    failed |= not ok
print("DNS only. Confirm the default gateway and test applications separately.")
sys.exit(int(failed))

