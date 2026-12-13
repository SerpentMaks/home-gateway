"""Open an SSH tunnel to a previously verified host, with no saved password."""
import argparse
import json
import re
import socket
import subprocess
import time
import urllib.request
import webbrowser

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("target",help="user@host or SSH config alias")
a = p.parse_args()
if not re.fullmatch(r"(?:[a-zA-Z_][\w.-]*@)?[a-zA-Z0-9][a-zA-Z0-9.-]*",a.target):
    p.error("Invalid target")
url = "http://127.0.0.1:8765"
with socket.socket() as test:
    test.bind(("127.0.0.1",8765))
cmd = ["ssh","-NT","-o","StrictHostKeyChecking=yes","-o","ExitOnForwardFailure=yes",
       "-o","ServerAliveInterval=20","-L","127.0.0.1:8765:127.0.0.1:8765",a.target]
child = subprocess.Popen(cmd)
try:
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(120):
        if child.poll() is not None:
            raise SystemExit("SSH exited. Verify the host key first.")
        try:
            with op.open(url+"/health",timeout=1) as f:
                if json.load(f).get("app")=="hp-vpn-panel":
                    break
        except OSError:
            time.sleep(.5)
    else:
        raise SystemExit("Panel unavailable")
    print(url,"Keep this terminal open. Ctrl+C to close.")
    webbrowser.open(url)
    child.wait()
except KeyboardInterrupt:
    pass
finally:
    if child.poll() is None:
        child.terminate()
        child.wait()

