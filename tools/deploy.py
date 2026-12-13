"""Send reviewed sources via OpenSSH. Never copy a working tree or local configuration."""
import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path
sys.dont_write_bytecode = True
from release import pack

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("host",help="user@host or SSH config alias")
p.add_argument("first",type=int)
p.add_argument("last",type=int)
a = p.parse_args()
if not re.fullmatch(r"(?:[a-zA-Z_][\w.-]*@)?[a-zA-Z0-9][a-zA-Z0-9.-]*",a.host) or not 1<=a.first<=a.last<=254:
    p.error("Check target and pool")
options = ["-o","StrictHostKeyChecking=yes","-o","ServerAliveInterval=30"]
ssh = ["ssh",*options]
remote = subprocess.check_output([*ssh,a.host,'command -v python3 >/dev/null && mktemp -d "$HOME/home-gateway.XXXXXXXX"'],text=True).strip()
if not re.fullmatch(r"/[a-zA-Z0-9_./-]+/home-gateway\.[a-zA-Z0-9]{8}",remote):
    sys.exit("Unexpected remote directory")
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)/"source.zip"
    digest = pack(path)
    subprocess.run(["scp",*options,str(path),a.host+":"+remote+"/source.zip"],check=True)
    print("Server directory:", remote+"/home-gateway",flush=True)
    cmd = (f"cd {remote} && echo '{digest}  source.zip' | sha256sum -c - && "
           "python3 -m zipfile -e source.zip . && cd home-gateway && "
           f"sh tools/bootstrap.sh {a.first} {a.last}")
    sys.exit(subprocess.call([*ssh,"-tt",a.host,cmd]))

