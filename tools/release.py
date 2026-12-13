"""Create one reproducible source archive from a reviewed list."""
import argparse
import hashlib
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.dont_write_bytecode = True
from gateway.build import MOBILE, PANEL

FILES = """README.md AGENTS.md SECURITY.md .gitignore .gitattributes
.github/workflows/check.yml manage.py
config/direct.json config/telegram.json config/example.json
docs/OPERATIONS.md docs/LESSONS.md docs/MOBILE.md
gateway/__init__.py gateway/buffers.py gateway/build.py gateway/central.py gateway/core.py gateway/install.py gateway/package.py
installers/funnel-installer-template.py installers/installer-template.py
profiles/arguments.json profiles/assets.json profiles/win_lua.json
tools/bootstrap.sh tools/client.py tools/deploy.py tools/panel.py tools/release.py tests/test_gateway.py
units/hp-vpn-central-dns.service units/hp-vpn-core.service units/hp-vpn-ordinary-cache.service""".split()
FILES += ["mobile/"+n for n in MOBILE]+["panel/"+n for n in PANEL]

def sources():
    for name in sorted(FILES):
        p = ROOT/name
        if p.resolve()!=p or not p.is_file():
            raise SystemExit("Missing or linked file: "+name)
        b = p.read_bytes()
        if p.suffix != ".png":
            b = b.replace(b"\r\n",b"\n")
            s = b.decode()
            if re.search(r"(?i)(?:BEGIN [A-Z ]*PRIVATE KEY|(?:vless|hy2|hysteria2)://[^\s]+@|[\w.-]+@(?:gmail|yandex|mail)\.[a-z]+|https://[a-z0-9.-]+\.ts\.net|[A-Z]:[\\/]Users[\\/]|/home/[\w-]+/|https://\S+[?&](?:token|key)=)",s):
                raise SystemExit("Review possible private data in "+name)
            if name.endswith(".py"):
                compile(b,name,"exec")
        yield name,b

def pack(path):
    data = list(sources())
    with zipfile.ZipFile(path,"x") as z:
        for name,b in data:
            z.writestr(zipfile.ZipInfo("home-gateway/"+name),b,compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(path) as z:
        if z.testzip() or len(z.namelist())!=len(set(FILES)):
            raise RuntimeError("Archive verification failed")
    return hashlib.sha256(path.read_bytes()).hexdigest()

if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive",type=Path,nargs="?")
    args = cli.parse_args()
    if args.archive:
        print(pack(args.archive))
    else:
        tracked = {name for name,_ in sources()}
        import subprocess
        p = subprocess.run(["git","ls-files","-z"],cwd=ROOT,capture_output=True)
        if p.returncode==0:
            extra = set(p.stdout.decode().split("\0"))-tracked-{""}
            if extra:
                raise SystemExit("Unexpected tracked paths: "+str(sorted(extra)))
        print(len(tracked),"source files passed checks")

