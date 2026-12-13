import hashlib, json, os, re, subprocess, tarfile, tempfile
from pathlib import Path, PurePosixPath
say = print
run = subprocess.run
TAG = 'v1.0.8'
ASSET = 'zapret2-v1.0.8.tar.gz'
RELEASE = 'https://github.com/bol-van/zapret2/releases/download/'+TAG+'/'+ASSET
API = 'https://api.github.com/repos/bol-van/zapret2/releases/tags/'+TAG
BASE = Path('/opt/hp-zapret2-v1.0.8')
def download(url,out,maxsize):
    p=run('curl','-q','--fail','--silent','--show-error','--location','--proto','=https','--proto-redir','=https',
          '--noproxy','*','--connect-timeout','10','--max-time','180','--max-filesize',str(maxsize),
          '--output',out,url,check=False,timeout=190)
    if p.returncode or not out.is_file() or not 0<out.stat().st_size<=maxsize: raise RuntimeError('Official GitHub download failed (no gateway changes)')


def member_bytes(t,suffix,limit):
    parts=tuple(suffix.split('/'))
    matches=[m for m in t.getmembers() if PurePosixPath(m.name).parts[-len(parts):]==parts]
    if len(matches)!=1 or not matches[0].isfile() or not 0<matches[0].size<=limit:
        raise RuntimeError('Missing/ambiguous official release file: '+suffix)
    return t.extractfile(matches[0]).read()


def install(manager):
    validate_engine = manager['validate_engine']
    local_files = manager['local_files']
    DATA = manager['DATA']
    if os.path.lexists(BASE):
        validate_engine()
        # umask 077 made the original staging directory 0700. The daemon
        # drops to uid/gid 65534 and must traverse this public, root-owned
        # directory to read its hostlists and Lua/fake files. No VPN data here.
        BASE.chmod(0o755)
        say('Official Zapret2 already installed, integrity OK; read access for daemon fixed');return
    with tempfile.TemporaryDirectory(prefix='hp-zapret2-release-',dir='/opt') as scratch:
        p=Path(scratch);meta=p/'release.json'; tar=p/ASSET; dest=p/'installed';dest.mkdir(mode=0o755)
        say('Downloading pinned official Linux release',TAG)
        download(API,meta,2_000_000)
        obj=json.loads(meta.read_text())
        if obj.get('tag_name')!=TAG or obj.get('draft') or obj.get('prerelease'): raise RuntimeError('Unexpected GitHub release metadata')
        assets=[a for a in obj.get('assets',[]) if a.get('name')==ASSET and a.get('browser_download_url')==RELEASE]
        if len(assets)!=1: raise RuntimeError('Official release asset not found')
        digest=assets[0].get('digest','')
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',digest): raise RuntimeError('Official SHA256 digest unavailable; installation stopped')
        download(RELEASE,tar,30_000_000)
        raw=tar.read_bytes()
        if len(raw)!=assets[0]['size'] or hashlib.sha256(raw).hexdigest()!=digest[7:]: raise RuntimeError('Release integrity mismatch')
        with tarfile.open(tar,'r:gz') as t:
            files={'nfqws2':member_bytes(t,'binaries/linux-x86_64/nfqws2',20_000_000),
                   'zapret-lib.lua':member_bytes(t,'lua/zapret-lib.lua',2_000_000),
                   'zapret-antidpi.lua':member_bytes(t,'lua/zapret-antidpi.lua',2_000_000)}
        if files['nfqws2'][:5]!=b'\x7fELF\x02' or files['nfqws2'][18:20]!=b'\x3e\x00': raise RuntimeError('Wrong Linux binary architecture')
        for n in ('zapret-lib.lua','zapret-antidpi.lua'):
            say(n,'matches Windows bundle:' , 'YES' if hashlib.sha256(files[n]).hexdigest()==DATA['win_lua'][n] else 'NO (official release; real pilot required)')
        files.update(local_files())
        for n,b in files.items():
            f=dest/n;f.write_bytes(b);f.chmod(0o755 if n=='nfqws2' else 0o644)
        (dest/'manifest.json').write_text(json.dumps({'release':RELEASE,'digest':digest,'hashes':{n:hashlib.sha256(b).hexdigest() for n,b in files.items()}},indent=2)+'\n')
        (dest/'manifest.json').chmod(0o644)
        dest.chmod(0o755)
        if os.path.lexists(BASE): raise RuntimeError('Install destination changed')
        dest.rename(BASE)
    validate_engine();say('OFFICIAL ZAPRET2 PACKAGE: VERIFIED; NO ROUTING CHANGES')

