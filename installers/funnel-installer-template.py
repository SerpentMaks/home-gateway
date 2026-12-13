#!/usr/bin/env python3
"""Isolated Tailscale Funnel bootstrap and hardened HP mobile facade."""
import base64,getpass,gzip,hashlib,hmac,http.client,importlib.util,io,ipaddress,json,lzma,os,platform,queue,re,secrets,socket,ssl,subprocess,sys,tarfile,tempfile,threading,time,urllib.error,urllib.parse,zipfile
from pathlib import Path
BUNDLE = None
APP_HASH = None
ROOT=Path('/opt/hp-vpn-funnel');CONF=Path('/etc/hp-vpn-funnel');WEB_CONF=CONF/'web.json'
UNIT_DIR=Path('/etc/systemd/system');DAEMON='hp-vpn-funnel.service';WEB='hp-vpn-funnel-web.service';PROXY='hp-vpn-funnel-proxy.service'
CONTROL='hp-vpn-panel-control.service';PORT=8766
SOCKET='/run/hp-vpn-funnel/tailscaled.sock'
VPN_SOCKS='127.0.0.1:19480'
VERSION='1.106.4'
PACKAGE_BASE='https://pkgs.tailscale.com/stable/debian'
RELEASE_BASE=PACKAGE_BASE+'/dists/trixie/'
FILE_NAMES={'remote_web.py','tail_proxy.py','mobile.html','mobile.css','mobile.js','manifest.webmanifest','icon.png'}
HARDENING="""NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
UMask=0077
Environment=PYTHONDONTWRITEBYTECODE=1
"""

def say(*a):print(*a,flush=True)

def run(*a,timeout=30,check=True):
    r=subprocess.run([str(x) for x in a],capture_output=True,text=True,timeout=timeout,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'})
    if check and r.returncode:raise RuntimeError('Command failed: '+str(a[0])+' (exit '+str(r.returncode)+')')
    return r

def system(*a,check=True):return run('/usr/bin/systemctl',*a,check=check)

def active(unit):return system('is-active','--quiet',unit,check=False).returncode==0

def trusted(path,directory=False):
    if path.is_symlink() or not (path.is_dir() if directory else path.is_file()) or path.stat().st_uid!=0 or path.stat().st_mode&0o022:raise RuntimeError('Unsafe path: '+str(path))

def write(path,data,mode=0o600):
    if isinstance(data,str):data=data.encode()
    tmp=path.with_name('.'+path.name+'-'+secrets.token_hex(6))
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
        tmp.replace(path)
    finally:tmp.unlink(missing_ok=True)

def jwrite(path,d):write(path,json.dumps(d,indent=2)+'\n')

def read(path):trusted(path);return json.loads(path.read_text())

def error_detail(e):
    if isinstance(e,urllib.error.HTTPError):return 'HTTP '+str(e.code)
    reason=e.reason if isinstance(e,urllib.error.URLError) else e
    if isinstance(reason,ssl.SSLCertVerificationError):return 'TLS certificate verification failed'
    if isinstance(reason,socket.gaierror):return 'DNS resolution failed (errno '+str(reason.errno)+')'
    if isinstance(reason,(TimeoutError,socket.timeout)):return 'Connection/read timeout'
    if isinstance(reason,OSError) and reason.errno is not None:return type(reason).__name__+' errno '+str(reason.errno)
    if isinstance(reason,RuntimeError):return str(reason)[:180]
    return type(reason).__name__

def check_vpn_download():
    if not active('hp-vpn-core.service'):raise RuntimeError('Existing Xray VPN core is not active')
    path=Path('/etc/hp-vpn-core/config.json');trusted(path);cfg=json.loads(path.read_text())
    ins=[x for x in cfg.get('inbounds',[]) if x.get('tag')=='local-check']
    outs=cfg.get('outbounds',[])
    if len(ins)!=1 or ins[0].get('listen')!='127.0.0.1' or ins[0].get('port')!=19480 or ins[0].get('protocol')!='socks':
        raise RuntimeError('Expected existing loopback Xray SOCKS listener not found')
    if not outs or outs[0].get('tag')!='ordinary-vpn' or outs[0].get('protocol') in ('freedom','blackhole','dns') or any(x.get('protocol')=='freedom' for x in outs):
        raise RuntimeError('Unexpected Xray outbound configuration; refusing direct fallback')
    with socket.create_connection(('127.0.0.1',19480),timeout=3):pass
    say('Existing VPN SOCKS: OK; for downloads and public client check only.')

def fetch_https(url,limit,timeout=20):
    if urllib.parse.urlsplit(url).scheme!='https':raise RuntimeError('HTTPS required')
    with tempfile.TemporaryDirectory(prefix='hp-funnel-fetch-') as d:
        out=Path(d)/'download'
        args=['/usr/bin/curl','-q','--silent','--show-error','--fail','--location','--max-redirs','5',
              '--socks5-hostname',VPN_SOCKS,'--noproxy','','--proto','=https','--proto-redir','=https',
              '--connect-timeout','10','--max-time',str(timeout),'--max-filesize',str(limit),
              '--user-agent','HP-Gateway-setup','--output',str(out),'--write-out','%{http_code}',url]
        try:r=subprocess.run(args,capture_output=True,text=True,timeout=timeout+5,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'})
        except subprocess.TimeoutExpired:raise RuntimeError('VPN download timeout') from None
        code=r.stdout.strip()
        if r.returncode:
            if r.returncode==22 and code.isdigit():raise urllib.error.HTTPError(url,int(code),'HTTP download error',None,None)
            reasons={5:'proxy name lookup failed',6:'DNS lookup failed',7:'SOCKS connection failed',28:'timeout',35:'TLS handshake failed',56:'connection interrupted',60:'TLS certificate verification failed',63:'size limit exceeded',97:'SOCKS handshake failed'}
            raise RuntimeError('VPN download: curl '+str(r.returncode)+' ('+reasons.get(r.returncode,'transfer failed')+')')
        if not out.is_file() or out.stat().st_size>limit:raise RuntimeError('Download size limit exceeded')
        return out.read_bytes()

def pgp_key(blob):
    if b'-----BEGIN PGP PUBLIC KEY BLOCK-----' not in blob:return blob
    lines=blob.decode('ascii').splitlines()
    begin=lines.index('-----BEGIN PGP PUBLIC KEY BLOCK-----')
    end=lines.index('-----END PGP PUBLIC KEY BLOCK-----')
    data=lines[begin+1:end]
    if '' in data:data=data[data.index('')+1:]
    return base64.b64decode(''.join(x.strip() for x in data if x and not x.startswith('=')),validate=True)

def verify_release_signature(directory,key,path,detached=None):
    gpgv=Path('/usr/bin/gpgv')
    sqv=Path('/usr/bin/sqv')
    if gpgv.is_file():
        args=[gpgv,'--homedir',directory,'--keyring',key]
        run(*args,detached,path) if detached else run(*args,path)
        return None
    if sqv.is_file():
        args=[sqv,'--keyring',key]
        if detached:
            run(*args,'--signature-file',detached,path);return None
        output=directory/'verified-release'
        run(*args,'--cleartext','--output',output,path)
        return output.read_text(encoding='utf-8')
    raise RuntimeError('Neither gpgv nor sqv is present; not installing an unverified package')

def release_hashes(release):
    out={};inside=False
    for line in release.splitlines():
        if line=='SHA256:':inside=True;continue
        if inside and not line.startswith((' ','\t')):break
        if inside:
            parts=line.split()
            if len(parts)==3 and re.fullmatch(r'[a-fA-F0-9]{64}',parts[0]) and parts[1].isdigit():out[parts[2].removeprefix('./')]=(parts[0].lower(),int(parts[1]))
    return out

def verify_blob(blob,digest,size):
    if len(blob)!=size or not hmac.compare_digest(hashlib.sha256(blob).hexdigest(),digest.lower()):raise RuntimeError('Signed repository checksum mismatch')

def debian_fields(text):
    for paragraph in re.split(r'\n\s*\n',text):
        out={}
        for line in paragraph.splitlines():
            if not line.startswith((' ','\t')) and ': ' in line:
                k,v=line.split(': ',1);out[k]=v
        if out:yield out

def check_local():
    if not active(CONTROL):raise RuntimeError('Existing local panel controller is not active')
    for p in (Path('/opt/hp-vpn-panel/static/app.js'),Path('/opt/hp-vpn-panel/static/style.css')):trusted(p)
    if hashlib.sha256(Path('/opt/hp-vpn-panel/static/app.js').read_bytes()).hexdigest()!=APP_HASH:raise RuntimeError('Install the latest desktop panel update before enabling Mobile')

PASSKEY_SITE=ROOT/'passkey-site'
WEBAUTHN_IMPORT='from webauthn import generate_registration_options,verify_registration_response,generate_authentication_options,verify_authentication_response; from webauthn.helpers import options_to_json; from webauthn.helpers.structs import AuthenticatorAttachment,AuthenticatorSelectionCriteria,ResidentKeyRequirement,UserVerificationRequirement,PublicKeyCredentialDescriptor'
def test_passkey(site):
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C','PYTHONPATH':str(site),'PYTHONDONTWRITEBYTECODE':'1'}
    p=subprocess.run(['/usr/bin/python3','-B','-c',WEBAUTHN_IMPORT],capture_output=True,env=env,timeout=20)
    return p.returncode==0
def pip_wheel(directory):
    info=json.loads(fetch_https('https://pypi.org/pypi/pip/25.3/json',512*1024))
    found=[x for x in info.get('urls',[]) if x.get('filename')=='pip-25.3-py3-none-any.whl']
    if len(found)!=1:raise RuntimeError('Official pip bootstrap metadata missing')
    meta=found[0];url=meta['url'];u=urllib.parse.urlsplit(url);size=int(meta['size'])
    if u.scheme!='https' or u.hostname!='files.pythonhosted.org' or not 0<size<=8*1024*1024:raise RuntimeError('Unexpected pip wheel source')
    blob=fetch_https(url,size,timeout=45);verify_blob(blob,meta['digests']['sha256'],size)
    path=directory/meta['filename'];write(path,blob,0o644);return path
def passkey_python():
    # A wheel-only, isolated target installation. No pip/venv OS package is required.
    if PASSKEY_SITE.is_dir():
        trusted(PASSKEY_SITE,True)
        if test_passkey(PASSKEY_SITE):say('Passkey library already available.');return '/usr/bin/python3'
    proxy=None
    previous_umask=os.umask(0o022)
    try:
        check_vpn_download()
        trusted(ROOT,True);trusted(ROOT/'tail_proxy.py')
        spec=importlib.util.spec_from_file_location('hp_passkey_proxy',ROOT/'tail_proxy.py')
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        mod.ALLOWED_SUFFIXES=('pypi.org','pythonhosted.org')
        proxy=mod.Server(('127.0.0.1',0),mod.Handler)
        threading.Thread(target=proxy.serve_forever,daemon=True).start()
        with tempfile.TemporaryDirectory(prefix='hp-passkey-stage-',dir=ROOT) as d:
            folder=Path(d);wheel=pip_wheel(folder);stage=folder/'site';stage.mkdir(mode=0o755)
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C','PYTHONPATH':str(wheel),'PYTHONDONTWRITEBYTECODE':'1'}
            addr='http://127.0.0.1:'+str(proxy.server_address[1])
            args=['/usr/bin/python3','-B','-m','pip','--disable-pip-version-check','--no-input','--isolated','install','--only-binary=:all:','--no-cache-dir','--index-url','https://pypi.org/simple','--proxy',addr,'--target',str(stage),'webauthn==2.7.1']
            say('Installing official WebAuthn wheels through VPN (isolated, up to 3 minutes)...')
            r=subprocess.run(args,capture_output=True,text=True,env=env,timeout=180)
            if r.returncode or not test_passkey(stage):raise RuntimeError('WebAuthn wheel install/import failed (exit '+str(r.returncode)+')')
            if PASSKEY_SITE.exists():PASSKEY_SITE.rename(ROOT/('passkey-site.backup-'+secrets.token_hex(4)))
            stage.rename(PASSKEY_SITE)
        say('Passkey library installed and imports verified; iPhone Face ID enrollment still needs testing.')
    except (RuntimeError,OSError,ValueError,subprocess.TimeoutExpired) as e:
        say('Passkey dependency unavailable:',error_detail(e),'; PIN remains available.')
    finally:
        if proxy:proxy.shutdown();proxy.server_close()
        os.umask(previous_umask)
    return '/usr/bin/python3'

def download_release(directory):
    key=directory/'tailscale.gpg';write(key,pgp_key(fetch_https(PACKAGE_BASE+'/trixie.noarmor.gpg',256*1024)))
    path=directory/'InRelease'
    try:raw=fetch_https(RELEASE_BASE+'InRelease',512*1024)
    except urllib.error.HTTPError as e:
        if e.code not in (403,404):raise
        raw=fetch_https(RELEASE_BASE+'Release',512*1024);rel=directory/'Release';sig=directory/'Release.gpg'
        write(rel,raw);write(sig,fetch_https(RELEASE_BASE+'Release.gpg',128*1024))
        verify_release_signature(directory,key,rel,sig);return raw.decode()
    write(path,raw);verified=verify_release_signature(directory,key,path)
    if verified is not None:return verified
    raw=raw.replace(b'\r\n',b'\n')
    if not raw.startswith(b'-----BEGIN PGP SIGNED MESSAGE-----\n'):raise RuntimeError('Unexpected repository metadata')
    return '\n'.join(x[2:] if x.startswith('- ') else x for x in raw.split(b'\n\n',1)[1].split(b'\n-----BEGIN PGP SIGNATURE-----',1)[0].decode().splitlines())
def binaries_from_tar(raw,mode):
    found={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode=mode) as archive:
        for member in archive.getmembers():
            name=member.name.removeprefix('./');last=name.rsplit('/',1)[-1]
            allowed=name in ('usr/bin/tailscale','usr/sbin/tailscaled','usr/bin/tailscaled') or name in (f'tailscale_{VERSION}_amd64/tailscale',f'tailscale_{VERSION}_amd64/tailscaled')
            if allowed and last in ('tailscale','tailscaled') and member.isfile():
                if last in found or not 1024*1024<member.size<=128*1024*1024:raise RuntimeError('Unexpected binary member')
                data=archive.extractfile(member).read()
                if data[:6]!=b'\x7fELF\x02\x01' or data[18:20]!=b'\x3e\x00':raise RuntimeError('Expected AMD64 ELF')
                found[last]=data
    if set(found)!= {'tailscale','tailscaled'}:raise RuntimeError('Expected two Tailscale binaries')
    return found
def signed_binaries():
    with tempfile.TemporaryDirectory(prefix='hp-tail-repo-') as d:
        directory=Path(d);checks=release_hashes(download_release(directory))
        choices=['main/binary-amd64/Packages.xz','main/binary-amd64/Packages.gz','main/binary-amd64/Packages']
        item=next((x for x in choices if x in checks),None)
        if not item:raise RuntimeError('Missing signed package index')
        digest,size=checks[item]
        if not 0<size<=8*1024*1024:raise RuntimeError('Package index too large')
        raw=fetch_https(RELEASE_BASE+item,size);verify_blob(raw,digest,size)
        if item.endswith('.gz'):
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:raw=f.read(32*1024*1024+1)
        elif item.endswith('.xz'):
            with lzma.LZMAFile(io.BytesIO(raw)) as f:raw=f.read(32*1024*1024+1)
        if len(raw)>32*1024*1024:raise RuntimeError('Index too large')
        candidates=[v for v in debian_fields(raw.decode()) if v.get('Package')=='tailscale' and v.get('Architecture')=='amd64' and all(x in v for x in ('Version','Filename','Size','SHA256'))]
        if not candidates:raise RuntimeError('No Tailscale package')
        best=candidates[0]
        for v in candidates[1:]:
            if run('/usr/bin/dpkg','--compare-versions',v['Version'],'gt',best['Version'],check=False).returncode==0:best=v
        name=best['Filename'].removeprefix('./');size=int(best['Size'])
        if not re.fullmatch(r'[A-Za-z0-9_+~-][A-Za-z0-9_+./~-]*\.deb',name) or any(x in ('','.','..') for x in name.split('/')) or not 0<size<=100*1024*1024:raise RuntimeError('Unsafe package metadata')
        blob=fetch_https(PACKAGE_BASE+'/'+name,size,timeout=150);verify_blob(blob,best['SHA256'],size)
        deb=directory/'tailscale.deb';write(deb,blob)
        p=subprocess.run(['/usr/bin/dpkg-deb','--fsys-tarfile',str(deb)],capture_output=True,timeout=50)
        if p.returncode or len(p.stdout)>300*1024*1024:raise RuntimeError('Could not unpack verified package')
        say('Signed Tailscale package verified:',best['Version'])
        return binaries_from_tar(p.stdout,'r:')
def static_binaries():
    url=f'https://pkgs.tailscale.com/stable/tailscale_{VERSION}_amd64.tgz'
    raw=fetch_https(url,100*1024*1024,timeout=150)
    # Never install a fallback binary without the official checksum.
    try:
        checksum=fetch_https(url+'.sha256',4096).decode().strip().split()[0]
        if not re.fullmatch(r'[a-fA-F0-9]{64}',checksum):raise RuntimeError('Unrecognized official checksum')
        verify_blob(raw,checksum,len(raw));say('Official archive checksum verified.')
    except urllib.error.HTTPError as e:
        if e.code not in (403,404):raise
        raise RuntimeError('Official checksum unavailable') from None
    return binaries_from_tar(raw,'r:gz')
def download():
    if platform.machine() not in ('x86_64','amd64'):raise RuntimeError('Expected HP AMD64')
    check_vpn_download()
    for label,fn in [('signed Debian repository',signed_binaries),('official static archive',static_binaries)]:
        say('Downloading Tailscale from',label,'via existing Xray VPN...')
        try:
            binaries=fn()
            for name,data in binaries.items():write(ROOT/name,data,0o755);say(name,'SHA256',hashlib.sha256(data).hexdigest())
            return
        except (RuntimeError,OSError,ValueError,IndexError,tarfile.TarError,subprocess.TimeoutExpired,urllib.error.URLError) as e:say('SOURCE UNAVAILABLE:',label,error_detail(e))
    raise RuntimeError('Could not obtain Tailscale binaries')
def bundle():
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(BUNDLE,validate=True))) as z:
        if set(z.namelist())!=FILE_NAMES or sum(m.file_size for m in z.infolist())>500000:raise RuntimeError('Unexpected mobile bundle')
        data={n:z.read(n) for n in FILE_NAMES}
    compile(data['remote_web.py'],'remote_web.py','exec');compile(data['tail_proxy.py'],'tail_proxy.py','exec');return data
def proxy_unit(live):
    return f"""[Unit]
Description=HP Tailscale-only local CONNECT adapter via Xray
After=hp-vpn-core.service
[Service]
Type=simple
DynamicUser=yes
User=hp-tail-proxy
ExecStart=/usr/bin/python3 -B {ROOT}/tail_proxy.py
{HARDENING}RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
Restart=on-failure
RestartSec=5
{'RuntimeMaxSec=35min' if not live else ''}
[Install]
WantedBy=multi-user.target
"""
def daemon_unit(live):
    return f'''[Unit]
Description=HP Gateway dedicated Tailscale userspace Funnel
After=network-online.target {PROXY}
Requires={PROXY}
Wants=network-online.target
[Service]
Type=simple
User=root
RuntimeDirectory=hp-vpn-funnel
RuntimeDirectoryMode=0700
StateDirectory=hp-vpn-funnel
StateDirectoryMode=0700
ExecStart={ROOT}/tailscaled --tun=userspace-networking --statedir=/var/lib/hp-vpn-funnel --state=/var/lib/hp-vpn-funnel/tailscaled.state --socket={SOCKET} --port=0 --no-logs-no-support
CapabilityBoundingSet=
Environment=HTTPS_PROXY=http://127.0.0.1:19490
Environment=HTTP_PROXY=http://127.0.0.1:19490
Environment=NO_PROXY=localhost,127.0.0.1
UnsetEnvironment=ALL_PROXY all_proxy
{HARDENING}RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
Restart={'on-failure' if live else 'no'}
RestartSec=8
{'' if live else 'RuntimeMaxSec=30min'}
[Install]
WantedBy=multi-user.target
'''
def web_unit(live,python='/usr/bin/python3'):
    identity='User=hp-vpn-panel\nGroup=hp-vpn-panel\n' if live else 'DynamicUser=yes\nUser=hp-funnel-probe\n'
    deps=DAEMON+(' '+CONTROL if live else '')
    bind='' if live else 'BindsTo='+DAEMON+'\n'
    state='hp-vpn-funnel-mobile' if live else 'hp-vpn-funnel-probe'
    inaccessible='InaccessiblePaths=-/var/lib/hp-vpn-panel-web -/etc/hp-vpn-panel -/var/lib/hp-vpn-funnel'+(' -/run/hp-vpn-panel-control' if not live else '')
    passkey_env='Environment=PYTHONPATH='+str(PASSKEY_SITE)+'\n' if live and PASSKEY_SITE.is_dir() else ''
    return f'''[Unit]
Description=HP Gateway separate Funnel mobile facade
{bind}After={deps}
[Service]
Type=simple
{identity}LoadCredential=remote-config:{WEB_CONF}
StateDirectory={state}
StateDirectoryMode=0700
ExecStart={python} -B {ROOT}/remote_web.py
{passkey_env}{HARDENING}RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
{inaccessible}
Restart={'on-failure' if live else 'no'}
RestartSec=5
[Install]
WantedBy=multi-user.target
'''
def install_units(live,python='/usr/bin/python3',web=True):
    write(UNIT_DIR/PROXY,proxy_unit(live),0o644)
    write(UNIT_DIR/DAEMON,daemon_unit(live),0o644)
    if web:write(UNIT_DIR/WEB,web_unit(live,python),0o644)
    system('daemon-reload')
    args=[UNIT_DIR/PROXY,UNIT_DIR/DAEMON]+([UNIT_DIR/WEB] if web else [])
    run('/usr/bin/systemd-analyze','verify',*args)
def cli(*args,timeout=40,check=True):return run(ROOT/'tailscale','--socket='+SOCKET,*args,timeout=timeout,check=check)
def get_status():
    r=cli('status','--json',check=False,timeout=10)
    try:return json.loads(r.stdout)
    except (ValueError,TypeError):return {}
def host(status):
    name=status.get('Self',{}).get('DNSName','').rstrip('.').lower()
    if not re.fullmatch(r'[a-z0-9-]+\.[a-z0-9-]+\.ts\.net',name):raise RuntimeError('Tailscale stable DNS name unavailable')
    return name
def official_links(text):
    urls=[]
    for u in re.findall(r'https://(?:login|controlplane)\.tailscale\.com/[^\s<>"\x27)\x1b]+',text):
        u=u.rstrip('.,;')
        x=urllib.parse.urlsplit(u)
        if x.scheme=='https' and x.hostname in ('login.tailscale.com','controlplane.tailscale.com') and not x.username and u not in urls:urls.append(u)
    return urls
def login_links(result):
    urls=official_links((result.stdout or '')+'\n'+(result.stderr or ''))
    for u in urls:say('Open this official Tailscale authorization URL on your PC (do not paste in chat):',u)
    return bool(urls)
def interactive_cli(*args,timeout=320):
    # Keep CLI alive while the user authorizes in a separate browser; never print raw logs.
    p=subprocess.Popen([str(ROOT/'tailscale'),'--socket='+SOCKET,*args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace',bufsize=1,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'})
    messages=queue.Queue()
    def reader():
        try:
            for line in p.stdout:messages.put(line)
        finally:messages.put(None)
    worker=threading.Thread(target=reader,daemon=True);worker.start()
    start=time.monotonic();end=start+timeout;last=start;next_poll=start+2;seen=set();done=False;connected=False
    try:
        while not done and time.monotonic()<end:
            try:line=messages.get(timeout=1)
            except queue.Empty:
                now=time.monotonic()
                if args and args[0]=='up' and now>=next_poll:
                    next_poll=now+3
                    try:st=get_status()
                    except (OSError,subprocess.TimeoutExpired):st={}
                    if st.get('BackendState')=='Running':
                        connected=True;say('HP is connected; continuing without waiting for the CLI to exit.')
                        break
                    if now-last>=25:
                        say('Waiting for authorization; HP state:',st.get('BackendState','Unavailable'));last=now
                elif now-last>=25:
                    say('Waiting for Tailscale authorization; keep this PowerShell window open...');last=now
                if p.poll() is not None and not worker.is_alive():break
                continue
            if line is None:done=True;continue
            for u in official_links(line):
                if u not in seen:
                    seen.add(u);say('Open this official Tailscale authorization URL (private):',u)
                    say('Approve on the website and LEAVE this PowerShell window running.')
        if p.poll() is None and (connected or time.monotonic()>=end):p.terminate()
        try:rc=p.wait(timeout=8)
        except subprocess.TimeoutExpired:p.kill();rc=p.wait()
        return (0 if connected else rc),bool(seen)
    finally:
        if p.poll() is None:p.terminate()
def wait_running(seconds=12):
    end=time.monotonic()+seconds
    while True:
        st=get_status()
        if st.get('BackendState')=='Running' or time.monotonic()>=end:return st
        time.sleep(.8)
def ensure_login():
    st=wait_running(4)
    if st.get('BackendState')=='Running':return st
    say('Tailscale status:',st.get('BackendState','Unavailable'))
    say('Waiting up to five minutes for browser authorization...')
    rc,links=interactive_cli('up','--hostname=hp-gateway-mobile','--accept-dns=false','--accept-routes=false','--ssh=false','--advertise-exit-node=false','--netfilter-mode=off','--timeout=5m',timeout=320)
    st=wait_running(15)
    if st.get('BackendState')!='Running':
        say('Tailscale status:',st.get('BackendState','Unavailable'),'CLI exit:',rc)
        diagnostics()
        if st.get('BackendState')=='NeedsMachineAuth':say('Check Machines in the Tailscale admin console for device approval.')
        raise RuntimeError('Tailscale login not confirmed; no public service configured')
    say('TAILSCALE CONNECTED:',host(st))
    return st
def diagnostics():
    r=run('/usr/bin/journalctl','-u',DAEMON,'-n','25','--no-pager','-o','cat',timeout=6,check=False)
    found=set()
    for line in r.stdout.lower().splitlines():
        for needle,label in [('timeout','Connection timed out'),('no such host','DNS failure'),('permission denied','Permission denied'),('connection refused','Connection refused'),('tls handshake','TLS handshake failed'),('network is unreachable','Network unreachable'),('not allowed','Service rejected connection'),('control:','Control plane message')]:
            if needle in line:found.add(label)
    for label in sorted(found):say('Tailscale diagnostic:',label)
def start_transport():
    check_vpn_download()
    if not active(PROXY):
        # SO_REUSEADDR allows restarting our own listener while earlier TCP connections are in TIME_WAIT.
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);sock.bind(('127.0.0.1',19490))
        except OSError as e:raise RuntimeError('Local CONNECT listener cannot bind 19490 (errno '+str(e.errno)+')') from None
    system('start',PROXY)
    for _ in range(30):
        try:
            with socket.create_connection(('127.0.0.1',19490),timeout=.5):break
        except OSError:time.sleep(.2)
    else:raise RuntimeError('Tailscale CONNECT adapter not ready')
    # Restart only the dedicated daemon; its persistent registration is retained.
    system('restart',DAEMON);wait_socket()
    say('Tailscale transport: dedicated HTTP CONNECT proxy via existing Xray; registration kept.')
def wait_socket():
    for i in range(40):
        if Path(SOCKET).exists() and active(DAEMON):return
        time.sleep(.25)
    diagnostics();raise RuntimeError('Isolated Tailscale daemon did not start')
def stop_all(disable=False):
    if active(DAEMON):cli('funnel','reset',check=False,timeout=10)
    for u in (WEB,DAEMON,PROXY):
        system('stop',u,check=False)
        if disable:system('disable',u,check=False)
def login():
    check_local()
    if WEB_CONF.exists() and read(WEB_CONF).get('mode')=='live':raise RuntimeError('Already live; use status/stop/reset-device')
    say('Install only isolated Tailscale userspace transport; no LAN routes, DNS changes, exit node, public service or autostart.')
    if input('Type TEST to authorize: ').strip()!='TEST':return
    if ROOT.exists():trusted(ROOT,True)
    else:ROOT.mkdir(mode=0o755);ROOT.chmod(0o755)
    if CONF.exists():trusted(CONF,True)
    else:CONF.mkdir(mode=0o700)
    for name,data in bundle().items():write(ROOT/name,data,0o644)
    if not all((ROOT/x).is_file() for x in ('tailscale','tailscaled')):download()
    for x in ('tailscale','tailscaled'):trusted(ROOT/x)
    install_units(False,web=False)
    start_transport()
    status=ensure_login()
    say('TAILSCALE CONNECTED:',host(status));say('Next: run probe. No public port configured yet.')

def local_request(wc,path='/',body=None,host_override=None):
    headers={'Host':host_override or wc['domain']}
    if body is not None:headers.update({'Origin':'https://'+wc['domain'],'Content-Type':'application/json'})
    c=http.client.HTTPConnection('127.0.0.1',PORT,timeout=3)
    try:
        c.request('POST' if body is not None else 'GET',path,headers=headers,body=json.dumps(body) if body is not None else None);r=c.getresponse();return r.status,r.read(100000)
    finally:c.close()
def local_check(wc):
    for i in range(40):
        try:
            a,b=local_request(wc,wc.get('probe_path','/'));break
        except (OSError,http.client.HTTPException):time.sleep(.25)
    else:raise RuntimeError('Mobile web process not ready')
    if a!=200 or local_request(wc,'/',host_override='untrusted.invalid')[0]!=403:raise RuntimeError('Host guard failed')
    if wc['mode']=='probe':
        if wc['challenge'].encode() not in b or local_request(wc,'/api/status')[0]!=404 or local_request(wc,'/api/action',{})[0]!=403:raise RuntimeError('Probe isolation failed')
    else:
        if local_request(wc,'/api/status')[0]!=401 or local_request(wc,'/api/action',{})[0]!=403 or local_request(wc,'/api/login',{'password':'000000'})[0]!=403:raise RuntimeError('Public device pairing gate failed')
        v=json.loads(local_request(wc,'/api/session')[1])
        if v.get('trustedDevice') is not False or v.get('pairingRequired') is not True:raise RuntimeError('Pairing session test failed')
    say('LOCAL ISOLATION AND AUTHORIZATION CHECK: OK')
def start_funnel(wc):
    rc,links=interactive_cli('funnel','--bg','--https=443','http://127.0.0.1:'+str(PORT),timeout=320)
    if rc:
        if links:say('If you enabled Funnel / HTTPS in the browser, rerun probe.')
        else:say('Funnel not ready. No live panel has been exposed.')
        return False
    # An isolated daemon must have only this one public HTTPS target.
    j=cli('funnel','status','--json',check=False)
    try:cfg=json.loads(j.stdout)
    except ValueError:raise RuntimeError('Cannot verify Funnel configuration')
    allowed=cfg.get('AllowFunnel',{});web=cfg.get('Web',{})
    target='http://127.0.0.1:'+str(PORT)
    if allowed.get(wc['domain']+':443') is not True or set(allowed)!={wc['domain']+':443'} or len(web)!=1 or target not in json.dumps(web):raise RuntimeError('Unexpected public Funnel configuration; refusing activation')
    return True
def public_request(domain,path):
    with tempfile.TemporaryDirectory(prefix='hp-funnel-http-') as d:
        out=Path(d)/'body'
        r=run('/usr/bin/curl','-q','--silent','--show-error','--socks5-hostname',VPN_SOCKS,'--noproxy','','--proto','=https','--connect-timeout','6','--max-time','10','--max-filesize','100000','--output',out,'--write-out','%{http_code}','https://'+domain+path,timeout=15,check=False)
        return (int(r.stdout.strip()) if r.returncode==0 and r.stdout.strip().isdigit() else 0,out.read_bytes() if out.exists() else b'')
def probe():
    if not ROOT.exists():raise RuntimeError('Run login first')
    trusted(ROOT,True);trusted(CONF,True)
    if WEB_CONF.exists() and read(WEB_CONF).get('mode')=='live':raise RuntimeError('Already live')
    if input('Type TEST to publish isolated harmless probe for 30 minutes: ').strip()!='TEST':return
    for name,data in bundle().items():write(ROOT/name,data,0o644)
    install_units(False,web=False);start_transport()
    status=ensure_login()
    domain=host(status);wc={'provider':'funnel','mode':'probe','domain':domain,'challenge':secrets.token_hex(5).upper(),'probe_path':'/check-'+secrets.token_urlsafe(24)}
    system('stop',WEB,check=False);cli('funnel','reset',check=False)
    jwrite(WEB_CONF,wc);install_units(False)
    try:
        system('start',WEB);local_check(wc)
        if not start_funnel(wc):system('stop',WEB,check=False);return
        passed=False
        for _ in range(6):
            status,body=public_request(domain,wc['probe_path'])
            if status==200 and wc['challenge'].encode() in body:passed=True;break
            time.sleep(3)
        if passed:say('PUBLIC HTTPS PROBE: OK; non-sensitive page only')
        else:say('HP public HTTPS check pending (DNS/certificate may take a moment); try from iPhone.')
        say('Open this exact test URL on iPhone with your usual VPN or mobile data:')
        say('https://'+domain+wc['probe_path'])
        say('Do not share the confirmation code in chat. If the test page loads, run enable.')
    except BaseException:stop_all();raise
def create_pairing(wc):
    code=secrets.token_urlsafe(24);wc['pairing_id']=secrets.token_hex(16);wc['pairing_hash']=hashlib.sha256(code.encode()).hexdigest();return code
def enable():
    trusted(ROOT,True);trusted(CONF,True)
    wc=read(WEB_CONF)
    if wc.get('mode')!='probe':raise RuntimeError('Expected successful probe first')
    if not hmac.compare_digest(getpass.getpass('Confirmation code from iPhone (hidden): ').strip().upper(),wc['challenge']):raise RuntimeError('Incorrect test code')
    if active(DAEMON) and host(get_status())!=wc['domain']:raise RuntimeError('Probe hostname changed; run probe again')
    if not active(DAEMON):say('Resuming saved confirmed probe after stopped/failed activation; fresh HTTPS authorization checks will run.')
    check_local()
    if input('Type ENABLE to authorize secured mobile access: ').strip()!='ENABLE':return
    pin=getpass.getpass('Choose six-digit PIN (hidden): ')
    if not re.fullmatch(r'[0-9]{6}',pin) or len(set(pin))<3 or pin in ('123456','654321','012345','123123','112233'):raise RuntimeError('Choose a less predictable PIN')
    if not hmac.compare_digest(pin,getpass.getpass('Repeat PIN (hidden): ')):raise RuntimeError('PINs differ')
    new={'provider':'funnel','mode':'live','domain':wc['domain'],'pin_salt':secrets.token_hex(16),'user_id':secrets.token_urlsafe(32)}
    new['pin_hash']=hashlib.scrypt(pin.encode(),salt=bytes.fromhex(new['pin_salt']),n=32768,r=8,p=1,dklen=32,maxmem=64*1024*1024).hex();del pin
    code=create_pairing(new);py=passkey_python()
    stop_all()
    try:
        jwrite(WEB_CONF,new);install_units(True,py)
        start_transport()
        st=ensure_login()
        if host(st)!=new['domain']:raise RuntimeError('Funnel hostname changed')
        system('start',WEB);local_check(new)
        if not start_funnel(new):raise RuntimeError('Funnel not ready')
        ok=False
        for _ in range(8):
            status,body=public_request(new['domain'],'/api/status')
            if status==401:ok=True;break
            if status==200:raise RuntimeError('Anonymous management API returned HTTP 200')
            time.sleep(3)
        if not ok:raise RuntimeError('Could not verify public unauthorized API response')
        system('enable',PROXY,DAEMON,WEB)
        say('SECURED MOBILE PWA READY: https://'+new['domain']+'/')
        say('Open the main URL in Safari, Share > Add to Home Screen > Open as Web App.')
        say('Open the installed icon FIRST, then enter the pairing code and PIN.')
        say('ONE-TIME DEVICE PAIRING CODE (private, do not paste in chat):',code)
        say('The code is consumed once. reset-device generates a replacement and revokes the old device/passkey.')
    except BaseException:
        stop_all(disable=True);jwrite(WEB_CONF,wc);install_units(False);say('Live activation failed; both services stopped, probe restored.');raise
def resume_live():
    check_local()
    wc=read(WEB_CONF)
    if wc.get('mode')!='live' or active(DAEMON):raise RuntimeError('Expected stopped live configuration')
    if input('Type ENABLE to restore public HTTPS access: ').strip()!='ENABLE':return
    try:
        start_transport()
        if host(ensure_login())!=wc['domain']:raise RuntimeError('Funnel hostname changed')
        system('start',WEB);local_check(wc)
        if not start_funnel(wc):raise RuntimeError('Funnel not ready')
        for _ in range(8):
            code,_body=public_request(wc['domain'],'/api/status')
            if code==401:break
            if code==200:raise RuntimeError('Unexpected public API response')
            time.sleep(3)
        else:raise RuntimeError('Could not confirm public API returned 401')
        system('enable',PROXY,DAEMON,WEB)
        say('Funnel restored; existing pairing retained.')
    except BaseException:
        stop_all(disable=True);raise

def reset_device():
    wc=read(WEB_CONF)
    if wc.get('mode')!='live':raise RuntimeError('No live mobile app')
    if input('Type RESET to revoke old mobile device and passkey: ').strip()!='RESET':return
    code=create_pairing(wc);wc['user_id']=secrets.token_urlsafe(32)
    system('stop',WEB);jwrite(WEB_CONF,wc);system('start',WEB);local_check(wc)
    say('NEW ONE-TIME PAIRING CODE (private):',code)
def public_diagnostic(domain,path,proxy=True):
    with tempfile.TemporaryDirectory(prefix='hp-funnel-tls-') as d:
        out=Path(d)/'body'
        args=['/usr/bin/curl','-q','--silent','--show-error','--proto','=https','--connect-timeout','7','--max-time','12','--max-filesize','100000','--output',str(out),'--write-out','%{http_code} %{ssl_verify_result}']
        args+=['--socks5-hostname',VPN_SOCKS,'--noproxy',''] if proxy else ['--noproxy','*']
        r=run(*args,'https://'+domain+path,timeout=17,check=False)
        fields=r.stdout.strip().split()
        code=fields[0] if fields and fields[0].isdigit() else '000'
        verify=fields[1] if len(fields)>1 and fields[1].isdigit() else '?'
        low=r.stderr.lower()
        reason=next((label for terms,label in [(('unexpected eof','connection closed','connection reset'),'TLS/connection closed by peer'),(('certificate problem','certificate has expired','certificate verify','self-signed'),'certificate validation failed'),(('ssl connect error','ssl connection','handshake'),'TLS handshake failed'),(('could not resolve','name resolution'),'DNS failure'),(('timed out','timeout'),'timeout'),(('socks','proxy'),'proxy transport error')] if any(x in low for x in terms)), 'transfer failed' if r.returncode else 'OK')
        say('PUBLIC',('VPN' if proxy else 'DIRECT'),': HTTP',code,'curl',r.returncode,'TLS verify',verify,reason)
        return (int(code),out.read_bytes() if out.exists() else b'')
def detailed_logs():
    r=run('/usr/bin/journalctl','-u',DAEMON,'-n','160','--no-pager','-o','cat',timeout=7,check=False)
    lines=r.stdout.lower().splitlines()
    rules=[
      ('Funnel ingress permission denied',lambda l:'ingress' in l and ('denied' in l or 'no ingress cap' in l)),
      ('Funnel ingress request reached HP',lambda l:'ingress' in l and ('peerapi' in l or 'funnel' in l) and 'denied' not in l),
      ('Certificate/ACME error',lambda l:('cert' in l or 'acme' in l) and any(x in l for x in ('error','fail','timeout','denied'))),
      ('Certificate obtained/cached',lambda l:('cert' in l or 'acme' in l) and any(x in l for x in ('obtained','cached','issued','renewed','success'))),
      ('DERP relay error',lambda l:'derp' in l and any(x in l for x in ('error','fail','timeout','reset','refused'))),
      ('DERP relay connected',lambda l:'derp' in l and any(x in l for x in ('connected','connection established','now connected'))),
      ('Control plane error',lambda l:'control:' in l and any(x in l for x in ('error','fail','timeout','denied'))),
      ('State reached Running',lambda l:'state' in l and '-> running' in l),
    ]
    for label,match in rules:
        count=sum(1 for l in lines if match(l))
        if count:say('Recent daemon log:',label,'('+str(count)+')')
def safe_cert_error(text,domain):
    # Cert CLI does not return a private key in text; still remove all credentials, URLs and identifiers.
    text=' '.join(text.replace(domain,'[hostname]').split())
    text=re.sub(r'https?://[^\s<>"\x27]+','[URL]',text)
    text=re.sub(r'(?:tskey-[A-Za-z0-9_-]+|(?:nodekey|mkey|machinekey|disco|authkey|token):[^\s,;]+)','[REDACTED]',text,flags=re.I)
    text=re.sub(r'[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}','[email]',text)
    text=re.sub(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b','[IP]',text)
    text=re.sub(r'(?<![A-Za-z0-9])(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9:]+','[IP]',text)
    text=re.sub(r'[A-Za-z0-9_+=/-]{28,}','[REDACTED]',text)
    text=re.sub(r'/tmp/hp-funnel-cert-[^\s:]+','[temporary file]',text)
    return text[:420]
def acme_connectivity():
    target='https://acme-v02.api.letsencrypt.org/directory'
    for name,extra in [
        ('Tailscale HTTP adapter',['--proxy','http://127.0.0.1:19490','--noproxy','']),
        ('Xray SOCKS',['--socks5-hostname',VPN_SOCKS,'--noproxy','']),
        ('direct',['--noproxy','*'])]:
        r=run('/usr/bin/curl','-q','--silent','--show-error','--proto','=https','--connect-timeout','6','--max-time','10','--output','/dev/null','--write-out','%{http_code}',*extra,target,timeout=15,check=False)
        say("Let's Encrypt via",name,': HTTP',r.stdout.strip() if r.stdout.strip().isdigit() else '000','curl',r.returncode)
def diagnose():
    if not WEB_CONF.exists():raise RuntimeError('No probe configuration; run probe')
    wc=read(WEB_CONF)
    if wc.get('mode')!='probe':raise RuntimeError('Only test-mode TLS diagnostic is supported')
    if not active(DAEMON) or not active(WEB):raise RuntimeError('Probe expired or stopped; rerun probe')
    st=get_status();say('TAILNET:',st.get('BackendState','Unknown'),'SELF ONLINE:',st.get('Self',{}).get('Online','Unknown'))
    caps=str(st.get('Self',{}).get('CapMap',{}))+str(st.get('Self',{}).get('Capabilities',[]))
    say('Funnel capability:', 'funnel' in caps.lower())
    fs=cli('funnel','status','--json',check=False,timeout=10)
    try:
        cfg=json.loads(fs.stdout);say('Funnel enabled:',cfg.get('AllowFunnel',{}).get(wc['domain']+':443') is True,'Backend:',('http://127.0.0.1:'+str(PORT)) in json.dumps(cfg.get('Web',{})))
    except ValueError:say('Funnel status unavailable')
    a,b=local_request(wc,wc['probe_path']);say('Local probe:',a,'challenge OK:',wc['challenge'].encode() in b)
    try:
        r=run('/usr/bin/getent','ahostsv4',wc['domain'],timeout=8,check=False)
        addresses=set()
        for l in r.stdout.splitlines():
            try:addresses.add(ipaddress.ip_address(l.split()[0]))
            except (ValueError,IndexError):pass
        say('Public DNS IPv4 records:',len(addresses),'global:',sum(x.is_global for x in addresses))
    except subprocess.TimeoutExpired:say('Public DNS lookup timed out')
    acme_connectivity()
    # Ask the official daemon for its TLS certificate once. Files are root-only and discarded.
    with tempfile.TemporaryDirectory(prefix='hp-funnel-cert-') as d:
        cert=Path(d)/'cert.pem';key=Path(d)/'key.pem'
        say('Checking HTTPS certificate with Tailscale...')
        try:
            r=cli('cert','--cert-file='+str(cert),'--key-file='+str(key),wc['domain'],timeout=110,check=False)
            if r.returncode==0 and cert.exists():
                c=ssl._ssl._test_decode_cert(str(cert))
                valid=any(typ=='DNS' and val==wc['domain'] for typ,val in c.get('subjectAltName',[])) and ssl.cert_time_to_seconds(c['notAfter'])>time.time()
                say('Certificate issued:',True,'hostname and expiry valid:',valid)
            else:
                low=(r.stdout+r.stderr).lower()
                tags=[name for name in ('timeout','rate limit','permission denied','not allowed','certificate','acme','dns','connection','proxy','derp') if name in low]
                say('Certificate check failed; CLI exit',r.returncode,'categories:',', '.join(tags) or 'unspecified')
                say('Certificate CLI error:',safe_cert_error(r.stderr or r.stdout,wc['domain']) or 'no message')
        except (OSError,ValueError,subprocess.TimeoutExpired):say('Certificate check timed out or failed')
    chk=False
    for _ in range(3):
        code,b=public_diagnostic(wc['domain'],wc['probe_path'],True)
        if code==200 and wc['challenge'].encode() in b:chk=True;break
        time.sleep(3)
    if not chk:public_diagnostic(wc['domain'],wc['probe_path'],False)
    detailed_logs()
    if chk:say('HTTPS TEST NOW WORKS. Open your original test URL on iPhone.')
    else:say('HTTPS still unavailable; no management panel has been exposed.')
def repair_cert():
    wc=read(WEB_CONF)
    if wc.get('mode')!='probe':raise RuntimeError('Certificate repair is available only for the isolated probe')
    trusted(ROOT,True);trusted(CONF,True)
    say('Repairing Tailscale certificate storage; existing node identity, probe URL and challenge retained.')
    try:
        system('stop',WEB,check=False)
        install_units(False)
        start_transport()
        st=ensure_login()
        if host(st)!=wc['domain']:raise RuntimeError('Unexpected hostname change; run fresh probe')
        system('start',WEB);local_check(wc)
        if not start_funnel(wc):raise RuntimeError('Funnel not ready after repair')
        diagnose()
        say('Original test URL:', 'https://'+wc['domain']+wc['probe_path'])
    except BaseException:
        stop_all();raise
def update_mobile():
    wc=read(WEB_CONF)
    if wc.get('mode')!='live':raise RuntimeError('Mobile app must be live before update')
    trusted(ROOT,True);trusted(CONF,True);check_local()
    if not active(DAEMON) or not active(PROXY):raise RuntimeError('Funnel transport not active')
    assets=('mobile.html','mobile.css','mobile.js')
    data=bundle()
    old={}
    for name in assets:
        trusted(ROOT/name);old[name]=(ROOT/name).read_bytes()
    say('Mobile UI update only. Existing device pairing, PIN, Face ID and Tailscale identity are preserved.')
    if input('Type UPDATE to authorize: ').strip()!='UPDATE':return
    backup=Path(tempfile.mkdtemp(prefix='hp-funnel-mobile-ui-',dir='/var/backups'))
    for n,b in old.items():write(backup/n,b,0o600)
    system('stop',WEB)
    try:
        for n in assets:write(ROOT/n,data[n],0o644)
        system('start',WEB);local_check(wc)
        for _ in range(4):
            code,_=public_request(wc['domain'],'/api/status')
            if code==401:break
            if code==200:raise RuntimeError('Unexpected anonymous API result')
            time.sleep(2)
        else:raise RuntimeError('Public unauthorized check not verified')
        say('MOBILE UI UPDATED: VPN groups and quality metrics. Pairing and Face ID unchanged.')
        say('Previous UI backup:',backup)
    except BaseException:
        system('stop',WEB,check=False)
        for n,b in old.items():write(ROOT/n,b,0o644)
        system('start',WEB);local_check(wc)
        say('UI rollback: previous mobile UI restored.');raise
def status():
    for u in (PROXY,DAEMON,WEB):say(u,system('is-active',u,check=False).stdout.strip(),system('is-enabled',u,check=False).stdout.strip())
    if active(DAEMON):
        st=get_status();say('Tailnet:',st.get('BackendState','Unknown'))
        say('Self online:',st.get('Self',{}).get('Online','Unknown'),'Auth URL pending:',bool(st.get('AuthURL')))
        if st.get('BackendState')!='Running':diagnostics()
    if WEB_CONF.exists():
        wc=read(WEB_CONF);say('Mode:',wc['mode'],'HTTPS name:',wc['domain'])
def main():
    os.umask(0o077)
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME':raise RuntimeError('Run as root on HP only')
    actions={'resume':resume_live,'login':login,'probe':probe,'enable':enable,'reset-device':reset_device,'status':status,'diagnose':diagnose,'repair-cert':repair_cert,'update-mobile':update_mobile,'stop':lambda:(stop_all(True),say('Funnel stopped; gateway unchanged.'))}
    if len(sys.argv)!=2 or sys.argv[1] not in actions:raise RuntimeError('Use login / probe / enable / reset-device / status / diagnose / repair-cert / update-mobile / stop')
    actions[sys.argv[1]]()
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:say('FUNNEL ERROR:',str(e) if isinstance(e,RuntimeError) else error_detail(e));sys.exit(1)
