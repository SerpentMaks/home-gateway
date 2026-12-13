#!/usr/bin/env python3
"""Install local HP Gateway web panel; never changes existing gateway settings."""
import base64,grp,hashlib,http.client,io,json,os,pathlib,pwd,secrets,socket,stat,subprocess,sys,time,zipfile,tempfile
from pathlib import Path
BUNDLE = None
ROOT=Path('/opt/hp-vpn-panel');CONF=Path('/etc/hp-vpn-panel');SECRET=CONF/'secret.json';UNIT_DIR=Path('/etc/systemd/system');CONTROL='hp-vpn-panel-control.service';WEB='hp-vpn-panel.service';PORT=8765
CONTROL_UNIT='''[Unit]
Description=HP Gateway allowlisted local administration controller
After=network.target
[Service]
Type=simple
User=root
Group=hp-vpn-panel
ExecStart=/usr/bin/python3 -B /opt/hp-vpn-panel/controller.py
Environment=PYTHONDONTWRITEBYTECODE=1
RuntimeDirectory=hp-vpn-panel-control
RuntimeDirectoryMode=0750
StateDirectory=hp-vpn-panel
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
Restart=on-failure
RestartSec=3s
[Install]
WantedBy=multi-user.target
'''
WEB_UNIT='''[Unit]
Description=HP Gateway loopback-only web panel
Requires=hp-vpn-panel-control.service
After=hp-vpn-panel-control.service
[Service]
Type=simple
User=hp-vpn-panel
Group=hp-vpn-panel
LoadCredential=panel-secret:/etc/hp-vpn-panel/secret.json
StateDirectory=hp-vpn-panel-web
StateDirectoryMode=0700
ExecStart=/usr/bin/python3 -B /opt/hp-vpn-panel/web.py
Environment=PYTHONDONTWRITEBYTECODE=1
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Restart=on-failure
RestartSec=3s
[Install]
WantedBy=multi-user.target
'''

def say(*a):print(*a,flush=True)
def run(*a,check=True,timeout=40):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if p.returncode and check:raise RuntimeError(str(a[0])+' failed: '+p.stderr.strip()[:300])
    return p

def root_only():
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME':raise RuntimeError('Run as root on HP')

def write_new(p,b,mode):
    with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    p.chmod(mode)

def create_secret():
    token=secrets.token_urlsafe(24);data=(json.dumps({'sha256':hashlib.sha256(token.encode()).hexdigest()})+'\n').encode()
    if SECRET.exists():
        if SECRET.is_symlink() or SECRET.stat().st_uid!=0:raise RuntimeError('Unsafe panel secret')
        tmp=CONF/('.new-secret-'+secrets.token_hex(6));write_new(tmp,data,0o600);tmp.replace(SECRET)
    else:write_new(SECRET,data,0o600)
    return token

def web_probe(version=2):
    c=http.client.HTTPConnection('127.0.0.1',PORT,timeout=3)
    try:
        c.request('GET','/health');r=c.getresponse();data=json.loads(r.read());return r.status==200 and data.get('app')=='hp-vpn-panel' and (version is None or data.get('version')==version)
    finally:c.close()

def unauthorized_probe():
    c=http.client.HTTPConnection('127.0.0.1',PORT,timeout=3)
    try:
        c.request('GET','/api/status');r=c.getresponse();r.read();return r.status==401
    finally:c.close()

def rpc_op(op):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(12);s.connect('/run/hp-vpn-panel-control/control.sock');s.sendall(json.dumps({'op':op}).encode()+b'\n');data=s.makefile('rb').readline(1024*1024)
    x=json.loads(data)
    if not x.get('ok'):raise RuntimeError('Gateway inventory failed: '+str(x.get('error'))[:160])
    return x['data']

def rpc_status():return rpc_op('status')

def bundle():
    archive=zipfile.ZipFile(io.BytesIO(base64.b64decode(BUNDLE,validate=True)))
    allowed={'controller.py','web.py','domain_editor.py','telemetry.py','schedules.py','static/index.html','static/style.css','static/app.js','scripts/vpn-gateway-switch-node.py','scripts/vpn-pilot-select.py','scripts/vpn-gateway-adblock.py','scripts/vpn-gateway-subscription-refresh.py','scripts/vpn-gateway-zapret2-permanent.py'}
    if set(archive.namelist())!=allowed or sum(i.file_size for i in archive.infolist())>2_000_000:raise RuntimeError('Unexpected bundle contents')
    data={n:archive.read(n) for n in allowed}
    for n,b in data.items():
        if n.endswith('.py'):compile(b,n,'exec')
    return data

def status():
    for u in (CONTROL,WEB):say(u,run('systemctl','is-active',u,check=False).stdout.strip(),run('systemctl','is-enabled',u,check=False).stdout.strip())
    say('Local access only: 127.0.0.1:8765 via SSH tunnel')

def trusted(p,directory=False):
    if p.is_symlink() or (not p.is_dir() if directory else not p.is_file()) or p.stat().st_uid!=0 or p.stat().st_mode&0o022:raise RuntimeError('Unsafe existing panel path: '+str(p))

def atomic_unit(p,data):
    tmp=p.with_name('.'+p.name+'-'+secrets.token_hex(6));write_new(tmp,data,0o644);tmp.replace(p)

def wait_ready(version=2):
    for _ in range(50):
        try:
            if web_probe(version) and unauthorized_probe():
                state=rpc_status()
                if version==2:rpc_op('telemetry');rpc_op('history')
                return state
        except (OSError,ValueError,RuntimeError,http.client.HTTPException):pass
        time.sleep(.2)
    raise RuntimeError('Panel readiness/authentication test failed')

def update(apply_service_domains=False):
    root_only();trusted(ROOT,True);trusted(CONF,True);trusted(SECRET)
    units={UNIT_DIR/CONTROL:CONTROL_UNIT,UNIT_DIR/WEB:WEB_UNIT}
    for p in units:trusted(p)
    for u in (CONTROL,WEB):
        if run('systemctl','is-active','--quiet',u,check=False).returncode:raise RuntimeError('Enable existing panel before updating')
    job=rpc_op('job')
    if job and job.get('state')=='running':raise RuntimeError('Wait for the current panel operation to finish')
    data=bundle();old_units={p:p.read_bytes() for p in units};old_secret=SECRET.read_bytes()
    if apply_service_domains:
        say('Update service folders and reconcile their domains on the existing VPN.')
        say('YouTube and Discord retain their existing Direct/Zapret2 routes.')
        say('Missing routes cause one brief Xray/DNS restart. Existing domains and VPN node are retained.')
    else:
        say('Update panel only; existing login code, VPN, DNS, routing, Zapret and filters are unchanged.')
    if input('Type UPDATE to authorize: ').strip()!='UPDATE':return
    stage=Path(tempfile.mkdtemp(prefix='hp-vpn-panel-stage-',dir='/opt'));stage.chmod(0o755)
    for n in ('static','scripts'):(stage/n).mkdir(mode=0o755);(stage/n).chmod(0o755)
    for n,b in data.items():write_new(stage/n,b,0o644)
    with tempfile.TemporaryDirectory(prefix='hp-panel-unit-check-',dir='/run') as t:
        d=Path(t)
        for p,txt in units.items():(d/p.name).write_text(txt)
        run('systemd-analyze','verify',d/CONTROL,d/WEB)
    token=secrets.token_hex(6);backup=ROOT.with_name(ROOT.name+'.backup-'+token);failed=ROOT.with_name(ROOT.name+'.failed-'+token)
    b=Path(tempfile.mkdtemp(prefix='hp-panel-upgrade-',dir='/var/backups'))
    for p,v in old_units.items():(b/p.name).write_bytes(v)
    swapped=False
    run('systemctl','stop',WEB)
    try:
        job=rpc_op('job')
        if job and job.get('state')=='running':raise RuntimeError('Another operation started; retry update')
    except BaseException:
        run('systemctl','start',WEB);raise
    try:
        run('systemctl','stop',CONTROL)
        ROOT.rename(backup)
        try:stage.rename(ROOT);swapped=True
        except BaseException:backup.rename(ROOT);raise
        for p,txt in units.items():atomic_unit(p,txt.encode())
        run('systemctl','daemon-reload');run('systemctl','start',CONTROL);run('systemctl','start',WEB)
        state=wait_ready(2)
        if SECRET.read_bytes()!=old_secret:raise RuntimeError('Login secret unexpectedly changed')
        say('HP GATEWAY PANEL V2: READY; authorized clients',state['clientCount']);say('Previous panel backed up:',backup,'units:',b);say('Existing access code retained. Reopen the browser panel.');status()
    except BaseException:
        say('PANEL UPDATE FAILED; restoring previous panel only')
        for u in (WEB,CONTROL):run('systemctl','stop',u,check=False)
        if swapped:
            ROOT.rename(failed);backup.rename(ROOT)
        for p,data in old_units.items():atomic_unit(p,data)
        run('systemctl','daemon-reload');run('systemctl','start',CONTROL);run('systemctl','start',WEB);wait_ready(None);say('PANEL ROLLBACK: OK');raise
    if apply_service_domains:
        sync_domains()


def sync_domains():
    editor=ROOT/'domain_editor.py';trusted(editor)
    result=run('/usr/bin/python3',editor,'sync',check=False,timeout=420)
    say(result.stdout.strip())
    if result.returncode:
        raise RuntimeError('Domain reconciliation failed; inspect the preceding check result')

def install():
    root_only();pwd.getpwnam('hp-vpn-feed')
    for u in ('hp-vpn-central.service','hp-vpn-core.service','hp-vpn-central-dns.service'):
        if run('systemctl','is-active','--quiet',u,check=False).returncode:raise RuntimeError('Gateway not ready: '+u)
    for p in (Path('/usr/local/lib/hp-zapret2-managed.py'),Path('/etc/hp-vpn-adblock/metadata.json'),Path('/etc/hp-vpn-policy/policy.json'),Path('/var/lib/hp-vpn-nodes/nodes.txt')):
        if not p.is_file():raise RuntimeError('Expected gateway component missing: '+p.name)
    if any(os.path.lexists(p) for p in (ROOT,CONF,UNIT_DIR/CONTROL,UNIT_DIR/WEB)):
        raise RuntimeError('Panel already installed or incomplete; use update/status/reset-code/disable/enable')
    for getter in (pwd.getpwnam,grp.getgrnam):
        try:getter('hp-vpn-panel')
        except KeyError:pass
        else:raise RuntimeError('Reserved panel user/group already exists')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:sock.bind(('127.0.0.1',PORT))
    data=bundle()
    say('Install local PC administration panel. Loopback only, password protected via SSH; no network/gateway configuration changes.')
    if input('Type INSTALL to authorize: ').strip()!='INSTALL':return
    created=[];dirs=[];user_created=False
    try:
        run('/usr/sbin/useradd','--system','--user-group','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin','hp-vpn-panel');user_created=True
        for p,mode in ((ROOT,0o755),(ROOT/'static',0o755),(ROOT/'scripts',0o755),(CONF,0o700)):
            p.mkdir(mode=mode);p.chmod(mode);dirs.append(p)
        for n,b in sorted(data.items()):
            p=ROOT/n;write_new(p,b,0o644);created.append(p)
        token=create_secret();created.append(SECRET)
        for u,txt in ((CONTROL,CONTROL_UNIT),(WEB,WEB_UNIT)):
            p=UNIT_DIR/u;write_new(p,txt.encode(),0o644);created.append(p)
        run('systemd-analyze','verify',UNIT_DIR/CONTROL,UNIT_DIR/WEB);run('systemctl','daemon-reload');run('systemctl','enable','--now',CONTROL)
        for _ in range(30):
            if Path('/run/hp-vpn-panel-control/control.sock').is_socket():break
            time.sleep(.2)
        state=rpc_status();say('GATEWAY INVENTORY: OK; authorized clients',state['clientCount'])
        run('systemctl','enable','--now',WEB)
        for _ in range(30):
            try:
                if web_probe() and unauthorized_probe():break
            except (OSError,ValueError,http.client.HTTPException):pass
            time.sleep(.2)
        else:raise RuntimeError('Local web/authentication check failed')
        say('HP GATEWAY PANEL: READY');status();write_new(CONF/'first-code', (token+'\n').encode(), 0o600);created.append(CONF/'first-code');say('Access code stored in /etc/hp-vpn-panel/first-code for private retrieval.')
        say('Use tools/panel.py via SSH.')
    except BaseException:
        for u in (WEB,CONTROL):run('systemctl','disable','--now',u,check=False)
        for p in reversed(created):p.unlink(missing_ok=True)
        for p in reversed(dirs):
            try:p.rmdir()
            except OSError:pass
        if user_created:
            run('/usr/sbin/userdel','hp-vpn-panel',check=False)
            try:grp.getgrnam('hp-vpn-panel')
            except KeyError:pass
            else:run('/usr/sbin/groupdel','hp-vpn-panel',check=False)
        run('systemctl','daemon-reload',check=False);raise

def main():
    root_only();a=sys.argv[1:]
    if not a:install()
    elif a==['update']:update()
    elif a==['update-domains']:update(apply_service_domains=True)
    elif a==['sync-domains']:sync_domains()
    elif a==['status']:status()
    elif a==['reset-code']:
        token=create_secret();(CONF/'first-code').unlink(missing_ok=True);run('systemctl','restart',WEB);say('NEW PANEL ACCESS CODE (save privately):',token)
    elif a==['disable']:
        run('systemctl','disable','--now',WEB);run('systemctl','disable','--now',CONTROL);say('Panel stopped; gateway unchanged')
    elif a==['enable']:
        run('systemctl','enable','--now',CONTROL,WEB);status()
    else:raise RuntimeError('Use install/update/update-domains/sync-domains/status/reset-code/disable/enable')
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except (Exception,KeyboardInterrupt) as e:say('PANEL ERROR:',str(e) if isinstance(e,RuntimeError) else type(e).__name__);sys.exit(1)
