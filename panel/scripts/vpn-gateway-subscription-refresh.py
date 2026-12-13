#!/usr/bin/env python3
"""Refresh the existing HP VPN node catalogue every 3 hours without touching Xray."""
import base64
import binascii
import datetime
import fcntl
import getpass
import json
import os
from pathlib import Path
import pwd
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

ROOT=Path('/etc/hp-vpn-subscription')
SECRET=ROOT/'url'
BIN=Path('/usr/local/lib/hp-vpn-subscription-refresh.py')
DIR=Path('/var/lib/hp-vpn-nodes')
NODES=DIR/'nodes.txt'
PREVIOUS=DIR/'nodes.previous.txt'
STATUS=DIR/'refresh-status.json'
SERVICE='hp-vpn-subscription-refresh.service'
TIMER='hp-vpn-subscription-refresh.timer'
UNIT_DIR=Path('/etc/systemd/system')
SERVICE_PATH=UNIT_DIR/SERVICE
TIMER_PATH=UNIT_DIR/TIMER
LIMIT=10_000_000
SCHEMES={'vless','hysteria2','hy2','vmess','trojan','ss','hysteria','socks','socks5'}
UNIT=f'''[Unit]
Description=Refresh private VPN subscription node catalogue (no connection changes)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=hp-vpn-feed
LoadCredential=subscription.url:{SECRET}
ExecStart=/usr/bin/python3 {BIN} worker
TimeoutStartSec=95s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={DIR}
PrivateTmp=yes
'''
CLOCK=f'''[Unit]
Description=Refresh VPN subscription every three hours

[Timer]
OnCalendar=*-*-* 00,03,06,09,12,15,18,21:00:00
Persistent=true
AccuracySec=1min
Unit={SERVICE}

[Install]
WantedBy=timers.target
'''


def say(*x):print(*x,flush=True)


def run(*a,check=True,timeout=110):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if check and p.returncode:raise RuntimeError(f'{Path(a[0]).name} returned {p.returncode}')
    return p


def valid_url(value):
    if not isinstance(value,str) or len(value)>4096 or any(ord(c)<33 or ord(c)>126 for c in value):raise RuntimeError('Expected one HTTPS subscription URL')
    try:u=urllib.parse.urlsplit(value);_=u.port
    except ValueError:raise RuntimeError('Invalid subscription URL') from None
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment:raise RuntimeError('Only the original HTTPS subscription URL is supported (not happ://crypto)')
    return value


class SecureRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        valid_url(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(url):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),SecureRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req=urllib.request.Request(valid_url(url),headers={'User-Agent':'HP VPN subscription catalogue refresh/1.0','Accept':'text/plain, */*'})
    try:
        with opener.open(req,timeout=25) as response:
            valid_url(response.geturl())
            if response.status!=200:raise RuntimeError('Subscription HTTP status '+str(response.status))
            val=response.headers.get('profile-update-interval','').strip()
            interval=int(val) if re.fullmatch(r'[0-9]{1,3}',val) else None
            data=response.read(LIMIT+1)
            if not data or len(data)>LIMIT:raise RuntimeError('Subscription response empty/too large')
            return data,interval
    except urllib.error.HTTPError as e:raise RuntimeError('Subscription HTTP error '+str(e.code)) from None
    except (OSError,urllib.error.URLError,ValueError):raise RuntimeError('Subscription HTTPS fetch failed; existing node list retained') from None


def parse_lines(text):
    nodes=[];bad=0
    for raw in text.splitlines():
        line=raw.strip()
        if not line or line.startswith('#') or re.match(r'^(profile-update-interval|profile-title|subscription-userinfo)\s*:',line,re.I):continue
        scheme=line.partition('://')[0].lower()
        if scheme not in SCHEMES or len(line)>12000 or any(ord(c)<32 for c in line):bad+=1;continue
        try:
            u=urllib.parse.urlsplit(line)
            if scheme in ('vless','hysteria2','hy2','trojan','hysteria'):
                _=u.port  # Validate explicit port; some links use default 443.
                if not u.hostname or '@' not in u.netloc:raise ValueError('malformed URI')
            elif len(line.partition('://')[2])<8:raise ValueError('malformed URI')
        except ValueError:bad+=1;continue
        nodes.append(line)
    # Reject partial/HTML/error pages; dedup exactly, preserve provider ordering.
    if bad or not nodes:return []
    return list(dict.fromkeys(nodes))


def decode(data):
    if not data or len(data)>LIMIT:raise RuntimeError('Subscription size invalid')
    try:text=data.decode('utf-8-sig').strip()
    except UnicodeError:raise RuntimeError('Subscription format unsupported') from None
    nodes=parse_lines(text)
    if nodes:return nodes
    try:
        b=re.sub(r'\s+','',text).encode('ascii');b+=b'='*((-len(b))%4)
        parsed=base64.b64decode(b,altchars=b'-_',validate=True).decode('utf-8-sig')
    except (UnicodeError,binascii.Error,ValueError):raise RuntimeError('No valid plain/Base64 subscription URI list') from None
    nodes=parse_lines(parsed)
    if not nodes:raise RuntimeError('No valid subscription URI list')
    return nodes


def safe_dir():
    uid=pwd.getpwnam('hp-vpn-feed').pw_uid
    if DIR.is_symlink() or not DIR.is_dir() or DIR.stat().st_uid!=uid or DIR.stat().st_mode&0o077:
        raise RuntimeError('Private original node directory unavailable')
    if NODES.is_symlink() or not NODES.is_file() or NODES.stat().st_uid!=uid or NODES.stat().st_mode&0o077 or NODES.stat().st_size>LIMIT:
        raise RuntimeError('Unexpected original node list permissions')


def atomic(p,data):
    if p.is_symlink():raise RuntimeError('Refusing symlink destination')
    fd,name=tempfile.mkstemp(prefix='.refresh-',dir=p.parent);tmp=Path(name)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        tmp.chmod(0o600);tmp.replace(p)
    finally:tmp.unlink(missing_ok=True)


def now():return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')


def worker():
    if os.geteuid()!=pwd.getpwnam('hp-vpn-feed').pw_uid:raise RuntimeError('Refresh must run as hp-vpn-feed, not root')
    safe_dir(); cred=os.environ.get('CREDENTIALS_DIRECTORY')
    if not cred:raise RuntimeError('systemd subscription credential unavailable')
    url=valid_url((Path(cred)/'subscription.url').read_text().strip())
    with (DIR/'refresh.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        before=NODES.read_bytes();old=decode(before)
        try:
            raw,interval=fetch(url);nodes=decode(raw)
            if len(nodes)<max(1,(len(old)+1)//2):raise RuntimeError('New list unexpectedly small; previous list retained')
            data=('\n'.join(nodes)+'\n').encode()
            if NODES.read_bytes()!=before:raise RuntimeError('Node list changed concurrently; retry later')
            if data!=before:atomic(PREVIOUS,before);atomic(NODES,data)
            state={'time_utc':now(),'result':'ok','old_count':len(old),'new_count':len(nodes),'changed':data!=before,'provider_interval_hours':interval}
            atomic(STATUS,(json.dumps(state)+'\n').encode())
            say('SUBSCRIPTION REFRESH: OK; nodes',len(old),'->',len(nodes),'changed=',data!=before)
            if interval is not None:say('PROVIDER UPDATE INTERVAL HOURS:',interval)
            say('Xray node and network settings unchanged')
        except (RuntimeError,OSError) as e:
            # Never relay arbitrary library error text; it may contain the URL.
            msg=str(e) if isinstance(e,RuntimeError) else 'Subscription refresh failed; existing list retained'
            atomic(STATUS,(json.dumps({'time_utc':now(),'result':'failed','reason':msg})+'\n').encode())
            raise RuntimeError(msg) from None


def root_only():
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME':raise RuntimeError('Use sudo on GW_HOSTNAME')


def trusted(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_uid!=0 or p.stat().st_mode&0o022:raise RuntimeError('Unexpected installed subscription file')


def status():
    say('TIMER:',run('systemctl','is-active',TIMER,check=False).stdout.strip(),'AUTOSTART:',run('systemctl','is-enabled',TIMER,check=False).stdout.strip())
    if STATUS.is_file() and not STATUS.is_symlink():
        info=json.loads(STATUS.read_text())
        for k in ('time_utc','result','old_count','new_count','changed','provider_interval_hours','reason'):
            if k in info:say(k,info[k])
    say(run('systemctl','list-timers','--all',TIMER,'--no-pager',check=False).stdout.strip())
    say('Current Xray node is never restarted or switched by this job.')


def install():
    root_only();safe_dir()
    if any(os.path.lexists(p) for p in (ROOT,BIN,SERVICE_PATH,TIMER_PATH)):
        raise RuntimeError('Subscription timer already installed or pending; use status/refresh/disable')
    say('Refresh only your saved subscription list every 3 hours. No Xray restart or node switch.')
    say('Paste the original HTTPS subscription URL. It will not be displayed or included in command history.')
    if input('Type ENABLE to authorize: ').strip()!='ENABLE':return
    if not sys.stdin.isatty():raise RuntimeError('Interactive terminal required for hidden subscription URL input')
    url=valid_url(getpass.getpass('Subscription HTTPS URL (hidden): ').strip())
    created=[]
    try:
        ROOT.mkdir(mode=0o700);created.append(ROOT)
        for p,data,mode in ((SECRET,(url+'\n').encode(),0o600),(BIN,Path(__file__).read_bytes(),0o755),(SERVICE_PATH,UNIT.encode(),0o644),(TIMER_PATH,CLOCK.encode(),0o644)):
            with p.open('xb') as f:created.append(p);f.write(data);f.flush();os.fsync(f.fileno())
            p.chmod(mode)
        run('systemd-analyze','verify',SERVICE_PATH,TIMER_PATH)
        run('systemctl','daemon-reload')
        result=run('systemctl','start',SERVICE,check=False)
        if result.returncode:
            # Worker wrote a sanitized status; do not print journal/URL.
            if STATUS.is_file():
                try:
                    sr=json.loads(STATUS.read_text());say('FIRST REFRESH:',sr.get('result'),sr.get('reason',''))
                except Exception:pass
            raise RuntimeError('First subscription refresh failed; timer not enabled')
        run('systemctl','enable','--now',TIMER)
        say('SUBSCRIPTION AUTO-UPDATE: OK; 3 HOURS');status()
    except BaseException:
        run('systemctl','disable','--now',TIMER,check=False);run('systemctl','stop',SERVICE,check=False)
        for p in reversed(created):
            if p.is_dir():p.rmdir()
            else:p.unlink(missing_ok=True)
        run('systemctl','daemon-reload',check=False)
        raise


if __name__=='__main__':
    os.umask(0o077)
    try:
        a=sys.argv[1:]
        if a==['worker']:worker()
        else:
            root_only()
            if not a:install()
            elif a==['status']:status()
            elif a==['refresh']:run('systemctl','start',SERVICE);status()
            elif a==['disable']:run('systemctl','disable','--now',TIMER);status()
            elif a==['enable']:
                for p in (SECRET,BIN,SERVICE_PATH,TIMER_PATH):trusted(p)
                run('systemctl','enable','--now',TIMER);status()
            else:raise RuntimeError('Use install/status/refresh/disable/enable')
    except (Exception,KeyboardInterrupt) as e:
        # Avoid displaying URL from unexpected exceptions.
        say('SUBSCRIPTION ERROR:',str(e) if isinstance(e,RuntimeError) else type(e).__name__);sys.exit(1)
