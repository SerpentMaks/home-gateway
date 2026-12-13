#!/usr/bin/env python3
"""Conservative shared LAN DNS ad/tracker filter, without changing VPN or Zapret rules."""
import ipaddress
from contextlib import contextmanager
import datetime
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse

ZAPRET = ['dis.gd', 'discord-activities.com', 'discord-attachments-uploads-prd.storage.googleapis.com', 'discord.app', 'discord.co', 'discord.com', 'discord.design', 'discord.dev', 'discord.gg', 'discord.gift', 'discord.gifts', 'discord.media', 'discord.new', 'discord.status', 'discord.store', 'discordactivities.com', 'discordapp.com', 'discordapp.io', 'discordapp.net', 'discordcdn.com', 'discordmerch.com', 'discordpartygames.com', 'discordsays.com', 'discordsez.com', 'discordstatus.com', 'ggpht.com', 'googlevideo.com', 'wide-youtube.l.google.com', 'withyoutube.com', 'youtu.be', 'youtube-nocookie.com', 'youtube-ui.l.google.com', 'youtube.com', 'youtube.googleapis.com', 'youtubeembeddedplayer.googleapis.com', 'youtubei.googleapis.com', 'yt.be', 'yt3.googleusercontent.com', 'ytimg.com']
ROOT=Path('/etc/hp-vpn-adblock')
RAW=ROOT/'domains.txt'
BLOCK=ROOT/'blocklist.conf'
ALLOW=ROOT/'allowlist.txt'
META=ROOT/'metadata.json'
CONFIG=Path('/etc/hp-vpn-central/dnsmasq.conf')
POLICY=Path('/etc/hp-vpn-policy/policy.json')
GATEWAY=Path('/etc/hp-vpn-central/config.json')
SUB_URL=Path('/etc/hp-vpn-subscription/url')
LINE='conf-file='+str(BLOCK)
URL='https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt'
DNS='hp-vpn-central-dns.service'
CORE='hp-vpn-core.service'
CENTRAL='hp-vpn-central.service'
HP='GW_ADDRESS'
FAKE=ipaddress.ip_network('198.18.0.0/15')
LIMIT=8_000_000
WORK_TMP='/run'
AUTO_BIN=Path('/usr/local/lib/hp-vpn-adblock.py')
AUTO_SERVICE='hp-vpn-adblock-refresh.service'
AUTO_TIMER='hp-vpn-adblock-refresh.timer'
AUTO_UNIT=Path('/etc/systemd/system')/AUTO_SERVICE
AUTO_CLOCK=Path('/etc/systemd/system')/AUTO_TIMER
AUTO_STATUS=ROOT/'refresh-status.json'
LOCK=Path('/run/lock/hp-vpn-adblock.lock')
AUTO_UNIT_TEXT=f'''[Unit]
Description=Refresh HP DNS adblock list without changing VPN routes
Wants=network-online.target
After=network-online.target {DNS}

[Service]
Type=oneshot
User=root
ExecStart=/usr/bin/python3 {AUTO_BIN} auto-worker
TimeoutStartSec=300s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RuntimeDirectory=hp-vpn-adblock-refresh
RuntimeDirectoryMode=0700
ReadWritePaths={ROOT} {CONFIG.parent} /var/backups /run/lock
'''
AUTO_CLOCK_TEXT=f'''[Unit]
Description=Weekly HP DNS adblock refresh on Sunday at 04:20 Moscow time

[Timer]
OnCalendar=Sun *-*-* 04:20:00 Europe/Moscow
Persistent=true
AccuracySec=1min
Unit={AUTO_SERVICE}

[Install]
WantedBy=timers.target
'''
# Ensure OS connectivity probes and our control/update infrastructure are not blocked.
BASE_PROTECTED={'example.com','deb.debian.org','github.com','githubusercontent.com','msftncsi.com','msftconnecttest.com','captive.apple.com','connectivitycheck.gstatic.com','connectivitycheck.android.com','detectportal.firefox.com','use-application-dns.net','localhost.localdomain'}


def say(*x):print(*x,flush=True)


def run(*a,check=True,timeout=40):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if check and p.returncode:raise RuntimeError(f'{Path(a[0]).name} returned {p.returncode}')
    return p


def active(u):return run('systemctl','is-active','--quiet',u,check=False).returncode==0


def trusted(p,directory=False):
    if p.is_symlink() or (not p.is_dir() if directory else not p.is_file()) or p.stat().st_uid!=0 or p.stat().st_mode&0o022:
        raise RuntimeError('Unexpected file: '+str(p))


def atomic(p,data,mode):
    fd,name=tempfile.mkstemp(prefix='.adblock-',dir=p.parent);tmp=Path(name)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        tmp.chmod(mode);tmp.replace(p)
    finally:tmp.unlink(missing_ok=True)


def domain(name):
    name=name.lower().rstrip('.')
    if len(name)>253 or '.' not in name or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',v) for v in name.split('.')):
        raise ValueError('Invalid public DNS domain')
    if name.split('.')[-1] in ('local','lan','localhost','internal','home','arpa'):
        raise ValueError('Local names must not be blocked')
    try:ipaddress.ip_address(name)
    except ValueError:return name
    raise ValueError('IP addresses are not DNS suffixes')


def parse_source(raw,min_count=10000):
    if not raw or len(raw)>LIMIT:raise RuntimeError('Invalid blocklist size')
    text=raw.decode('utf-8-sig');found=set();bad=0
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith('#'):continue
        try:found.add(domain(line))
        except ValueError:bad+=1
    if not min_count<=len(found)<=200000 or bad>max(10,len(found)//100):
        raise RuntimeError('Unexpected blocklist size or syntax; previous settings retained')
    return found


def ancestors(d):
    parts=d.split('.')
    return {'.'.join(parts[i:]) for i in range(len(parts)-1)}


def protected(extra):
    for p in (POLICY,CONFIG,GATEWAY):trusted(p)
    cfg=json.loads(GATEWAY.read_text())
    if cfg.get('dns')!='fakedns' or cfg.get('selected_failure')!='block':raise RuntimeError('Unexpected central gateway mode')
    policy=json.loads(POLICY.read_text())
    if policy.get('schema')!=1 or policy.get('default_group')!='direct':raise RuntimeError('Unexpected gateway policy')
    groups=policy['groups'];vpn={d for s in groups['general_vpn']['services'].values() for d in s['domains']}
    existing={m.group(1) for line in CONFIG.read_text().splitlines() if (m:=re.fullmatch(r'server=/([a-z0-9.-]+)/127\.0\.0\.1#19553',line))}
    if existing!=vpn:raise RuntimeError('Current DNS/VPN policy not consistent')
    all_domains={d for g in groups.values() for s in g['services'].values() for d in s['domains']}
    pset=all_domains|set(ZAPRET)|BASE_PROTECTED|set(extra)
    if SUB_URL.is_file() and not SUB_URL.is_symlink() and SUB_URL.stat().st_uid==0 and not SUB_URL.stat().st_mode&0o077:
        # Protect the subscription host without ever displaying its secret URL.
        try:
            host=urllib.parse.urlsplit(SUB_URL.read_text().strip()).hostname
            if host:pset.add(domain(host))
        except (ValueError,OSError):pass
    return {domain(d) for d in pset},vpn


def filter_domains(found,pset):
    parents=set().union(*(ancestors(d) for d in pset))
    return sorted(d for d in found if d not in parents and not ancestors(d)&pset)


def render(domains):return ('# Managed HP DNS filter: HaGeZi Multi LIGHT\n'+''.join('address=/'+d+'/\n' for d in domains)).encode('ascii')


def download():
    with tempfile.TemporaryDirectory(prefix='hp-adblock-fetch-',dir=WORK_TMP) as tmp:
        p=Path(tmp)/'domains.txt'
        run('curl','-q','--fail','--silent','--show-error','--location','--proto','=https','--proto-redir','=https','--noproxy','*','--connect-timeout','10','--max-time','90','--max-filesize',str(LIMIT),'-o',p,URL,timeout=100)
        if not p.is_file() or p.stat().st_size>LIMIT:raise RuntimeError('Blocklist download failed')
        return p.read_bytes()


def config_data(old,enabled):
    text=old.decode();lines=text.splitlines()
    if lines.count(LINE)>1 or any('hp-vpn-adblock' in l and l!=LINE for l in lines):raise RuntimeError('Unexpected existing adblock integration')
    lines=[l for l in lines if l!=LINE]
    if enabled:lines.append(LINE)
    return ('\n'.join(lines)+'\n').encode()


def block_samples(domains):
    present=set(domains);known=['doubleclick.net','googleadservices.com','google-analytics.com','adservice.google.com','ads.yahoo.com']
    samples=[x for x in known if x in present]
    samples+= [d for d in domains if d.startswith(('ads.','tracking.','analytics.')) and d not in samples][:max(0,3-len(samples))]
    if not samples:raise RuntimeError('No blocklist test domains')
    return samples[:3]


def take(s, n):
    result=b''
    while len(result)<n:
        piece=s.recv(n-len(result))
        if not piece: raise ValueError('truncated DNS TCP')
        result+=piece
    return result

def skip_name(data, i):
    for _ in range(128):
        n=data[i]
        if n&0xc0 == 0xc0: return i+2
        if n==0: return i+1
        if n>63: raise ValueError('DNS name')
        i+=1+n
    raise ValueError('DNS name')

def query(name, tcp=False):
    ident=secrets.token_bytes(2)
    q=ident+struct.pack('!HHHHH',0x0100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode('ascii') for x in name.split('.'))+b'\0'+struct.pack('!HH',1,1)
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
            s.settimeout(4); s.connect((HP,53))
            if tcp:
                s.sendall(struct.pack('!H',len(q))+q); r=take(s,struct.unpack('!H',take(s,2))[0])
            else:
                s.send(q);r=s.recv(4096)
        flags,qd,an,_,_=struct.unpack('!HHHHH',r[2:12])
        if r[:2]!=ident or not flags&0x8000 or flags&0x0200 or qd!=1 or an>128: return 'UNAVAILABLE'
        if flags&15: return 'DNS-RCODE-'+str(flags&15)
        i=skip_name(r,12)+4; ips=[]
        for _ in range(an):
            i=skip_name(r,i); typ,cls,ttl,n=struct.unpack('!HHIH',r[i:i+10]); i+=10
            if i+n>len(r): return 'UNAVAILABLE'
            if typ==1 and cls==1 and n==4: ips.append(ipaddress.IPv4Address(r[i:i+4]))
            i+=n
        if any(a in FAKE for a in ips): return 'FAKE'
        if ips and all(a.is_global for a in ips): return 'PUBLIC'
        return 'NONPUBLIC' if ips else 'NO-A'
    except (OSError,ValueError,IndexError,struct.error): return 'UNAVAILABLE'


def verify(vpn,enabled,samples,baseline):
    if not all(active(u) for u in (CORE,DNS,CENTRAL)):raise RuntimeError('Gateway components not active')
    for tcp in (False,True):
        if query('example.com',tcp)!='PUBLIC':raise RuntimeError('Ordinary DNS not working')
        for h in ('telegram.org','instagram.com','chatgpt.com','claude.ai','gemini.google.com','grok.com'):
            if any(h==d or h.endswith('.'+d) for d in vpn) and query(h,tcp)!='FAKE':raise RuntimeError('Protected VPN DNS failed: '+h)
        for h,expected in baseline.items():
            actual=query(h,tcp)
            if actual=='FAKE' or (expected=='PUBLIC' and actual!='PUBLIC'):raise RuntimeError('Direct Zapret DNS changed: '+h)
        if enabled:
            for h in samples:
                if query(h,tcp)!='DNS-RCODE-3':raise RuntimeError('DNS blocklist test failed: '+h)
    say('DNS CHECK: ordinary / VPN / Zapret routes OK;', 'adblock NXDOMAIN verified' if enabled else 'adblock disabled')


def preflight():
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME':raise RuntimeError('Run as root on HP')
    if not all(active(u) for u in (CENTRAL,CORE,DNS)):raise RuntimeError('Existing gateway inactive')
    tables=set(run('nft','list','tables').stdout.splitlines())
    if tables not in ({'table ip hp_vpn_central'},{'table ip hp_vpn_central','table ip hp_zapret2'}):raise RuntimeError('Unexpected temporary firewall; finish pilot first')
    trusted(CONFIG);return CONFIG.read_bytes()


def check_installed():
    trusted(ROOT,directory=True)
    for p in (RAW,BLOCK,ALLOW,META):trusted(p)


def restart_dns():
    run('systemctl','restart',DNS,timeout=35)
    end=time.monotonic()+8
    while time.monotonic()<end:
        if run('ss','-lunH','sport','=',':53',check=False).stdout.strip():return
        time.sleep(.25)
    raise RuntimeError('DNS socket not ready')


def disable():
    # Recovery must work even when the running DNS daemon or blocklist has failed.
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME':raise RuntimeError('Run as root on HP')
    trusted(CONFIG);old=CONFIG.read_bytes();new=config_data(old,False)
    if LINE not in old.decode().splitlines():say('ADBLOCK: already DISABLED');return
    with tempfile.TemporaryDirectory(prefix='hp-adblock-disable-',dir=WORK_TMP) as tmp:
        f=Path(tmp)/'dnsmasq.conf';f.write_bytes(new)
        run('/usr/sbin/dnsmasq','--test','--conf-file='+str(f))
    if CONFIG.read_bytes()!=old:raise RuntimeError('DNS configuration changed; retry disable')
    backup=Path(tempfile.mkdtemp(prefix='hp-vpn-adblock-disable-',dir='/var/backups'))
    (backup/'dnsmasq.conf').write_bytes(old)
    atomic(CONFIG,new,0o600)
    # Never restore a potentially broken blocklist during emergency recovery.
    try:
        restart_dns()
        if not active(DNS) or query('example.com')!='PUBLIC':raise RuntimeError('Ordinary DNS probe failed')
    except Exception:
        say('ADBLOCK: DISABLED IN CONFIG; DNS recovery needs attention. BACKUP:',backup)
        raise
    say('ADBLOCK: DISABLED; DNS only; no VPN restart')


def install_or_modify(action,allow_arg=None):
    old_cfg=preflight();existed=os.path.lexists(ROOT)
    if action=='install' and existed:raise RuntimeError('Already installed; use status/update/enable/disable/allow')
    if action!='install' and not existed:raise RuntimeError('Install first')
    previous={}
    if existed:
        check_installed();previous={p:p.read_bytes() for p in (RAW,BLOCK,ALLOW,META)}
    was_on=LINE in old_cfg.decode().splitlines()
    extra={domain(line.strip()) for line in previous.get(ALLOW,b'').decode().splitlines() if line.strip()}
    if allow_arg is not None:
        d=domain(allow_arg)
        if action=='unallow':extra.discard(d)
        else:extra.add(d)
    pset,vpn=protected(extra);baseline={h:query(h) for h in ('www.youtube.com','discord.com','googlevideo.com')}
    raw=download() if action in ('install','update') else previous[RAW]
    found=parse_source(raw);filtered=filter_domains(found,pset)
    if action=='update' and len(found)<max(10000,len(previous[RAW].splitlines())//2):
        raise RuntimeError('Downloaded list unexpectedly small; retaining previous list')
    # Bail out instead of ever enabling a suspicious or almost empty list.
    if len(filtered)<8000 or any(ancestors(d)&pset for d in filtered):raise RuntimeError('Filtered blocklist integrity failed')
    want_on=True if action in ('install','enable') else False if action=='disable' else was_on
    block=render(filtered);new_cfg=config_data(old_cfg,want_on)
    raw_data=('\n'.join(sorted(found))+'\n').encode()
    allow_data=''.join(d+'\n' for d in sorted(extra)).encode()
    samples=block_samples(filtered)
    say('SOURCE DOMAINS:',len(found),'BLOCKED:',len(filtered),'SKIPPED FOR EXCEPTIONS:',len(found)-len(filtered))
    say('Existing VPN/Zapret domains protected. Xray, Zapret, DHCP and routing untouched.')
    if action=='install' and input('Type ENABLE to authorize a brief DNS-only restart: ').strip()!='ENABLE':return
    if preflight()!=old_cfg or (existed and any(p.read_bytes()!=v for p,v in previous.items())):
        raise RuntimeError('DNS configuration changed during preparation')
    # An unchanged refresh does not touch any active files, backups or DNS processes.
    if existed and all(previous[p]==v for p,v in ((RAW,raw_data),(BLOCK,block),(ALLOW,allow_data))) and new_cfg==old_cfg:
        say('ADBLOCK: UNCHANGED; no DNS restart');return False
    restart=(want_on or was_on) and (new_cfg!=old_cfg or previous.get(BLOCK)!=block)
    # Check candidate against an isolated file before changing production DNS.
    with tempfile.TemporaryDirectory(prefix='hp-adblock-validate-',dir=WORK_TMP) as tmp:
        f=Path(tmp)/'blocklist.conf';f.write_bytes(block)
        candidate=Path(tmp)/'dnsmasq.conf';candidate.write_bytes(new_cfg.replace(LINE.encode(),('conf-file='+str(f)).encode()))
        run('/usr/sbin/dnsmasq','--test','--conf-file='+str(candidate))
    backup=Path(tempfile.mkdtemp(prefix='hp-vpn-adblock-',dir='/var/backups'))
    (backup/'dnsmasq.conf').write_bytes(old_cfg)
    for p,data in previous.items():(backup/p.name).write_bytes(data)
    say('CANDIDATE DNS SYNTAX: OK; BACKUP:',backup)
    made=False;changed=False
    try:
        if not existed:ROOT.mkdir(mode=0o755);ROOT.chmod(0o755);made=True
        atomic(RAW,raw_data,0o600)
        atomic(BLOCK,block,0o644) # dnsmasq DynamicUser reads only this public list
        atomic(ALLOW,allow_data,0o600)
        atomic(META,(json.dumps({'source':URL,'count':len(filtered),'skipped':len(found)-len(filtered),'enabled':want_on,'last_changed':time.time(),'test_domains':samples},indent=2)+'\n').encode(),0o600)
        if new_cfg!=old_cfg:atomic(CONFIG,new_cfg,0o600)
        changed=True
        run('/usr/sbin/dnsmasq','--test','--conf-file='+str(CONFIG))
        # Restart DNS only; Xray FakeDNS map and all VPN connections remain.
        if restart:restart_dns()
        verify(vpn,want_on,samples,baseline)
    except BaseException:
        say('ADBLOCK CHANGE FAILED; restoring previous DNS/filters')
        for p,data in previous.items():atomic(p,data,0o644 if p==BLOCK else 0o600)
        if changed:
            if CONFIG.read_bytes()!=old_cfg:atomic(CONFIG,old_cfg,0o600)
            if restart:run('systemctl','restart',DNS,timeout=35)
        if made:
            for p in (RAW,BLOCK,ALLOW,META):p.unlink(missing_ok=True)
            ROOT.rmdir()
        raise
    say('ADBLOCK:', 'ENABLED' if want_on else 'DISABLED', '; DNS only; no VPN restart')
    if not restart:say('DNS RESTART: NOT NEEDED')
    return True


def status():
    preflight();check_installed();m=json.loads(META.read_text())
    say('ADBLOCK:', 'ENABLED' if LINE in CONFIG.read_text().splitlines() else 'DISABLED')
    say('BLOCKED DOMAIN SUFFIXES:',m['count'],'PROTECTED EXCEPTIONS:',m['skipped'])
    say('MANUAL EXCEPTIONS:',sum(bool(line.strip()) for line in ALLOW.read_text().splitlines()))
    say('SOURCE: HaGeZi Multi LIGHT')


def root_only():
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME':raise RuntimeError('Run as root on HP')


@contextmanager
def operation_lock():
    import fcntl
    root_only()
    fd=os.open(LOCK,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:raise RuntimeError('Unsafe DNS filter lock')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise RuntimeError('An adblock operation is running; retry after it finishes') from None
        yield
    finally:os.close(fd)


def record_refresh(result,**fields):
    atomic(AUTO_STATUS,(json.dumps({'time_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'result':result,**fields},indent=2)+'\n').encode(),0o600)


def auto_worker():
    global WORK_TMP
    root_only();trusted(ROOT,directory=True)
    work=Path('/run/hp-vpn-adblock-refresh');trusted(work,directory=True);WORK_TMP=str(work)
    with operation_lock():
        try:
            check_installed();trusted(CONFIG)
            if LINE not in CONFIG.read_text().splitlines():
                record_refresh('skipped_disabled');say('AUTO REFRESH: SKIPPED; adblock disabled');return
            old=int(json.loads(META.read_text())['count'])
            changed=install_or_modify('update')
            new=int(json.loads(META.read_text())['count'])
            record_refresh('ok',old_count=old,new_count=new,changed=bool(changed))
            say('AUTO REFRESH: OK',old,'->',new,'changed=',bool(changed))
        except (Exception,KeyboardInterrupt) as e:
            record_refresh('failed',reason=str(e) if isinstance(e,RuntimeError) else type(e).__name__)
            raise


def auto_status():
    root_only()
    say('TIMER:',run('systemctl','is-active',AUTO_TIMER,check=False).stdout.strip(),'AUTOSTART:',run('systemctl','is-enabled',AUTO_TIMER,check=False).stdout.strip())
    if AUTO_STATUS.exists():
        trusted(AUTO_STATUS);info=json.loads(AUTO_STATUS.read_text())
        for k in ('time_utc','result','old_count','new_count','changed','reason'):
            if k in info:say(k,info[k])
    say(run('systemctl','list-timers','--all',AUTO_TIMER,'--no-pager',check=False).stdout.strip())
    schedule=next((line.split('=',1)[1] for line in AUTO_CLOCK.read_text().splitlines() if line.startswith('OnCalendar=')),'unknown') if AUTO_CLOCK.is_file() else 'not installed'
    say('Schedule:',schedule,'; DNS restart only when effective filter changes.')


def auto_install():
    root_only();preflight();check_installed()
    if LINE not in CONFIG.read_text().splitlines():raise RuntimeError('Adblock is currently disabled; enable before scheduling')
    if any(os.path.lexists(p) for p in (AUTO_BIN,AUTO_UNIT,AUTO_CLOCK)):
        raise RuntimeError('Timer already installed or incomplete; use auto-status')
    trusted(AUTO_BIN.parent,directory=True);trusted(AUTO_UNIT.parent,directory=True)
    say('Weekly refresh: Sunday 04:20 Moscow time. Initial refresh now; unchanged list means no DNS restart.')
    say('No Xray/Zapret/DHCP/routing changes.')
    if input('Type ENABLE to authorize: ').strip()!='ENABLE':return
    created=[]
    try:
        for p,data,mode in ((AUTO_BIN,Path(__file__).read_bytes(),0o755),(AUTO_UNIT,AUTO_UNIT_TEXT.encode(),0o644),(AUTO_CLOCK,AUTO_CLOCK_TEXT.encode(),0o644)):
            with p.open('xb') as f:created.append(p);f.write(data);f.flush();os.fsync(f.fileno())
            p.chmod(mode)
        run('systemd-analyze','verify',AUTO_UNIT,AUTO_CLOCK)
        run('systemctl','daemon-reload')
        result=run('systemctl','start',AUTO_SERVICE,check=False,timeout=320)
        if result.returncode:
            if AUTO_STATUS.is_file():auto_status()
            raise RuntimeError('Initial weekly refresh failed; timer not enabled, existing filter retained')
        run('systemctl','enable','--now',AUTO_TIMER)
        say('ADBLOCK AUTO-UPDATE: OK; WEEKLY');auto_status()
    except BaseException:
        if created:
            run('systemctl','disable','--now',AUTO_TIMER,check=False)
            run('systemctl','stop',AUTO_SERVICE,check=False,timeout=40)
            for p in reversed(created):p.unlink(missing_ok=True)
            run('systemctl','daemon-reload',check=False)
        raise


def auto_control(action):
    root_only()
    for p in (AUTO_BIN,AUTO_UNIT,AUTO_CLOCK):trusted(p)
    if action=='auto-disable':run('systemctl','disable','--now',AUTO_TIMER)
    elif action=='auto-enable':run('systemctl','enable','--now',AUTO_TIMER)
    elif action=='auto-refresh':run('systemctl','start',AUTO_SERVICE,timeout=320)
    auto_status()


if __name__=='__main__':
    os.umask(0o077)
    def interrupt(*_):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,interrupt);signal.signal(signal.SIGHUP,interrupt)
    try:
        a=sys.argv[1:]
        if a==['auto-install']:auto_install()
        elif a==['auto-worker']:auto_worker()
        elif a==['auto-status']:auto_status()
        elif len(a)==1 and a[0] in ('auto-enable','auto-disable','auto-refresh'):auto_control(a[0])
        else:
            with operation_lock():
                if not a:install_or_modify('install')
                elif a==['status']:status()
                elif a==['disable']:disable()
                elif len(a)==1 and a[0] in ('update','enable'):install_or_modify(a[0])
                elif len(a)==2 and a[0] in ('allow','unallow'):install_or_modify(a[0],a[1])
                else:raise RuntimeError('Use install/status/update/enable/disable/allow DOMAIN or auto-install/auto-status/auto-enable/auto-disable/auto-refresh')
    except (Exception,KeyboardInterrupt) as e:say('ADBLOCK ERROR:',str(e) if isinstance(e,RuntimeError) else type(e).__name__);sys.exit(1)
