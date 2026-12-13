#!/usr/bin/env python3
"""Permanent, independently disableable HP Zapret2 service for the configured gateway."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

DATA = {'GW_PROFILE':None}
BASE=Path('/opt/hp-zapret2-v1.0.8')
NFQ=BASE/'nfqws2'
RELEASE='https://github.com/bol-van/zapret2/releases/download/v1.0.8/zapret2-v1.0.8.tar.gz'
BIN=Path('/usr/local/lib/hp-zapret2-managed.py')
UNIT='hp-zapret2.service'
UNIT_PATH=Path('/etc/systemd/system')/UNIT
CENTRAL='hp-vpn-central.service'
CORE='hp-vpn-core.service'
DNS='hp-vpn-central-dns.service'
PILOT='hp-zapret2-pilot.service'
TABLE='hp_zapret2'
CENTRAL_TABLE='table ip hp_vpn_central'
OWN_TABLE='table ip '+TABLE
PILOT_TABLE='table ip hp_zapret2_pilot'
RUNTIME=Path('/run/hp-zapret2-managed')
QUEUE=29881
MARK='0x10000000'
TV_MARK='0x20000000'
TV_IP='GW_SAMPLE'
TV_PROFILE=Path('/etc/hp-zapret2-tv-profile.json')
TV_DATA={'schema':1,'client':TV_IP,'strategy':'disorder_1_midsld','domain':'googlevideo.com'}
ALL_DATA={'schema':1,'client':'all-authorized-lan','strategy':'disorder_1_midsld','domain':'googlevideo.com'}
TV_OLD_MANAGER_SHA='82310ef4c0fc65c5ce5934c9b3b3ce29157aeac3c027b69c87a82291078b9bbd'
TV_MANAGER_SHA='9337c85b7dc0c65ad48366c441b735425462cb770fd82c814f23c890044d2483'
ALL_MANAGER_SHA='d068544d6e02eba65c997e74a9f51bfd35bb9029cd8d360e96ab25e48d538bb6'
TV_RULE_COMMENT='hp-tv-googlevideo-profile'
ALL_RULE_COMMENT='hp-all-googlevideo-profile'
HP='GW_ADDRESS'
ROUTER='GW_ROUTER'
IFACE='GW_DEVICE'
POOL=set('GW_CLIENTS'.split(','))
PROTECTED=[Path('/etc/hp-vpn-central/config.json'),Path('/etc/hp-vpn-central/dnsmasq.conf'),Path('/etc/hp-vpn-core/config.json'),Path('/etc/hp-vpn-policy/policy.json')]
SERVICE=f'''[Unit]
Description=HP Zapret2 (YouTube 1 / Discord 5, Direct LAN traffic only)
BindsTo={CENTRAL}
PartOf={CENTRAL}
After={CENTRAL} {CORE} {DNS}
StartLimitIntervalSec=60
StartLimitBurst=3

[Service]
Type=notify
NotifyAccess=main
RuntimeDirectory=hp-zapret2-managed
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=restart
ExecStart=/usr/bin/python3 {BIN} worker
ExecStopPost=/usr/bin/python3 {BIN} cleanup
Restart=on-failure
RestartSec=5s
TimeoutStartSec=40s
TimeoutStopSec=15s
KillMode=mixed
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths={RUNTIME}
PrivateTmp=yes

[Install]
WantedBy={CENTRAL}
'''


def say(*x): print(*x,flush=True)


def run(*a,check=True,timeout=30):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if check and p.returncode:
        if Path(a[0]).name in ('nft','systemctl','systemd-analyze'):
            for line in p.stderr.splitlines()[-8:]:say(line[:350])
        raise RuntimeError(f'{Path(a[0]).name} returned {p.returncode}')
    return p


def active(u):return run('systemctl','is-active','--quiet',u,check=False).returncode==0


def enabled():return run('systemctl','is-enabled',UNIT,check=False).stdout.strip()=='enabled'


def tables():return set(run('nft','list','tables').stdout.splitlines())


def queue_line():
    f=Path('/proc/net/netfilter/nfnetlink_queue')
    if not f.is_file():return None
    for line in f.read_text().splitlines():
        p=line.split()
        if p and p[0]==str(QUEUE):return p
    return None


def check_root():
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME' or os.uname().machine!='x86_64':
        raise RuntimeError('Expected root on HP Debian x86_64')


def trusted(p,dir=False):
    if p.is_symlink() or (not p.is_dir() if dir else not p.is_file()) or p.stat().st_uid!=0 or p.stat().st_mode&0o022:
        raise RuntimeError('Unsafe file/directory: '+str(p))


def check_policy():
    if not active(CENTRAL):raise RuntimeError('Central gateway inactive')
    for p in PROTECTED:trusted(p)
    cfg=json.loads(PROTECTED[0].read_text())
    clients=set(cfg.get('clients',[]))
    if clients!=POOL or cfg.get('dns')!='fakedns' or cfg.get('selected_failure')!='block':
        raise RuntimeError('Unexpected central LAN client allowlist / gateway mode')
    groups=json.loads(PROTECTED[3].read_text())['groups']
    services=set(groups['general_vpn']['services'])
    if not {'telegram','instagram'} <= services <= {'telegram','instagram','chatgpt','claude','gemini','grok','custom'} or set(groups['direct']['services'])!={'youtube','discord'}:
        raise RuntimeError('Expected verified Direct web policy; no automatic policy changes')
    direct={d for ds in DATA['domains'].values() for d in ds}
    vpn={d for s in groups['general_vpn']['services'].values() for d in s['domains']}
    if any(a==b or a.endswith('.'+b) or b.endswith('.'+a) for a in direct for b in vpn):
        raise RuntimeError('VPN domains overlap Zapret targets')
    conf=PROTECTED[1].read_text().splitlines()
    expected={d for s in groups['general_vpn']['services'].values() for d in s['domains']}
    actual={m.group(1) for l in conf if (m:=re.fullmatch(r'server=/([a-z0-9.-]+)/127\.0\.0\.1#19553',l))}
    if actual!=expected or 'server='+ROUTER not in conf:raise RuntimeError('Unexpected central DNS policy')
    routes=json.loads(run('ip','-j','-4','route','show','default').stdout)
    if len(routes)!=1 or routes[0].get('gateway')!=ROUTER or routes[0].get('dev')!=IFACE:raise RuntimeError('HP upstream route changed')
    return sorted(clients,key=ipaddress.IPv4Address)


def local_files():
    files={name:base64.b64decode(value,validate=True) for name,value in DATA['assets'].items()}
    for service,domains in DATA['domains'].items():files[service.lower()+'-hosts.txt']=('\n'.join(domains)+'\n').encode('ascii')
    return files


def validate_engine():
    trusted(BASE,dir=True);trusted(BASE/'manifest.json')
    if BASE.stat().st_mode&0o005!=0o005:raise RuntimeError('Installed package not readable by unprivileged daemon')
    obj=json.loads((BASE/'manifest.json').read_text()); hashes=obj['hashes'];files=local_files()
    if obj['release']!=RELEASE or set(hashes)!=set(files)|{'nfqws2','zapret-lib.lua','zapret-antidpi.lua'}:raise RuntimeError('Unexpected installed engine version')
    for n,x in hashes.items():
        p=BASE/n;trusted(p)
        if hashlib.sha256(p.read_bytes()).hexdigest()!=x:raise RuntimeError('Engine integrity check failed: '+n)
    for n,b in files.items():
        if (BASE/n).read_bytes()!=b:raise RuntimeError('Installed strategy data differs: '+n)
    for n,x in DATA['win_lua'].items():
        if hashes[n]!=x:raise RuntimeError('Installed Lua does not match tested Windows bundle')


def profile_mode():
    if not os.path.lexists(TV_PROFILE):return 'default'
    trusted(TV_PROFILE)
    if TV_PROFILE.stat().st_mode&0o077:raise RuntimeError('Unexpected YouTube profile file permissions')
    data=json.loads(TV_PROFILE.read_text())
    if data==TV_DATA:return 'tv'
    if data==ALL_DATA:return 'all'
    raise RuntimeError('Unexpected YouTube-specific profile settings')


def profile_arg(value):
    mode=profile_mode() if value is None else ('tv' if value is True else 'default' if value is False else value)
    if mode not in ('default','tv','all'):raise RuntimeError('Unexpected profile mode')
    return mode


def arguments(tv=None):
    mode=profile_arg(tv)
    args=list(DATA['arguments'])
    if mode!='default':
        # Global Lua/blob options precede the first filter. The TV-specific match
        # precedes all original profiles, which remain byte-for-byte identical.
        i=args.index('--filter-tcp=80')
        args[i:i]=['--filter-mark='+TV_MARK+'/'+TV_MARK,'--filter-tcp=443','--filter-l7=tls',
                   '--hostlist-domains=googlevideo.com','--out-range=-d10','--payload=tls_client_hello',
                   '--lua-desync=multidisorder:pos=1,midsld','--new']
    return [str(NFQ),'--qnum='+str(QUEUE),'--fwmark='+MARK,'--uid=65534:65534']+args


def check_engine(tv=None):
    a=arguments(tv);p=run(a[0],'--dry-run',*a[1:],timeout=30,check=False)
    if p.returncode:
        for line in (p.stdout+'\n'+p.stderr).splitlines()[-20:]:say(line[:400])
        raise RuntimeError('nfqws2 config rejected; no packet routing changed')


def nft_text(clients,tv=None):
    if set(clients)!=POOL:raise RuntimeError('Unexpected clients; refusing to widen capture')
    mode=profile_arg(tv)
    # Exact tested post-SNAT match, widened solely to central's authorized pool.
    ips=', '.join(sorted(clients,key=ipaddress.IPv4Address))
    match=f'oifname "{IFACE}" ip saddr {HP} ct status snat ct direction original ct original ip saddr @clients meta mark and {MARK} == 0'
    client=TV_IP if mode=='tv' else '@clients'
    comment=TV_RULE_COMMENT if mode=='tv' else ALL_RULE_COMMENT
    tv_rule=(f'  oifname "{IFACE}" ip saddr {HP} ct status snat ct direction original ct original ip saddr {client} meta mark and {MARK} == 0 tcp dport 443 ct original packets 1-20 meta mark set meta mark | {TV_MARK} comment "{comment}"\n' if mode!='default' else '')
    return f'''table ip {TABLE} {{
 set clients {{ type ipv4_addr; elements = {{ {ips} }}; }}
 chain postnat {{
  type filter hook postrouting priority 102; policy accept;
{tv_rule}  {match} tcp dport {{ 80,443,2053,2083,2087,2096,8443 }} ct original packets 1-20 counter queue num {QUEUE} bypass
  {match} udp dport {{ 443,19294-19344,50000-50100 }} ct original packets 1-20 counter queue num {QUEUE} bypass
 }}
 chain predefrag {{
  type filter hook output priority -402; policy accept;
  meta mark and {MARK} != 0 counter notrack
 }}
}}
'''


def live_clients():
    obj=json.loads(run('nft','-j','list','set','ip',TABLE,'clients').stdout)
    found=[x['set'] for x in obj['nftables'] if x.get('set',{}).get('name')=='clients']
    if len(found)!=1:raise RuntimeError('Cannot verify active client set')
    return set(found[0].get('elem',[]))


def counters():
    p=run('nft','-j','list','chain','ip',TABLE,'postnat',check=False)
    if p.returncode:return []
    return [v['counter'].get('packets',0) for x in json.loads(p.stdout).get('nftables',[]) for v in x.get('rule',{}).get('expr',[]) if 'counter' in v]


def cleanup():
    # Marker is created before the atomic nft addition and resides only in
    # this service's root-owned runtime directory. Never delete another table.
    if not RUNTIME.is_dir():return
    trusted(RUNTIME,dir=True)
    if RUNTIME.stat().st_mode&0o077:raise RuntimeError('Unsafe runtime directory')
    marker=RUNTIME/'table-owned'
    if marker.exists():
        trusted(marker)
        if OWN_TABLE in tables():
            try:say('ZAPRET COUNTERS:',*counters())
            except Exception:pass
            run('nft','delete','table','ip',TABLE)
        if OWN_TABLE in tables():raise RuntimeError('Own table cleanup incomplete')
        marker.unlink()
    say('ZAPRET CLEANUP OK; central gateway unchanged')


def notify(message):
    name=os.environ.get('NOTIFY_SOCKET')
    if not name:raise RuntimeError('Missing systemd notify socket')
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as s:
        s.sendto(message.encode(), '\0'+name[1:] if name.startswith('@') else name)


def worker():
    trusted(RUNTIME,dir=True)
    if RUNTIME.stat().st_mode&0o077 or (RUNTIME/'table-owned').exists():raise RuntimeError('Previous runtime state not clean')
    clients=check_policy();validate_engine()
    if tables()!={CENTRAL_TABLE} or queue_line() or active(PILOT):raise RuntimeError('Existing firewall/queue not clean')
    conf=RUNTIME/'rules.nft';conf.write_text(nft_text(clients));run('nft','-c','-f',conf)
    proc=None
    def interrupted(*_):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    try:
        # The official daemon drops to nobody; no verbose application logging.
        with (RUNTIME/'engine.log').open('wb') as f:
            proc=subprocess.Popen(arguments(),cwd=BASE,stdout=f,stderr=f)
        end=time.monotonic()+15
        while time.monotonic()<end and queue_line() is None:
            if proc.poll() is not None:raise RuntimeError('nfqws2 failed to open NFQUEUE; see root-only engine.log')
            time.sleep(.2)
        if queue_line() is None:raise RuntimeError('NFQUEUE not ready')
        (RUNTIME/'table-owned').touch(exist_ok=False)
        run('nft','-f',conf)
        if tables()!={CENTRAL_TABLE,OWN_TABLE} or live_clients()!=POOL:raise RuntimeError('Active firewall validation failed')
        notify('READY=1\nSTATUS=YouTube 1 / Discord 5, verified Direct LAN client pool; Googlevideo profile '+profile_mode())
        say('ZAPRET ACTIVE; clients:',len(clients),'VPN routing unchanged')
        congested=0
        while proc.poll() is None:
            time.sleep(2)
            q=queue_line()
            if q is None:raise RuntimeError('NFQUEUE listener disappeared')
            # A persistently deep queue can interrupt unrelated new HTTPS
            # sessions. Stop/clean up and retry rather than keep it congested.
            if len(q)>2 and q[2].isdigit() and int(q[2])>=512:congested+=1
            else:congested=0
            if congested>=5:raise RuntimeError('NFQUEUE backlog remained high; releasing traffic')
        raise RuntimeError('nfqws2 stopped unexpectedly')
    except KeyboardInterrupt:pass
    finally:
        try:cleanup()
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()


def config_hashes():return {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in PROTECTED}


def check_installed_unit(require_current=True):
    trusted(BIN);trusted(UNIT_PATH)
    if UNIT_PATH.read_text()!=SERVICE or (require_current and BIN.read_bytes()!=Path(__file__).read_bytes()):
        raise RuntimeError('Managed files changed; refusing overwrite')


def status():
    say('ZAPRET2:','ACTIVE' if active(UNIT) else 'INACTIVE','AUTOSTART:','ENABLED' if enabled() else 'DISABLED')
    say('NFQUEUE:','BOUND' if queue_line() else 'NOT BOUND')
    if OWN_TABLE in tables():
        say('AUTHORIZED CLIENTS:',len(live_clients()))
        say('QUEUE COUNTERS (TCP UDP):',*counters())
    say('CENTRAL / VPN CORE / DNS:',*[('active' if active(u) else 'inactive') for u in (CENTRAL,CORE,DNS)])
    mode=profile_mode()
    say('YOUTUBE GOOGLEVIDEO PROFILE:', {'default':'DEFAULT', 'tv':'TV ONLY (GW_SAMPLE, multidisorder)', 'all':'ALL AUTHORIZED CLIENTS (multidisorder)'}[mode])
    say('ROUTER / DHCP / VPN POLICY: NOT MODIFIED')


def verify_live():
    if not active(UNIT) or not queue_line() or tables()!={CENTRAL_TABLE,OWN_TABLE} or live_clients()!=POOL:
        raise RuntimeError('Persistent Zapret2 not fully active')
    chain=run('nft','list','chain','ip',TABLE,'postnat').stdout
    mode=profile_mode()
    if (TV_RULE_COMMENT in chain)!=(mode=='tv') or (ALL_RULE_COMMENT in chain)!=(mode=='all'):
        raise RuntimeError('YouTube profile and active firewall rule disagree')


def enable_existing():
    check_installed_unit();check_policy();validate_engine();check_engine()
    if not active(UNIT) and (tables()!={CENTRAL_TABLE} or queue_line() or active(PILOT)):
        raise RuntimeError('Another packet queue or firewall active; cannot enable Zapret2')
    try:
        run('systemctl','start',UNIT,timeout=55)
        verify_live();run('systemctl','enable',UNIT);status()
    except BaseException:
        run('systemctl','disable','--now',UNIT,check=False,timeout=40);raise


def install():
    check_root();clients=check_policy();validate_engine();check_engine()
    if os.path.lexists(BIN) or os.path.lexists(UNIT_PATH):
        check_installed_unit()
        say('Already installed. Use enable/status/disable.');status();return
    if not all(active(u) for u in (CENTRAL,CORE,DNS)):raise RuntimeError('Existing services not active; wait before installing')
    allowed={CENTRAL_TABLE,PILOT_TABLE}
    if not CENTRAL_TABLE in tables() or not tables()<=allowed:raise RuntimeError('Unrecognized firewall tables')
    if PILOT_TABLE in tables() and not active(PILOT):raise RuntimeError('Stale pilot table; inspect before installation')
    if queue_line() and not active(PILOT):raise RuntimeError('Unexpected queue listener')
    previous=config_hashes()
    say('Install persistent verified YouTube 1 / Discord 5 for',len(clients),'authorized LAN addresses.')
    say('No router, DHCP, DNS, VPN, STUN or client configuration changes.')
    if input('Type ENABLE to authorize: ').strip()!='ENABLE':return
    if config_hashes()!=previous:raise RuntimeError('Gateway changed during confirmation')
    # Stop only the proven temporary pilot before taking its queue number.
    if active(PILOT):run('systemctl','stop',PILOT,timeout=30)
    if tables()!={CENTRAL_TABLE} or queue_line():raise RuntimeError('Pilot cleanup incomplete; no permanent rules applied')
    clients=check_policy()
    with tempfile.TemporaryDirectory(prefix='hp-zapret2-managed-check-',dir='/run') as tmp:
        rules=Path(tmp)/'rules.nft';rules.write_text(nft_text(clients));run('nft','-c','-f',rules)
    created=[]
    try:
        for p,data,mode in ((BIN,Path(__file__).read_bytes(),0o755),(UNIT_PATH,SERVICE.encode(),0o644)):
            with p.open('xb') as f:
                created.append(p);f.write(data);f.flush();os.fsync(f.fileno())
            p.chmod(mode)
        run('systemd-analyze','verify',UNIT_PATH)
        run('systemctl','daemon-reload')
        run('systemctl','start',UNIT,timeout=55)
        verify_live()
        if config_hashes()!=previous:raise RuntimeError('Protected gateway configuration unexpectedly changed')
        run('systemctl','enable',UNIT)
        if not enabled():raise RuntimeError('Autostart not enabled')
        say('ZAPRET2 PERMANENT: OK; AUTOSTART ENABLED')
        status()
    except BaseException:
        say('INSTALL FAILED; disabling only the newly created Zapret2 service')
        run('systemctl','disable','--now',UNIT,check=False,timeout=40)
        if active(UNIT) or OWN_TABLE in tables() or queue_line():raise RuntimeError('Cleanup requires inspection; managed files retained')
        for p in reversed(created):p.unlink(missing_ok=True)
        run('systemctl','daemon-reload')
        raise


def disable():
    check_installed_unit(require_current=False);run('systemctl','disable','--now',UNIT,timeout=40)
    if active(UNIT) or OWN_TABLE in tables() or queue_line():raise RuntimeError('Service did not fully stop; inspect')
    status();say('ZAPRET2 DISABLED; original Direct/VPN gateway still active')


def atomic_file(path,data,mode):
    fd,name=tempfile.mkstemp(prefix='.hp-zapret2-tv-',dir=path.parent);tmp=Path(name)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        tmp.chmod(mode);tmp.replace(path)
    finally:tmp.unlink(missing_ok=True)


def youtube_set(target):
    target=profile_arg(target)
    if target=='tv' and TV_IP not in POOL:raise RuntimeError('No TV configured')
    check_root();check_installed_unit(require_current=False);verify_live()
    if not enabled() or not all(active(u) for u in (CENTRAL,CORE,DNS)):raise RuntimeError('Existing persistent gateway is not ready')
    current=profile_mode();old=BIN.read_bytes();new=Path(__file__).read_bytes()
    oldhash=hashlib.sha256(old).hexdigest()
    if old!=new and oldhash not in (TV_OLD_MANAGER_SHA,TV_MANAGER_SHA,ALL_MANAGER_SHA):raise RuntimeError('Unrecognized installed manager; no modifications made')
    if (current=='all' and old!=new and oldhash!=ALL_MANAGER_SHA) or (current=='tv' and old!=new and oldhash not in (TV_MANAGER_SHA,ALL_MANAGER_SHA)):
        raise RuntimeError('Unexpected profile configuration with old manager')
    if current==target:say('YouTube profile already',target.upper());status();return
    old_profile=TV_PROFILE.read_bytes() if current!='default' else None
    previous=config_hashes();clients=check_policy();validate_engine();check_engine(target)
    with tempfile.TemporaryDirectory(prefix='hp-zapret2-tv-check-',dir='/run') as tmp:
        f=Path(tmp)/'candidate.nft';f.write_text('delete table ip '+TABLE+'\n'+nft_text(clients,target))
        run('nft','-c','-f',f)
    say('CANDIDATE: NFQWS2 AND NFT SYNTAX OK')
    say('Googlevideo.com TCP/443:', {'default':'original Adaptive 1','tv':'TV only GW_SAMPLE multidisorder:pos=1,midsld','all':'ALL '+str(len(clients))+' authorized LAN addresses, permanent multidisorder:pos=1,midsld'}[target])
    say('Brief restart of Zapret2 only. All other profiles, VPN, DNS, DHCP and routes unchanged. Any runtime trial ends.')
    if target!='default' and input('Type ENABLE to authorize: ').strip()!='ENABLE':return
    if BIN.read_bytes()!=old or config_hashes()!=previous or profile_mode()!=current:raise RuntimeError('Gateway changed during confirmation')
    verify_live()
    backup=Path(tempfile.mkdtemp(prefix='hp-zapret2-tv-',dir='/var/backups'))
    (backup/'manager.py').write_bytes(old)
    if old_profile is not None:(backup/'tv-profile.json').write_bytes(old_profile)
    say('BACKUP:',backup)
    def interrupted(*_):raise KeyboardInterrupt()
    signals=(signal.SIGTERM,signal.SIGINT,signal.SIGHUP)
    handlers={s:signal.signal(s,interrupted) for s in signals}
    try:
        run('systemctl','stop',UNIT,timeout=40)
        if active(UNIT) or OWN_TABLE in tables() or queue_line():raise RuntimeError('Zapret2 did not cleanly stop')
        atomic_file(BIN,new,0o755)
        if target!='default':atomic_file(TV_PROFILE,(json.dumps(ALL_DATA if target=='all' else TV_DATA)+'\n').encode(),0o600)
        else:TV_PROFILE.unlink(missing_ok=True)
        run('systemctl','start',UNIT,timeout=55)
        verify_live()
        if not enabled() or not all(active(u) for u in (CENTRAL,CORE,DNS)) or config_hashes()!=previous:
            raise RuntimeError('Protected gateway state changed unexpectedly')
        say('YOUTUBE PROFILE:',target.upper(),'; PERMANENT; other original profiles retained')
        status()
    except BaseException:
        say('YOUTUBE PROFILE CHANGE FAILED; restoring previous verified manager and profile')
        run('systemctl','stop',UNIT,check=False,timeout=40)
        if active(UNIT) or OWN_TABLE in tables() or queue_line():raise RuntimeError('Rollback needs inspection; backup retained: '+str(backup))
        atomic_file(BIN,old,0o755)
        if old_profile is None:TV_PROFILE.unlink(missing_ok=True)
        else:atomic_file(TV_PROFILE,old_profile,0o600)
        run('systemctl','reset-failed',UNIT,check=False)
        run('systemctl','start',UNIT,timeout=55);verify_live()
        say('ROLLBACK: OK; original state restored')
        raise
    finally:
        for s,h in handlers.items():signal.signal(s,h)


if __name__=='__main__':
    os.umask(0o077)
    try:
        check_root();a=sys.argv[1:]
        if not a:install()
        elif a==['worker']:worker()
        elif a==['cleanup']:cleanup()
        elif a==['status']:status()
        elif a==['disable']:disable()
        elif a==['enable']:enable_existing()
        elif a==['tv-install']:youtube_set('tv')
        elif a==['tv-disable']:youtube_set('default')
        elif a==['all-install']:youtube_set('all')
        elif a==['all-disable']:youtube_set('tv')
        else:raise RuntimeError('Unknown action')
    except (Exception,KeyboardInterrupt) as e:
        say('ZAPRET ERROR:',str(e) if isinstance(e,RuntimeError) else type(e).__name__);sys.exit(1)
