#!/usr/bin/env python3
"""Safe timer presets; never changes the active VPN node or DNS config."""
import os,re,subprocess,tempfile
from pathlib import Path
import domain_editor
UNITS={'adblock':'hp-vpn-adblock-refresh','subscription':'hp-vpn-subscription-refresh'};DAYS={'Mon','Tue','Wed','Thu','Fri','Sat','Sun'}

def calendar(kind,args):
    if kind=='adblock':
        if set(args)!={'frequency','day','hour','minute'} or args['frequency'] not in ('daily','weekly') or args['day'] not in DAYS or type(args['hour']) is not int or type(args['minute']) is not int or not 0<=args['hour']<=23 or not 0<=args['minute']<=59:raise RuntimeError('Invalid blocklist schedule')
        day=args['day']+' ' if args['frequency']=='weekly' else ''
        return f"{day}*-*-* {args['hour']:02d}:{args['minute']:02d}:00 Europe/Moscow"
    if kind=='subscription':
        if set(args)!={'hours'} or type(args['hours']) is not int or args['hours'] not in (3,6,12,24):raise RuntimeError('Invalid subscription interval')
        values=','.join(f'{h:02d}' for h in range(0,24,args['hours']))
        return f'*-*-* {values}:00:00 Europe/Moscow'
    raise RuntimeError('Unknown timer')

def path(kind):return Path('/etc/systemd/system')/(UNITS[kind]+'.timer')
def state(kind):
    p=path(kind);domain_editor.trusted(p);old=p.read_text();v=[l[11:] for l in old.splitlines() if l.startswith('OnCalendar=')]
    if len(v)!=1 or 'Persistent=true' not in old or 'Unit='+UNITS[kind]+'.service' not in old:raise RuntimeError('Unexpected timer file')
    return v[0]
def apply(kind,args):
    setting=calendar(kind,args);p=path(kind);previous=state(kind);old=p.read_bytes();new=re.sub(rb'(?m)^OnCalendar=.*$',('OnCalendar='+setting).encode(),old)
    if new==old:return
    domain_editor.run('systemd-analyze','calendar',setting)
    with tempfile.TemporaryDirectory(prefix='hp-panel-timer-',dir='/run') as t:
        candidate=Path(t)/p.name;candidate.write_bytes(new);domain_editor.run('systemd-analyze','verify',candidate)
    if p.read_bytes()!=old:raise RuntimeError('Timer changed concurrently')
    active=subprocess.run(['systemctl','is-active','--quiet',p.name],capture_output=True).returncode==0
    b=Path(tempfile.mkdtemp(prefix='hp-panel-timer-',dir='/var/backups'));(b/p.name).write_bytes(old)
    try:
        domain_editor.atomic(p,new,0o644);domain_editor.run('systemctl','daemon-reload')
        if active:domain_editor.run('systemctl','restart',p.name)
        if state(kind)!=setting:raise RuntimeError('Timer verification failed')
    except BaseException:
        domain_editor.atomic(p,old,0o644);domain_editor.run('systemctl','daemon-reload')
        if active:domain_editor.run('systemctl','restart',p.name)
        raise

def parse(kind):
    v=state(kind);m=re.fullmatch(r'(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?\*-\*-\* (\d\d):(\d\d):00(?: Europe/Moscow)?',v)
    if kind=='adblock' and m:return {'frequency':'weekly' if m[1] else 'daily','day':m[1] or 'Sun','hour':int(m[2]),'minute':int(m[3])}
    if kind=='subscription':
        m=re.fullmatch(r'\*-\*-\* ([0-9,]+):00:00(?: Europe/Moscow)?',v)
        if m:
            vals=m[1].split(',');return {'hours':24//len(vals)} if len(vals) in (1,2,4,8) else None
    return None
