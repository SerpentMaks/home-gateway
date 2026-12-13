import json
from pathlib import Path
BUFFERS=Path("/etc/sysctl.d/92-hp-vpn-udp.conf")
say=print
def trusted(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_uid or p.stat().st_mode&0o022:raise RuntimeError('Unsafe file '+str(p))
def put(p,b):
    if p.is_symlink() or p.exists():raise RuntimeError('Already exists: '+str(p))
    with p.open('xb') as f:f.write(b)
    p.chmod(0o644)
def buffers(undo=False):
    limits={k:Path('/proc/sys/net/core')/k for k in ('rmem_max','wmem_max')}
    old={k:int(p.read_text()) for k,p in limits.items()}
    if BUFFERS.exists():
        trusted(BUFFERS)
        if not undo:say('Existing buffer policy retained',old);return
        lines=BUFFERS.read_text().splitlines()
        if not lines[0].startswith('# HP UDP previous '):raise RuntimeError('Unknown sysctl policy')
        prior=json.loads(lines[0].removeprefix('# HP UDP previous '))
        for k,p in limits.items():
            if old[k]==8388608 and 0<int(prior[k])<8388608:p.write_text(str(prior[k]))
        BUFFERS.unlink();return
    if undo:return
    changes=[k for k in old if old[k]<8388608]
    if not changes:say('UDP buffer ceilings sufficient',old);return
    text='# HP UDP previous '+json.dumps(old)+'\n'+''.join('net.core.'+k+' = 8388608\n' for k in changes)
    put(BUFFERS,text.encode())
    try:
        for k in changes:
            limits[k].write_text('8388608')
            if int(limits[k].read_text())!=8388608:raise RuntimeError('Buffer validation failed')
        say('QUIC/UDP ceilings:',old,'increased to at least 8 MiB. No default buffer size change.')
    except BaseException:buffers(True);raise

