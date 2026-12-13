#!/usr/bin/env python3
"""Local, bounded telemetry: no packet files, browsing history or firewall changes."""
import functools
import bisect,collections,concurrent.futures,ctypes,ipaddress,json,os,re,shutil,socket,sqlite3,struct,subprocess,threading,time
from contextlib import contextmanager
from pathlib import Path
STATE=Path('/var/lib/hp-vpn-panel');DB=STATE/'panel.sqlite';IFACE='GW_DEVICE';LAN=ipaddress.IPv4Network('GW_NETWORK');HP='GW_ADDRESS';ROUTER='GW_ROUTER';NET=int(LAN.network_address);MASK=0xffffff00;HPNUM=int(ipaddress.IPv4Address(HP));ROUTERNUM=int(ipaddress.IPv4Address(ROUTER));CENTRAL=Path('/etc/hp-vpn-central/config.json');DNS=Path('/etc/hp-vpn-central/dnsmasq.conf');BLOCK=Path('/etc/hp-vpn-adblock/blocklist.conf')
MAC_RE=re.compile(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}');LIVE={'available':False,'reason':'starting','rates':{},'metrics':{},'drops':0,'at':0};SCAN_LOCK=threading.Lock();LAST_SCAN=0
SCHEMA='''CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY,ip TEXT NOT NULL,name TEXT NOT NULL DEFAULT '',seen REAL NOT NULL DEFAULT 0,state TEXT NOT NULL DEFAULT 'unknown');
CREATE TABLE IF NOT EXISTS traffic(bucket INTEGER NOT NULL,mac TEXT NOT NULL,route TEXT NOT NULL,rx INTEGER NOT NULL,tx INTEGER NOT NULL,PRIMARY KEY(bucket,mac,route));
CREATE TABLE IF NOT EXISTS blocked(bucket INTEGER PRIMARY KEY,count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS measurements(id INTEGER PRIMARY KEY, key TEXT NOT NULL, at REAL NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS measured_at ON measurements(at);
CREATE TABLE IF NOT EXISTS node_prefs(key TEXT PRIMARY KEY,favorite INTEGER NOT NULL DEFAULT 0,latency REAL,tested REAL);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT,at REAL NOT NULL,action TEXT NOT NULL,args TEXT NOT NULL,result TEXT NOT NULL,inverse TEXT,signature TEXT,undone INTEGER NOT NULL DEFAULT 0);'''

@contextmanager
def db():
    c=sqlite3.connect(DB,timeout=8);c.row_factory=sqlite3.Row
    try:
        with c:yield c
    finally:c.close()

def initialize():
    STATE.mkdir(mode=0o700,exist_ok=True)
    if STATE.is_symlink() or STATE.stat().st_uid!=0 or STATE.stat().st_mode&0o077:raise RuntimeError('Unsafe telemetry state directory')
    with db() as c:c.execute('PRAGMA journal_mode=WAL');c.executescript(SCHEMA)
    DB.chmod(0o600)

def run(*a,timeout=5):
    return subprocess.run(a,capture_output=True,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})

@functools.lru_cache(maxsize=512)
def valid_mac(s):return isinstance(s,str) and bool(MAC_RE.fullmatch(s.lower())) and s.lower() not in ('00:00:00:00:00:00','ff:ff:ff:ff:ff:ff')
def valid_ip(s):
    try:return ipaddress.IPv4Address(s) in LAN and s not in (str(LAN.network_address),str(LAN.broadcast_address))
    except (ValueError,TypeError):return False

def neighbors():
    p=run('/usr/sbin/ip','-j','-4','neigh','show','dev',IFACE)
    if p.returncode:return []
    result=[]
    for v in json.loads(p.stdout):
        mac=v.get('lladdr','').lower();ip=v.get('dst','');st=v.get('state',[]);st=[st] if isinstance(st,str) else st
        if valid_mac(mac) and valid_ip(ip):result.append((mac,ip,'reachable' if 'REACHABLE' in st else 'seen' if any(x in st for x in ('STALE','DELAY','PROBE','PERMANENT')) else 'unknown'))
    try:
        mac=Path('/sys/class/net/GW_DEVICE/address').read_text().strip().lower()
        if valid_mac(mac):result.append((mac,HP,'reachable'))
    except OSError:pass
    return result

def remember(c,mac,ip,seen,state):
    c.execute('INSERT INTO devices(mac,ip,seen,state) VALUES(?,?,?,?) ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip,seen=MAX(devices.seen,excluded.seen),state=excluded.state',(mac,ip,seen,state))

def neighbor_sync():
    now=time.time()
    try:n=neighbors()
    except (OSError,ValueError,subprocess.SubprocessError):return
    with db() as c:
        for mac,ip,st in n:remember(c,mac,ip,now if st=='reachable' else 0,st)

def scan():
    global LAST_SCAN
    with SCAN_LOCK:
        if LAST_SCAN and time.monotonic()-LAST_SCAN<30:return
        LAST_SCAN=time.monotonic()
        # Verify actual interface owns the expected subnet before sending a single local probe per IP.
        p=run('/usr/sbin/ip','-j','-4','addr','show','dev',IFACE)
        if p.returncode or not any(a.get('local')==HP and a.get('prefixlen')==24 for v in json.loads(p.stdout) for a in v.get('addr_info',[])):raise RuntimeError('LAN scope differs; scan refused')
        def ping(ip):
            try:return run('/usr/bin/ping','-n','-c','1','-W','1','-I',IFACE,str(ip),timeout=2).returncode==0
            except (OSError,subprocess.SubprocessError):return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:list(ex.map(ping,(a for a in LAN.hosts() if str(a)!=HP)))
        neighbor_sync()

def devices():
    now=time.time();cut=int(now//300)*300-86400
    with db() as c:
        rows=c.execute('SELECT d.*,COALESCE(t.rx,0) rx,COALESCE(t.tx,0) tx FROM devices d LEFT JOIN (SELECT mac,SUM(rx) rx,SUM(tx) tx FROM traffic WHERE bucket>=? GROUP BY mac)t USING(mac) ORDER BY d.seen DESC LIMIT 512',(cut,)).fetchall()
    out=[]
    for r in rows:
        ip=r['ip'];name=r['name'] or ('HP-сервер' if ip==HP else 'Роутер' if ip==ROUTER else 'Устройство '+ip)
        status='online' if now-r['seen']<=120 else 'recent' if r['seen'] and now-r['seen']<=86400 else 'unknown'
        out.append(dict(mac=r['mac'],ip=ip,name=name,seen=r['seen'] or None,status=status,rx=r['rx'],tx=r['tx'],infrastructure=ip in (HP,ROUTER)))
    return out

def rename(mac,name):
    if not valid_mac(mac) or not isinstance(name,str) or len(name)>64 or any(not c.isprintable() for c in name):raise RuntimeError('Invalid device name')
    with db() as c:
        cur=c.execute('UPDATE devices SET name=? WHERE mac=?',(name.strip(),mac.lower()))
        if not cur.rowcount:raise RuntimeError('Device not found')

def prefs():
    with db() as c:return {r['key']:dict(r) for r in c.execute('SELECT * FROM node_prefs')}
def favorite(key,value):
    with db() as c:c.execute('INSERT INTO node_prefs(key,favorite) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET favorite=excluded.favorite',(key,int(value)))
def measure(key,data):
    now=time.time()
    with db() as c:
        c.execute('INSERT INTO measurements(key,at,data) VALUES(?,?,?)',(key,now,json.dumps(data)))
        c.execute('DELETE FROM measurements WHERE at<?',(now-30*86400,))
def recent():
    now=time.time();result={}
    with db() as c:
        for x in c.execute('SELECT key,at,data FROM measurements ORDER BY id DESC'):
            d=json.loads(x['data']);v=result.setdefault(x['key'],dict(d,at=x['at'],passes=0,tries=0))
            if x['at']>=now-86400:
                v['passes']+=int(bool(d.get('ok')));v['tries']+=1
    return result
def tested(key,ms):
    with db() as c:c.execute('INSERT INTO node_prefs(key,latency,tested) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET latency=excluded.latency,tested=excluded.tested',(key,ms,time.time()))
def record(action,args,result,inverse=None,signature=None,undo_id=None):
    with db() as c:
        c.execute('INSERT INTO history(at,action,args,result,inverse,signature) VALUES(?,?,?,?,?,?)',(time.time(),action,json.dumps(args,ensure_ascii=True),result,json.dumps(inverse) if inverse else None,signature));c.execute('DELETE FROM history WHERE id NOT IN(SELECT id FROM history ORDER BY id DESC LIMIT 250)')
        if undo_id and result=='done':c.execute('UPDATE history SET undone=1 WHERE id=?',(undo_id,))
def history():
    with db() as c:r=c.execute('SELECT * FROM history ORDER BY id DESC LIMIT 70').fetchall()
    return [dict(id=x['id'],at=x['at'],action=x['action'],args=json.loads(x['args']),result=x['result'],undoable=bool(x['inverse']) and not x['undone'],undone=bool(x['undone'])) for x in r]
def undo_record(id):
    with db() as c:
        r=c.execute('SELECT * FROM history WHERE id=? AND result=\'done\' AND inverse IS NOT NULL AND undone=0',(id,)).fetchone()
        latest=c.execute('SELECT id FROM history WHERE result=\'done\' AND inverse IS NOT NULL AND undone=0 ORDER BY id DESC LIMIT 1').fetchone()
    if not r or not latest or latest['id']!=id:raise RuntimeError('Only the latest reversible change can be undone')
    return json.loads(r['inverse']),r['signature']

class Filter(ctypes.Structure):_fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint32)]
class Program(ctypes.Structure):_fields_=[('len',ctypes.c_ushort),('filter',ctypes.POINTER(Filter))]
def bpf():
    # Tiny label assembler. Capture 34 bytes for client-side IPv4 accounting,
    # and max 768 bytes only for local DNS responses from HP (UDP/53).
    p=[];labels={}
    def label(n):labels[n]=len(p)
    def ins(code,k,jt=None,jf=None):p.append((code,k,jt,jf))
    ins(0x28,12);ins(0x15,0x0800,'src','drop');label('src');ins(0x20,26);ins(0x15,HPNUM,'dns','not_hp');label('not_hp');ins(0x15,ROUTERNUM,'drop','srcnet');label('srcnet');ins(0x54,MASK);ins(0x15,NET,'out','in');label('out');ins(0x20,30);ins(0x54,MASK);ins(0x15,NET,'drop','header');label('in');ins(0x20,30);ins(0x15,HPNUM,'drop','dst_router');label('dst_router');ins(0x15,ROUTERNUM,'drop','dstnet');label('dstnet');ins(0x54,MASK);ins(0x15,NET,'header','drop');label('dns');ins(0x30,23);ins(0x15,17,'dnsport','drop');label('dnsport');ins(0xb1,14);ins(0x48,14);ins(0x15,53,'dnscap','drop');label('header');ins(0x06,34);label('dnscap');ins(0x06,768);label('drop');ins(0x06,0)
    return [(code,0 if jt is None else labels[jt]-i-1,0 if jf is None else labels[jf]-i-1,k) for i,(code,k,jt,jf) in enumerate(p)]
def attach(s):
    a=bpf();f=(Filter*len(a))(*(Filter(*v) for v in a));prog=Program(len(f),f);lib=ctypes.CDLL(None,use_errno=True)
    if lib.setsockopt(s.fileno(),socket.SOL_SOCKET,26,ctypes.byref(prog),ctypes.sizeof(prog)):raise OSError(ctypes.get_errno(),'Header filter unavailable')

@functools.lru_cache(maxsize=256)
def macstr(b):return b.hex(':')
@functools.lru_cache(maxsize=256)
def ipstr(ip):return str(ipaddress.IPv4Address(ip))
def packet(f):
    if len(f)<34 or f[12:14]!=b'\x08\x00' or f[14]>>4!=4:return None
    total=struct.unpack_from('!H',f,16)[0];src,dst=struct.unpack_from('!II',f,26)
    if total<20:return None
    if src==HPNUM and dst&MASK==NET and f[23]==17:
        off=14+(f[14]&15)*4
        if len(f)>=off+20 and struct.unpack_from('!H',f,off)[0]==53:return ('dns',f[off+8:],None,None,None)
    if src&MASK==NET and dst&MASK!=NET and src not in (HPNUM,ROUTERNUM):return ('tx',macstr(f[6:12]),src,dst,total)
    if dst&MASK==NET and src&MASK!=NET and dst not in (HPNUM,ROUTERNUM):return ('rx',macstr(f[:6]),dst,src,total)
    return None

def blocked_name(data):
    if len(data)<17 or data[2]&128==0 or data[3]&15!=3 or struct.unpack_from('!H',data,4)[0]!=1:return None
    p=12;labels=[]
    while p<len(data):
        n=data[p];p+=1
        if n==0:
            name='.'.join(labels).lower();return name if name and len(name)<=253 else None
        if n>63 or p+n>len(data):return None
        try:s=data[p:p+n].decode('ascii')
        except UnicodeDecodeError:return None
        if not re.fullmatch(r'[A-Za-z0-9_-]+',s):return None
        labels.append(s);p+=n
    return None

def rules():
    c=json.loads(CENTRAL.read_text());clients={int(ipaddress.IPv4Address(x)) for x in c['clients']};ranges=[ipaddress.IPv4Network(x,strict=False) for x in c['vpn_networks']+[c['fake_pool']]+[str(x)+'/32' for x in c.get('test_vpn_ips',[])]]
    ranges=list(ipaddress.collapse_addresses(ranges));starts=[int(x.network_address) for x in ranges];ends=[int(x.broadcast_address) for x in ranges];return clients,starts,ends

def route(ip,starts,ends):
    i=bisect.bisect_right(starts,ip)-1;return 'vpn' if i>=0 and ip<=ends[i] else 'direct'
def stamp(path):
    try:
        v=path.stat();return v.st_ino,v.st_size,v.st_mtime_ns,v.st_ctime_ns
    except FileNotFoundError:return None
def block_domains():return cached_blocks(stamp(DNS),stamp(BLOCK))
@functools.lru_cache(maxsize=1)
def cached_blocks(dns_stamp,block_stamp):
    if 'conf-file='+str(BLOCK) not in DNS.read_text().splitlines():return set()
    return {l[9:-1] for l in BLOCK.read_text().splitlines() if l.startswith('address=/') and l.endswith('/')}
def suffix_hit(name,values):
    parts=name.split('.');return any('.'.join(parts[i:]) in values for i in range(len(parts)-1))
def cpu_times():
    a=[int(x) for x in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]];return sum(a),sum(a[3:5])
def metrics(old):
    try:
        t,i=cpu_times();cpu=100*(1-(i-old[1])/max(1,t-old[0])) if old else None;mem={k.split(':')[0]:int(k.split()[1])*1024 for k in Path('/proc/meminfo').read_text().splitlines() if len(k.split())>=2 and k.split()[1].isdigit()};disk=shutil.disk_usage('/');temper=[]
        for p in list(Path('/sys/class/thermal').glob('thermal_zone*/temp'))+list(Path('/sys/class/hwmon').glob('hwmon*/temp*_input')):
            try:
                v=float(p.read_text())/1000
                if 0<v<120:temper.append(v)
            except (OSError,ValueError):pass
        return {'cpu':round(max(0,min(100,cpu)),1) if cpu is not None else None,'ramUsed':mem['MemTotal']-mem['MemAvailable'],'ramTotal':mem['MemTotal'],'diskUsed':disk.used,'diskTotal':disk.total,'temp':round(max(temper),1) if temper else None},(t,i)
    except (OSError,ValueError,KeyError):return {},None

def collect():
    global LIVE
    pending=collections.defaultdict(lambda:[0,0]);hosts={};hits=collections.Counter()
    flush_at=time.monotonic()+5
    s=None;error=None;counts=collections.defaultdict(lambda:[0,0]);seen={};blocked=0;prev_cpu=None;drops=0;last=time.monotonic();last_refresh=0;last_neigh=0;last_prune=0;clients=set();starts=[];ends=[];blocked_set=set()
    try:
        s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));attach(s);s.bind((IFACE,3));s.settimeout(.2);s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1024*1024)
    except (OSError,AttributeError) as e:
        if s:s.close()
        s=None;error=type(e).__name__
    while True:
        now=time.monotonic()
        if now-last_refresh>=15:
            try:clients,starts,ends=rules();blocked_set=block_domains();last_refresh=now
            except (OSError,ValueError,KeyError):last_refresh=now
        if s:
            try:f=s.recv(768);x=packet(f)
            except socket.timeout:x=None
            except OSError:s.close();s=None;error='capture lost';x=None
            if x:
                kind,mac,ip,remote,n=x
                if kind=='dns':
                    name=blocked_name(mac)
                    if name and suffix_hit(name,blocked_set):blocked+=1
                elif ip in clients and valid_mac(mac):
                    seen[mac]=ipstr(ip);v=counts[(mac,route(remote,starts,ends))];v[0 if kind=='rx' else 1]+=n
        else:time.sleep(.2)
        now=time.monotonic()
        if now-last<5:continue
        elapsed=now-last;last=now;wall=time.time();bucket=int(wall//300)*300;rate={'direct_rx':0,'direct_tx':0,'vpn_rx':0,'vpn_tx':0}
        try:
            for mac,ip in seen.items():hosts[mac]=(ip,wall)
            for (mac,r),(rx,tx) in counts.items():
                item=pending[bucket,mac,r];item[0]+=rx;item[1]+=tx
                rate[r+'_rx']+=rx*8/elapsed/1e6;rate[r+'_tx']+=tx*8/elapsed/1e6
            if blocked:hits[bucket]+=blocked
            if now>=flush_at:
                with db() as c:
                    for mac,(ip,ts) in hosts.items():remember(c,mac,ip,ts,'traffic')
                    c.executemany('INSERT INTO traffic VALUES(?,?,?,?,?) ON CONFLICT(bucket,mac,route) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx',((*k,*v) for k,v in pending.items()))
                    c.executemany('INSERT INTO blocked VALUES(?,?) ON CONFLICT(bucket) DO UPDATE SET count=count+excluded.count',hits.items())
                    if now-last_prune>3600:
                        c.execute('DELETE FROM traffic WHERE bucket<?',(bucket-31*86400,));c.execute('DELETE FROM blocked WHERE bucket<?',(bucket-31*86400,));last_prune=now
                pending.clear();hosts.clear();hits.clear();flush_at=now+30
            if s:
                try:_,d=struct.unpack('II',s.getsockopt(263,6,8));drops+=d
                except OSError:pass
            m,prev_cpu=metrics(prev_cpu);LIVE={'available':s is not None,'reason':error,'rates':rate,'metrics':m,'drops':drops,'at':wall}
            if now-last_neigh>=30:neighbor_sync();last_neigh=now
        except Exception:LIVE={'available':False,'reason':'telemetry storage unavailable','rates':{},'metrics':{},'drops':drops,'at':wall}
        finally:counts.clear();seen.clear();blocked=0

def summary():
    wall=time.time();end=int(wall//300)*300;start=end-86400
    with db() as c:
        rows=c.execute('SELECT bucket,route,SUM(rx) rx,SUM(tx) tx FROM traffic WHERE bucket>=? GROUP BY bucket,route ORDER BY bucket',(start,)).fetchall();b=c.execute('SELECT COALESCE(SUM(count),0) n FROM blocked WHERE bucket>=?',(start,)).fetchone()['n']
    values={};totals={'direct':0,'vpn':0}
    for r in rows:
        v=values.setdefault(r['bucket'],{'at':r['bucket'],'direct':0,'vpn':0,'rx':0,'tx':0});n=r['rx']+r['tx'];v[r['route']]+=n;v['rx']+=r['rx'];v['tx']+=r['tx'];totals[r['route']]+=n
    return {**LIVE,'devices':devices(),'totals':totals,'history':[values.get(t,{'at':t,'direct':0,'vpn':0,'rx':0,'tx':0}) for t in range(start,end+1,300)],'blocked24h':b}
