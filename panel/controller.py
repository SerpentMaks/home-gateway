#!/usr/bin/env python3
"""Root-only Unix RPC controller. No network listener and no arbitrary commands."""
import concurrent.futures,hashlib,json,os,pwd,re,runpy,socket,socketserver,struct,subprocess,threading,time,uuid,signal
from pathlib import Path
import domain_editor,telemetry,schedules
BASE=Path(__file__).resolve().parent; SCRIPTS=BASE/'scripts'; SOCK='/run/hp-vpn-panel-control/control.sock'
POLICY=Path('/etc/hp-vpn-policy/policy.json');CORE=Path('/etc/hp-vpn-core/config.json');CENTRAL=Path('/etc/hp-vpn-central/config.json');DNS=Path('/etc/hp-vpn-central/dnsmasq.conf')
NODES=Path('/var/lib/hp-vpn-nodes/nodes.txt');SUB_STATUS=NODES.parent/'refresh-status.json';AD=Path('/etc/hp-vpn-adblock');MANAGER=Path('/usr/local/lib/hp-zapret2-managed.py');TV_PROFILE=Path('/etc/hp-zapret2-tv-profile.json')
UNIT_MAP={'gateway':'hp-vpn-central.service','vpn':'hp-vpn-core.service','dns':'hp-vpn-central-dns.service','zapret':'hp-zapret2.service','adTimer':'hp-vpn-adblock-refresh.timer','subTimer':'hp-vpn-subscription-refresh.timer'}
MAX=1024*1024;UID=pwd.getpwnam('hp-vpn-panel').pw_uid;GROUP=pwd.getpwnam('hp-vpn-panel').pw_gid
IMPORTER=runpy.run_path(str(SCRIPTS/'vpn-pilot-select.py'));ADMOD=runpy.run_path(str(SCRIPTS/'vpn-gateway-adblock.py'))
POOL=concurrent.futures.ThreadPoolExecutor(max_workers=1);LOCK=threading.Lock();JOB=None

def read_json(path):return json.loads(path.read_text(encoding='utf-8'))
def maybe_json(path):
    try:return read_json(path)
    except (OSError,ValueError):return {}
def unit(name):
    p=subprocess.run(['/usr/bin/systemctl','show',name,'-p','ActiveState','-p','UnitFileState','-p','NextElapseUSecRealtime'],capture_output=True,text=True,timeout=4,env={**os.environ,'LC_ALL':'C'})
    v=dict(x.split('=',1) for x in p.stdout.splitlines() if '=' in x);return {'state':v.get('ActiveState','unknown'),'enabled':v.get('UnitFileState') in ('enabled','enabled-runtime'),'next':v.get('NextElapseUSecRealtime','')}
def safe_meta(path,keys):
    v=maybe_json(path);return {k:v[k] for k in keys if k in v and isinstance(v[k],(str,int,float,bool,type(None)))}
def catalogue():
    if NODES.is_symlink() or not NODES.is_file() or NODES.stat().st_size>10_000_000:raise RuntimeError('Saved node catalogue unavailable')
    raw=NODES.read_bytes();ls=[x for x in raw.decode('utf-8').splitlines() if x.strip()]
    if len(ls)>10000:raise RuntimeError('Too many node records')
    return ls,hashlib.sha256(raw).hexdigest()
def clean_label(x):
    x=''.join(c for c in x if c.isprintable());x=re.sub(r'\b(?:https?|vless|vmess|hysteria2|hy2|trojan|ss)://\S+','[redacted]',x,flags=re.I)
    return x[:180]
def usable_profile(profile):
    import ipaddress
    s=profile['settings']
    host=(s['vnext'][0] if profile['protocol']=='vless' else s)['address'].lower().rstrip('.')
    if not host or host=='localhost' or host.endswith(('.localhost','.local','.invalid')):return False
    try:return ipaddress.ip_address(host).is_global
    except ValueError:return True

def fast_range(names):
    """Return one unambiguous half-open interval of nodes between section labels."""
    import unicodedata
    def norm(s):
        s=re.sub(r'\s*\[[^][]* / [^][]* / [^][]*\]\s*$', '',s)
        return re.sub(r'[^а-яa-z0-9]','',unicodedata.normalize('NFKC',s).casefold().replace('ё','е'))
    keys=[norm(n) for n in names]
    starts=[i for i,k in enumerate(keys,1) if re.fullmatch(r'(?:быстр|скоростн)[а-я]*(?:серверы|узлы)?(?:до)?10(?:гбит|гигабит|гб|gbps|gbit|gb)(?:с|сек|s)?',k)]
    ends=[i for i,k in enumerate(keys,1) if re.fullmatch(r'(?:для)?моб(?:ильн[а-я]*)?оператор[а-я]*',k)]
    if len(starts)!=1 or len(ends)!=1 or starts[0]+1>=ends[0]:return None
    return starts[0]+1,ends[0]

def nodes():
    ls,rev=catalogue();out=[];cfg=read_json(CORE);preferences=telemetry.prefs();results=telemetry.recent()
    active={x['tag']:x for x in cfg['outbounds']}
    names=[clean_label(IMPORTER['profile_metadata'](line)) for line in ls]
    block=fast_range(names)
    tags={'default':'ordinary-vpn',**domain_editor.ROUTE_TAGS}
    for i,line in enumerate(ls,1):
        chosen=[];supported=False
        try:
            p=IMPORTER['build_outbound'](line);supported=usable_profile(p)
            for key,tag in tags.items():
                target=active.get(tag,active['ordinary-vpn'])
                if dict(p,tag=target['tag'])==target:chosen.append(key)
        except Exception:pass
        key=node_key(line);pref=preferences.get(key,{});quality=results.get(key)
        if block and i in (block[0]-1,block[1]):supported=False
        out.append({'id':i,'name':names[i-1],'supported':supported,'active':'default' in chosen,'groups':chosen,
                    'fast':bool(block and block[0]<=i<block[1]),'favorite':bool(pref.get('favorite')),
                    'latency':quality.get('https') if quality else None,'quality':quality,'tested':quality['at'] if quality else None})
    return {'revision':rev,'nodes':out,'fastRange':block,'pinned':[k for k,t in tags.items() if t in active],
            'coverage':{k:len(v) for k,v in domain_editor.route_domains(read_json(POLICY)).items()}}
def counters():
    path=Path('/sys/class/net/GW_DEVICE/statistics');out={}
    for k in ('rx_bytes','tx_bytes','rx_packets','tx_packets'):
        try:out[k]=int((path/k).read_text())
        except (OSError,ValueError):pass
    return out
def gateway():
    p=read_json(POLICY);g=p['groups'];cfg=read_json(CENTRAL);a=maybe_json(AD/'metadata.json');profile=maybe_json(TV_PROFILE)
    mode='all' if profile.get('client')=='all-authorized-lan' else 'tv' if profile.get('client')=='GW_SAMPLE' else 'default'
    services={k:unit(v) for k,v in UNIT_MAP.items()};status={'time':time.time(),'services':services,'clientCount':len(cfg['clients']),'mode':mode,'vpnFailure':g['general_vpn'].get('on_failure'),'policyRevision':p['revision'],'vpnGroups':domain_editor.visible_groups(p),'directGroups':{k:{'domains':v['domains']} for k,v in g['direct']['services'].items()},'traffic':counters()}
    status['adblock']={'enabled':ADMOD['LINE'] in DNS.read_text().splitlines(),'count':a.get('count',0),'skipped':a.get('skipped',0),'allow':[x.strip() for x in (AD/'allowlist.txt').read_text().splitlines() if x.strip()],'refresh':safe_meta(AD/'refresh-status.json',('time_utc','result','old_count','new_count','changed'))}
    status['subscription']=safe_meta(SUB_STATUS,('time_utc','result','old_count','new_count','changed','provider_interval_hours'));status['nodeCount']=len(catalogue()[0]);status['uptime']=int(float(Path('/proc/uptime').read_text().split()[0]));status['schedules']={}
    for kind in ('adblock','subscription'):
        try:status['schedules'][kind]=schedules.parse(kind)
        except (OSError,RuntimeError,ValueError):status['schedules'][kind]=None
    return status

def valid_domain(x):
    if not isinstance(x,str) or len(x)>253:raise RuntimeError('Invalid domain')
    return ADMOD['domain'](x.strip())
def validate(action,args):
    if not isinstance(args,dict):raise RuntimeError('Invalid parameters')
    if action=='node.fast':
        if set(args)!={'revision'} or not isinstance(args['revision'],str) or not re.fullmatch('[a-f0-9]{64}',args['revision']):raise RuntimeError('Invalid revision')
    elif action in ('node.test','node.switch','node.favorite'):
        extra={'group'} if action=='node.switch' and 'group' in args else set()
        if extra and args['group'] not in ('default','ai','meta'):raise RuntimeError('Invalid VPN group')
        low=0 if extra and args['group']=='meta' else 1
        if set(args)!= ({'id','revision','favorite'} if action=='node.favorite' else {'id','revision'}|extra) or type(args['id']) is not int or not low<=args['id']<=10000 or not isinstance(args['revision'],str) or not re.fullmatch('[a-f0-9]{64}',args['revision']):raise RuntimeError('Invalid node selection')
        if action=='node.favorite' and type(args['favorite']) is not bool:raise RuntimeError('Invalid favorite state')
    elif action in ('domain.add','domain.remove'):
        if set(args)!= {'group','domain'} or not domain_editor.valid_group(args['group']):raise RuntimeError('Invalid domain group')
        args={'group':args['group'],'domain':valid_domain(args['domain'])}
    elif action=='domain.group.create':
        if set(args)!={'name'}:raise RuntimeError('Invalid group parameters')
        args={'name':domain_editor.group_label(args['name'])}
    elif action=='domain.group.rename':
        if set(args)!={'group','name'} or not domain_editor.valid_group(args['group']):raise RuntimeError('Invalid domain group')
        args={'group':args['group'],'name':domain_editor.group_label(args['name'])}
    elif action=='zapret.mode':
        if set(args)!= {'mode'} or args['mode'] not in ('default','tv','all'):raise RuntimeError('Invalid Zapret mode')
    elif action in ('adblock.allow','adblock.unallow','site.check'):
        if set(args)!= {'domain'}:raise RuntimeError('Invalid exception')
        args={'domain':valid_domain(args['domain'])}
    elif action in ('schedule.adblock','schedule.subscription'):
        schedules.calendar(action.split('.')[1],args)
    elif action=='device.rename':
        if set(args)!={'mac','name'} or not telemetry.valid_mac(args['mac']) or not isinstance(args['name'],str) or len(args['name'])>64:raise RuntimeError('Invalid device label')
    elif action=='history.undo':
        if set(args)!={'id'} or type(args['id']) is not int or args['id']<=0:raise RuntimeError('Invalid history entry')
    elif action in ('zapret.enable','zapret.disable','adblock.enable','adblock.disable','adblock.update','adblock.timerOn','adblock.timerOff','sub.refresh','sub.timerOn','sub.timerOff','device.scan'):
        if args:raise RuntimeError('Unexpected parameters')
    else:raise RuntimeError('Unsupported operation')
    return args

def safe_log(line):
    line=clean_label(line.strip())
    # Never publish credentials, raw URI data or arbitrary config dumps.
    if re.search(r'(password|secret|authorization|bearer|token|private.?key|uuid|://)',line,re.I):return '[redacted]'
    return line

def node_key(line):return hashlib.sha256(line.encode()).hexdigest()

def selected_node_key():
    active=read_json(CORE)['outbounds'][0];ls,_=catalogue()
    for line in ls:
        try:
            o=IMPORTER['build_outbound'](line);o['tag']='ordinary-vpn'
            if o==active:return node_key(line)
        except Exception:pass
    return None

def node_args(key):
    ls,rev=catalogue()
    for i,line in enumerate(ls,1):
        if node_key(line)==key:return {'id':i,'revision':rev}
    raise RuntimeError('Previous VPN node is no longer in subscription; undo unavailable')

def signature():
    # Compare entire relevant configuration fingerprints before undo; no saved secret contents.
    h=hashlib.sha256()
    for p in (CORE,POLICY,DNS,TV_PROFILE,AD/'allowlist.txt',schedules.path('adblock'),schedules.path('subscription')):
        h.update(hashlib.sha256(p.read_bytes()).digest() if p.is_file() else b'missing')
    for k in ('zapret','adTimer','subTimer'):
        u=unit(UNIT_MAP[k]);h.update(str((u['state'],u['enabled'])).encode())
    return h.hexdigest()

def inverse_for(action,args):
    result=None
    if action=='node.switch':
        if args.get('group','default')!='default' or not any(o['tag']=='ai-vpn' for o in read_json(CORE)['outbounds']):return None
        key=selected_node_key()
        if key:result={'action':'node.switch','nodeKey':key}
    elif action in ('domain.add','domain.remove'):
        result={'action':'domain.remove' if action.endswith('add') else 'domain.add','args':args}
    elif action=='zapret.mode':
        p=maybe_json(TV_PROFILE);mode='all' if p.get('client')=='all-authorized-lan' else 'tv' if p.get('client')=='GW_SAMPLE' else 'default'
        if mode!=args['mode']:result={'action':action,'args':{'mode':mode}}
    elif action in ('adblock.allow','adblock.unallow'):
        old=args['domain'] in (AD/'allowlist.txt').read_text().splitlines();want=action=='adblock.allow'
        if old!=want:result={'action':'adblock.allow' if old else 'adblock.unallow','args':args}
    elif action in ('schedule.adblock','schedule.subscription'):
        prev=schedules.parse(action.split('.')[1])
        if prev and prev!=args:result={'action':action,'args':prev}
    else:
        toggles={'zapret.enable':('zapret','zapret.enable','zapret.disable',True),'zapret.disable':('zapret','zapret.enable','zapret.disable',False),'adblock.timerOn':('adTimer','adblock.timerOn','adblock.timerOff',True),'adblock.timerOff':('adTimer','adblock.timerOn','adblock.timerOff',False),'sub.timerOn':('subTimer','sub.timerOn','sub.timerOff',True),'sub.timerOff':('subTimer','sub.timerOn','sub.timerOff',False)}
        if action in toggles:
            u,on,off,want=toggles[action];old=unit(UNIT_MAP[u])['enabled']
            if old!=want:result={'action':on if old else off,'args':{}}
        elif action in ('adblock.enable','adblock.disable'):
            old=ADMOD['LINE'] in DNS.read_text().splitlines();want=action=='adblock.enable'
            if old!=want:result={'action':'adblock.enable' if old else 'adblock.disable','args':{}}
    return result

def diagnostic(d):
    p=read_json(POLICY)['groups'];matched=[]
    for key,group in p['general_vpn']['services'].items():
        matched.extend((x,key) for x in group['domains'] if d==x or d.endswith('.'+x))
    zap=any(d==x or d.endswith('.'+x) for x in ADMOD['ZAPRET']);blocked=telemetry.suffix_hit(d,telemetry.block_domains());start=time.monotonic();dns=ADMOD['query'](d)
    mode='VPN' if matched else 'DNS_BLOCK' if blocked else 'ZAPRET' if zap and unit(UNIT_MAP['zapret'])['state']=='active' else 'DIRECT'
    return {'domain':d,'route':mode,'matched':[x for x,_ in matched],'dns':dns,'dnsMs':round((time.monotonic()-start)*1000),'expected': 'FAKE' if matched else 'DNS-RCODE-3' if blocked else 'PUBLIC','note':'DNS only; no site login or HTTP requests'}

def log_job(job,s):
    with LOCK:job['log'].append(safe_log(str(s)));job['log']=job['log'][-100:]

def perform(action,args,job):
    if action=='node.fast':
        data=nodes()
        if args['revision']!=data['revision'] or not data['fastRange']:raise RuntimeError('Fast group missing or changed')
        targets=[n for n in data['nodes'] if n['fast'] and n['supported']]
        if not targets:raise RuntimeError('No supported profiles')
        successes=0
        for pos,n in enumerate(targets,1):
            if catalogue()[1]!=args['revision']:raise RuntimeError('Subscription changed. Reload the list.')
            log_job(job,f"Проверка {pos}/{len(targets)} · № {n['id']}")
            try:
                perform('node.test',{'id':n['id'],'revision':args['revision']},job)
                successes+=1
            except RuntimeError as err:
                log_job(job,str(err))
                if 'Operation did not complete successfully' not in str(err):raise
        log_job(job,f'Успешно {successes} из {len(targets)}. Узлы не переключались.')
        if not successes:raise RuntimeError('No successful tests')
        return
    if action=='device.scan':telemetry.scan();log_job(job,'Local neighbor scan completed.');return
    if action=='device.rename':telemetry.rename(args['mac'],args['name']);return
    if action=='site.check':
        result=diagnostic(args['domain'])
        with LOCK:job['data']=result
        log_job(job,'DNS result: '+result['dns']);return
    if action=='node.favorite':
        ls,rev=catalogue()
        if rev!=args['revision'] or args['id']>len(ls):raise RuntimeError('Catalogue changed; reload nodes')
        telemetry.favorite(node_key(ls[args['id']-1]),args['favorite']);return
    if action.startswith('schedule.'):
        schedules.apply(action.split('.')[1],args);log_job(job,'Timer schedule saved; active VPN node unchanged.');return
    flag=None;must=None;seconds=300;test_key=None
    if action in ('domain.add','domain.remove'):
        cmd=[BASE/'domain_editor.py',action.split('.')[1],args['group'],args['domain']];must='VPN DOMAIN CHANGE: OK'
    elif action in ('domain.group.create','domain.group.rename'):
        operation='group-create' if action.endswith('.create') else 'group-rename'
        cmd=[BASE/'domain_editor.py',operation,args.get('group',''),args['name']]
        must='VPN DOMAIN CHANGE: OK'
    elif action in ('node.test','node.switch'):
        ls,rev=catalogue()
        if rev!=args['revision'] or args['id']>len(ls):raise RuntimeError('Catalogue changed; reload nodes')
        test_key=node_key(ls[args['id']-1]) if args['id'] else None;cmd=[SCRIPTS/'vpn-gateway-switch-node.py','--id',str(args['id']),'--catalogue-sha',rev]
        if args['id']:
            block=fast_range([clean_label(IMPORTER['profile_metadata'](line)) for line in ls])
            if block and args['id'] in (block[0]-1,block[1]):raise RuntimeError('Subscription heading')
            try:eligible=usable_profile(IMPORTER['build_outbound'](ls[args['id']-1]))
            except Exception:eligible=False
            if not eligible:raise RuntimeError('Unsupported profile or subscription heading')
        if action=='node.test':cmd+=['--test-only'];must='NODE TEST: OK; active node unchanged'
        else:cmd+=['--group',args.get('group','default')];flag='SWITCH\n';must='VPN NODE SWITCH: OK'
    elif action=='zapret.mode':
        cmd=[SCRIPTS/'vpn-gateway-zapret2-permanent.py',{'all':'all-install','tv':'tv-install','default':'tv-disable'}[args['mode']]];flag='ENABLE\n'
    elif action in ('zapret.enable','zapret.disable'):cmd=[MANAGER,action.split('.')[1]]
    elif action.startswith('adblock.'):
        command={'timerOn':'auto-enable','timerOff':'auto-disable'}.get(action.split('.')[1],action.split('.')[1]);cmd=[SCRIPTS/'vpn-gateway-adblock.py',command]
        if 'domain' in args:cmd.append(args['domain'])
    elif action.startswith('sub.'):
        cmd=[SCRIPTS/'vpn-gateway-subscription-refresh.py',{'refresh':'refresh','timerOn':'enable','timerOff':'disable'}[action.split('.')[1]]]
    else:raise RuntimeError('Unsupported operation')
    domain_editor.trusted(Path(cmd[0]));p=subprocess.Popen(['/usr/bin/python3',*[str(a) for a in cmd]],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env={**os.environ,'LC_ALL':'C','PYTHONUNBUFFERED':'1'})
    try:output,_=p.communicate(input=flag,timeout=seconds)
    except subprocess.TimeoutExpired:
        p.terminate()
        try:output,_=p.communicate(timeout=30)
        except subprocess.TimeoutExpired:p.kill();output,_=p.communicate()
        raise RuntimeError('Operation exceeded deadline; inspect gateway status')
    metric=None
    for ln in output.splitlines():
        if ln.startswith('QUALITY '):metric=json.loads(ln[8:])
        else:log_job(job,ln)
    if action=='node.test' and test_key and 'Subscription catalogue changed' not in output:
        telemetry.measure(test_key,metric or {'ok':False,'error':'Проверка не завершена'})
        if metric:log_job(job,f"HTTPS {metric['https']} ms · UDP {metric['udp']}/8 · ↓ {metric['down']} ↑ {metric['up']} Mbit/s")
    if test_key and ('Temporary node still running' in output or 'Unexpected firewall state' in output or 'Unexpected existing core' in output or 'HP direct baseline unavailable' in output):
        raise RuntimeError('Shared test prerequisite failed, stopping batch')
    if p.returncode or (must and must not in output):raise RuntimeError('Operation did not complete successfully')

def execute(action,args,job):
    inverse=None;sig=None;undo_id=None;result='failed'
    try:
        if action=='history.undo':
            undo_id=args['id'];inv,expected=telemetry.undo_record(undo_id)
            if signature()!=expected:raise RuntimeError('Configuration changed since this operation; unsafe undo refused')
            actual=inv['action'];parameters=node_args(inv['nodeKey']) if 'nodeKey' in inv else inv['args'];perform(actual,validate(actual,parameters),job)
        else:
            inverse=inverse_for(action,args);perform(action,args,job)
        result='done'
        if inverse:sig=signature()
    except Exception as e:log_job(job,str(e) if isinstance(e,(RuntimeError,ValueError)) else type(e).__name__)
    finally:
        try:telemetry.record(action,args,result,inverse if result=='done' and sig else None,sig,undo_id)
        except Exception:log_job(job,'History storage unavailable; inspect actual state.')
        with LOCK:job['state']=result;job['finished']=time.time()

def dispatch(req):
    global JOB
    if not isinstance(req,dict):raise RuntimeError('Invalid request')
    op=req.get('op')
    if op=='status':return gateway()
    if op=='nodes':return nodes()
    if op=='telemetry':return telemetry.summary()
    if op=='history':return telemetry.history()
    if op=='job':
        with LOCK:return json.loads(json.dumps(JOB)) if JOB else None
    if op=='action':
        action=req.get('action');args=validate(action,req.get('args'))
        with LOCK:
            if JOB and JOB['state']=='running':raise RuntimeError('Another operation is already running')
            JOB={'id':str(uuid.uuid4()),'action':action,'state':'running','log':[],'started':time.time()};job=JOB
            POOL.submit(execute,action,args,job);return {'id':job['id']}
    raise RuntimeError('Unknown request')

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(15);_,uid,_=struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid not in (0,UID):return
        try:
            line=self.rfile.readline(16385)
            if not line or len(line)>16384:raise RuntimeError('Request too large')
            res={'ok':True,'data':dispatch(json.loads(line))}
        except Exception as e:res={'ok':False,'error':str(e)[:200] if isinstance(e,(RuntimeError,ValueError)) else type(e).__name__}
        b=json.dumps(res,ensure_ascii=True,separators=(',',':')).encode()+b'\n'
        if len(b)>MAX:b=b'{"ok":false,"error":"Response too large"}\n'
        self.wfile.write(b)
class Server(socketserver.ThreadingUnixStreamServer):daemon_threads=True

def main():
    os.umask(0o077)
    if os.geteuid()!=0 or socket.gethostname()!='GW_HOSTNAME':raise RuntimeError('Expected HP root')
    telemetry.initialize();threading.Thread(target=telemetry.collect,daemon=True,name='telemetry').start()
    path=Path(SOCK)
    if os.path.lexists(path):
        if path.is_symlink() or not path.is_socket() or path.stat().st_uid!=0:raise RuntimeError('Unexpected control socket')
        path.unlink()
    with Server(SOCK,Handler) as server:
        os.chown(SOCK,0,GROUP);os.chmod(SOCK,0o660);server.serve_forever()
if __name__=='__main__':main()
