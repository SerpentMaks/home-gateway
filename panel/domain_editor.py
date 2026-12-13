#!/usr/bin/env python3
"""Transactional editor of the real central General VPN domain policy."""
import datetime,hashlib,json,os,re,runpy,secrets,subprocess,tempfile,time,signal,sys,unicodedata
from pathlib import Path
BASE=Path(__file__).resolve().parent
SCRIPTS=BASE/'scripts'; CORE=Path('/etc/hp-vpn-core/config.json'); DNS=Path('/etc/hp-vpn-central/dnsmasq.conf'); POLICY=Path('/etc/hp-vpn-policy/policy.json'); MANAGER=Path('/usr/local/lib/hp-zapret2-managed.py')
XRAY='/usr/local/lib/hp-vpn-core/xray'; UCORE='hp-vpn-core.service'; UDNS='hp-vpn-central-dns.service'; CENTRAL='hp-vpn-central.service'; ZAPRET='hp-zapret2.service'
GROUPS={'telegram','instagram','chatgpt','claude','gemini','grok','custom'}
GROUP_LABELS={
    'telegram':'Telegram','instagram':'Instagram','chatgpt':'ChatGPT','claude':'Claude',
    'gemini':'Gemini','grok':'Grok','custom':'Мои домены',
}
# Service-owned domains and dedicated CDN hosts.
SERVICE_FOLDERS={
    'whatsapp':('WhatsApp',('whatsapp.com','whatsapp.net','wa.me','wl.co')),
    'facebook':('Facebook',(
        'facebook.com','facebook.net','fb.com','fb.me','fb.watch','fb.gg',
        'fbcdn.com','fbcdn.net','fbsbx.com','fbsbx.net','fbcdn-a.akamaihd.net',
    )),
    'x':('X (Twitter)',('x.com','twitter.com','twimg.com','t.co')),
    'linkedin':('LinkedIn',('linkedin.com','licdn.com','lnkd.in')),
    # https://support.signal.org/hc/en-us/articles/360007320291
    'signal':('Signal',('signal.org','signal.art','signal.group','signal.link','signal.me','signal.tube')),
    'viber':('Viber',('viber.com',)),
    # https://www.netify.ai/resources/applications/snapchat
    'snapchat':('Snapchat',(
        'snapchat.com','snap.com','sc-gw.com','sc-cdn.net','sc-static.net','snapkit.com',
        'sc-prod.net','sc-jpl.com','sc-corp.net','snapads.com','addlive.io',
        'feelinsonice.com','snap-dev.net','snap-storage-cdn.l.google.com',
        'snapmap.com','snapmap.org','snapmaps.com',
    )),
    # https://www.netify.ai/resources/applications/apple-facetime
    'facetime':('FaceTime',('facetime.apple.com','facetime-apple-com.we.apple-dns.net')),
    'spotify':('Spotify',(
        'spotify.com','scdn.co','spotifycdn.com','spotifycdn.net','pscdn.co',
        'spoti.fi','spotify.link','tospotify.com','byspotify.com',
    )),
    'netflix':('Netflix',(
        'netflix.com','netflix.net','nflxext.com','nflximg.com','nflximg.net',
        'nflxso.net','nflxvideo.net','nflxsearch.net','fast.com',
    )),
    'speedtest':('Speedtest by Ookla',(
        'speedtest.net','ookla.com','speedtestcustom.com','ooklaserver.net',
    )),
    'bbc':('BBC News',('bbc.com','bbc.co.uk','bbci.co.uk','bbc.in')),
    'dw':('Deutsche Welle',('dw.com','dw.de','dw-world.de')),
    'meduza':('Meduza',('meduza.io',)),
}
GROUP_LABELS.update({key:label for key,(label,_) in SERVICE_FOLDERS.items()})
PREVIOUS_OWNERS={'facebook':'instagram','x':'grok'}
# DNS suffixes from the OpenAI allowlist, including hostnames outside openai.com,
# plus the service's short link and existing domain-based Voice dependencies.
CHATGPT_SUFFIXES=(
    'openai.com','chatgpt.com','oaistatic.com','oaiusercontent.com','oaistatsig.com',
    'ct.sendgrid.net','intercom.io','intercomcdn.com','cdn.openaimerge.com',
    'cdn.workos.com','challenges.cloudflare.com','forwarder.workos.com',
    'frontend-apps-multi-region.workos.com','humb.apple.com','images.workoscdn.com',
    'js.stripe.com','o207216.ingest.sentry.io','o33249.ingest.sentry.io',
    'rum.browser-intake-datadoghq.com','setup.workos.com','workos.imgix.net',
    'chat.com','chatgpt.livekit.cloud','host.livekit.cloud','turn.livekit.cloud',
)
EXISTING_SERVICE_SUFFIXES={
    'telegram':('telegram.org','t.me','telegram.me','telegra.ph','telesco.pe'),
    'instagram':('instagram.com','cdninstagram.com','instagr.am','ig.me','igsonar.com','accountscenter.meta.com'),
    'chatgpt':CHATGPT_SUFFIXES,
    'claude':('claude.ai','anthropic.com','claude.com','claudeusercontent.com','clau.de','claude.dev',
              'claudemcpclient.com','claudemcpcontent.com','servd-anthropic-website.b-cdn.net'),
    'gemini':('gemini.google.com','gemini.google','gemini.gstatic.com','geminiweb-pa.googleapis.com',
              'generativelanguage.googleapis.com','aistudio.google.com','ai.google.dev','ai.studio'),
    'grok':('grok.com','x.ai','grokusercontent.com','groktpcontent.com','grok-sandbox.com'),
}


def valid_group(group):
    return isinstance(group,str) and (group in GROUPS or group in SERVICE_FOLDERS or
                                      re.fullmatch(r'user-[a-f0-9]{16}',group) is not None)


def group_label(label):
    if not isinstance(label,str):
        raise ValueError('Enter a group name')
    label=unicodedata.normalize('NFC',label.strip())
    if not 1<=len(label)<=48 or not label.isprintable():
        raise ValueError('Group name must contain 1 to 48 printable characters')
    return label


def presentation(policy):
    """Names and folders belong to the panel. Every folder uses the existing custom route."""
    meta=policy.get('panel_domain_groups',{})
    return meta.get('labels',{}),meta.get('folders',{})


def visible_groups(policy):
    services=policy['groups']['general_vpn']['services']
    labels,folders=presentation(policy)
    custom=services.get('custom',{'domains':[],'networks':[]})
    assigned={d for entries in folders.values() for d in entries}
    out={
        key:{'label':labels.get(key,GROUP_LABELS[key]),'domains':list(rules['domains']),
             'networks':list(rules.get('networks',[]))}
        for key,rules in services.items() if key!='custom'
    }
    out['custom']={'label':labels.get('custom',GROUP_LABELS['custom']),
                   'domains':[d for d in custom['domains'] if d not in assigned],
                   'networks':list(custom.get('networks',[]))}
    for key,entries in folders.items():
        out[key]={'label':labels.get(key,GROUP_LABELS.get(key,key)),
                  'domains':[d for d in custom['domains'] if d in entries],'networks':[]}
    return out


def rename_or_create(policy,action,group,name):
    label=group_label(name)
    groups=visible_groups(policy)
    if any(key!=group and value['label'].casefold()==label.casefold() for key,value in groups.items()):
        raise ValueError('A group with this name already exists')
    meta=policy.setdefault('panel_domain_groups',{'labels':{},'folders':{}})
    if action=='group-create':
        folders=meta['folders']
        if sum(key.startswith('user-') for key in folders)>=32:
            raise RuntimeError('Group limit reached')
        group='user-'+secrets.token_hex(8)
        folders[group]=[]
    elif group not in groups:
        raise RuntimeError('Unknown VPN group')
    meta['labels'][group]=label

def run(*a,timeout=55):
    p=subprocess.run([str(x) for x in a],capture_output=True,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C'})
    if p.returncode:raise RuntimeError(Path(a[0]).name+' failed')
    return p.stdout

def trusted(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_uid!=0 or p.stat().st_mode&0o022:raise RuntimeError('Unsafe configuration file')

def atomic(p,data,mode):
    fd,n=tempfile.mkstemp(prefix='.hp-panel-',dir=p.parent);tmp=Path(n)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        tmp.chmod(mode);tmp.replace(p)
    finally:tmp.unlink(missing_ok=True)

def encoded(x):return (json.dumps(x,indent=2)+'\n').encode()

def domains(p):
    g=p['groups'];s=g['general_vpn']['services']
    if p.get('schema')!=1 or p.get('default_group')!='direct' or g['general_vpn']['on_failure']!='block' or not {'telegram','instagram'}<=set(s)<=GROUPS or set(g['direct']['services'])!={'youtube','discord'} or g['ai_secure']['services'] or g['block']['services']:
        raise RuntimeError('Unexpected live policy structure')
    d=[v for a in s.values() for v in a['domains']]
    if len(d)>500 or len(d)!=len(set(d)):raise RuntimeError('Duplicate or excessive domain list')
    return set(d)

ROUTE_TAGS={'ai':'ai-vpn','meta':'meta-vpn'}
def route_domains(p):
    groups=visible_groups(p)
    names=domains(p)
    result={}
    for key,owners in [('ai',('chatgpt','claude','gemini','grok')),('meta',('instagram','facebook','whatsapp'))]:
        suffixes=tuple(s for k in owners for s in (EXISTING_SERVICE_SUFFIXES[k] if k in EXISTING_SERVICE_SUFFIXES else SERVICE_FOLDERS[k][1]))
        result[key]={d for k in owners for d in groups.get(k,{}).get('domains',[])} | {d for d in names if covered(d,suffixes)}
    if any(overlap(a,b) for a in result['ai'] for b in result['meta']):
        raise RuntimeError('Conflicting AI and Meta domain suffixes')
    return result

def refresh_routes(c,p):
    core_lists(c)
    rules=c['routing']['rules']
    base=[r for r in rules if r.get('outboundTag') not in ROUTE_TAGS.values()]
    if [r.get('outboundTag') for r in base]!=['policy-dns-out','policy-fake-reject'] or c['routing'].get('domainStrategy')!='AsIs':
        raise RuntimeError('Unexpected routing layout')
    extra=[]
    assigned=route_domains(p)
    for o in c['outbounds'][3:]:
        key=o['tag'].split('-')[0]
        if not assigned[key]:raise RuntimeError('No VPN domains in group '+key)
        extra.append({'type':'field','inboundTag':['transparent'],'domain':['domain:'+d for d in sorted(assigned[key])],'outboundTag':o['tag']})
    rules[:]=[base[0],*extra,base[1]]

def core_lists(c):
    extra=c['outbounds'][3:]
    if len(set(o['tag'] for o in extra))!=len(extra) or any(o['tag'] not in ROUTE_TAGS.values() or o['protocol'] not in ('vless','hysteria') for o in extra):raise RuntimeError('Unexpected extra outbound')
    if [o.get('tag') for o in c['outbounds'][:3]]!=['ordinary-vpn','policy-dns-out','policy-fake-reject'] or c['fakedns']['ipPool']!='198.18.0.0/16':raise RuntimeError('Unexpected Xray layout')
    sets=[x['domains'] for x in c['dns']['servers'] if isinstance(x,dict) and x.get('address')=='fakedns']
    sets += [r['domain'] for r in c['outbounds'][1]['settings']['rules'] if 'domain' in r]
    if len(sets)!=3:raise RuntimeError('Unexpected FakeDNS rule structure')
    return sets

def dns_domains(b):
    ls=b.decode().splitlines();out=[]
    for l in ls:
        if '127.0.0.1#19553' in l:
            m=re.fullmatch(r'server=/([a-z0-9.-]+)/127\.0\.0\.1#19553',l)
            if not m:raise RuntimeError('Unexpected DNS conditional rule')
            out.append(m.group(1))
    if len(out)!=len(set(out)) or 'server=GW_ROUTER' not in ls:raise RuntimeError('Unexpected DNS layout')
    return set(out)

def consistent(p,c,dns):
    d=domains(p)
    if any(len(x)!=len(d) or set(x)!={'domain:'+v for v in d} for x in core_lists(c)) or dns_domains(dns)!=d:raise RuntimeError('Existing policy, FakeDNS and dnsmasq differ')
    return d

def overlap(a,b):return a==b or a.endswith('.'+b) or b.endswith('.'+a)


def covered(name,suffixes):
    return any(name==suffix or name.endswith('.'+suffix) for suffix in suffixes)


def check_new_domain(name,policy,core,ad):
    direct={d for service in policy['groups']['direct']['services'].values() for d in service['domains']}
    direct.update(ad['ZAPRET'])
    direct.add('example.com')
    endpoints=[]
    for o in core['outbounds'][:1]+core['outbounds'][3:]:
        s=o['settings']
        endpoints.append(s['vnext'][0]['address'] if o['protocol']=='vless' else s['address'])
    if any(overlap(name,d) for d in direct) or any(overlap(name,d.lower().rstrip('.')) for d in endpoints):
        raise RuntimeError('Domain overlaps Direct/Zapret, management or active VPN endpoint')


def add_service_suffixes(required,target,current,policy,core,ad):
    for name in required:
        name=ad['domain'](name)
        if not covered(name,current):
            check_new_domain(name,policy,core,ad)
            target.append(name)
            current.add(name)


def sync_services(policy,core,ad):
    services=policy['groups']['general_vpn']['services']
    meta=policy.setdefault('panel_domain_groups',{'labels':{},'folders':{}})
    folders=meta['folders']
    assigned={d for entries in folders.values() for d in entries}
    custom=services.setdefault('custom',{'domains':[],'networks':[]})['domains']
    current=domains(policy)
    for key,suffixes in EXISTING_SERVICE_SUFFIXES.items():
        target=services.setdefault(key,{'domains':[],'networks':[]})['domains']
        add_service_suffixes(suffixes,target,current,policy,core,ad)
    for key,(label,suffixes) in SERVICE_FOLDERS.items():
        folder_key=key
        if key not in folders:
            # Keep a matching folder the user already created, including its other entries.
            folder_key=next((ident for ident in folders
                             if meta['labels'].get(ident,'').casefold()==label.casefold()),key)
        entries=folders.setdefault(folder_key,[])
        owner=PREVIOUS_OWNERS.get(key)
        if owner in services:
            source=services[owner]['domains']
            moved=[name for name in source if covered(name,suffixes)]
            source[:]=[name for name in source if name not in moved]
            custom.extend(moved)
        add_service_suffixes(suffixes,custom,current,policy,core,ad)
        matches=[name for name in custom if name not in assigned and covered(name,suffixes)]
        entries.extend(matches)
        assigned.update(matches)


def candidate(old,action,group,name,ad,manager):
    p=json.loads(old[POLICY]);c=json.loads(old[CORE]);before=consistent(p,c,old[DNS]);s=p['groups']['general_vpn']['services']
    if action in ('group-create','group-rename'):
        rename_or_create(p,action,group,name)
    elif action=='sync':
        sync_services(p,c,ad)
    elif action in ('add','remove'):
        name=ad['domain'](name.strip())
        groups=visible_groups(p)
        if group not in groups:
            raise RuntimeError('Unknown VPN group')
        _,folders=presentation(p)
        folder=folders.get(group)
        route='custom' if folder is not None else group
        if action=='add':
            if name in before:raise RuntimeError('Domain already in VPN policy')
            check_new_domain(name,p,c,ad)
            s.setdefault(route,{'domains':[],'networks':[]})['domains'].append(name)
            if folder is not None:
                folder.append(name)
        else:
            if name not in groups[group]['domains']:raise RuntimeError('Domain not in selected group')
            s[route]['domains'].remove(name)
            if folder is not None:
                folder.remove(name)
    else:
        raise RuntimeError('Invalid domain operation')
    if p==json.loads(old[POLICY]):
        return {},before,name
    p['revision']+=1;p['updated_at']=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    after=domains(p)
    refresh_routes(c,p)
    if after==before and c==json.loads(old[CORE]):
        return {POLICY:encoded(p)},after,name
    match=['domain:'+d for d in sorted(after)]
    for v in core_lists(c):v[:]=match
    ls=[l for l in old[DNS].decode().splitlines() if '127.0.0.1#19553' not in l]
    dns=('\n'.join(ls+[f'server=/{d}/127.0.0.1#19553' for d in sorted(after)])+'\n').encode()
    consistent(p,c,dns)
    new={POLICY:encoded(p),CORE:encoded(c),DNS:dns}
    if 'custom' in s:
        trusted(MANAGER);existing=MANAGER.read_bytes();replacement=(SCRIPTS/'vpn-gateway-zapret2-permanent.py').read_bytes()
        known={manager[k] for k in ('TV_OLD_MANAGER_SHA','TV_MANAGER_SHA','ALL_MANAGER_SHA')}
        if existing!=replacement:
            if hashlib.sha256(existing).hexdigest() not in known:raise RuntimeError('Unrecognized Zapret manager; refusing domain migration')
            new[MANAGER]=replacement
    return new,after,name

def ready():
    run('systemctl','restart',UCORE);run('systemctl','restart',UDNS)
    end=time.monotonic()+15
    while time.monotonic()<end:
        try:
            for u in (UCORE,UDNS,CENTRAL):run('systemctl','is-active','--quiet',u)
            for port,mode in ((53,'-ltnH'),(53,'-lunH'),(19553,'-ltnH'),(19553,'-lunH'),(19481,'-ltnH'),(19481,'-lunH')):
                if not run('ss',mode,'sport','=',':'+str(port)).strip():raise RuntimeError('Listener not ready')
            return
        except RuntimeError:time.sleep(.25)
    raise RuntimeError('Gateway listeners did not recover')


def verify_service_dns(ad):
    probes=('auth.openai.com','ws.chatgpt.com','files.oaiusercontent.com',
            'web.whatsapp.com','g.whatsapp.net')
    probes+=tuple(suffixes[0] for suffixes in EXISTING_SERVICE_SUFFIXES.values())
    probes+=tuple(suffixes[0] for _,suffixes in SERVICE_FOLDERS.values())
    for domain in probes:
        if ad['query'](domain)!='FAKE':
            raise RuntimeError('Service VPN DNS test failed: '+domain)
    print('SERVICE CATALOG DNS: OK; gateway assigned VPN addresses.',flush=True)


def edit(action,group='',name=''):
    ad=runpy.run_path(str(SCRIPTS/'vpn-gateway-adblock.py'));manager=runpy.run_path(str(SCRIPTS/'vpn-gateway-zapret2-permanent.py'))
    with ad['operation_lock']():
        paths=(POLICY,CORE,DNS)
        for p in paths:trusted(p)
        old={p:p.read_bytes() for p in paths};new,after,name=candidate(old,action,group,name,ad,manager)
        if not new:
            if action=='sync':verify_service_dns(ad)
            print('VPN DOMAIN CHANGE: OK; already current.',flush=True)
            return
        if set(new)=={POLICY}:
            if POLICY.read_bytes()!=old[POLICY]:raise RuntimeError('Gateway config changed concurrently; retry')
            if action=='sync':verify_service_dns(ad)
            atomic(POLICY,new[POLICY],0o600)
            print('VPN DOMAIN CHANGE: OK; group metadata saved, no service restart.',flush=True)
            return
        ad['preflight']();ad['check_installed']()
        for p in (MANAGER,ad['BLOCK'],ad['META'],ad['RAW'],ad['ALLOW']):
            trusted(p);old[p]=p.read_bytes()
        # Keep all old exemptions until next normal refresh, and ensure added VPN domains are exempt now.
        extra={x.strip() for x in old[ad['ALLOW']].decode().splitlines() if x.strip()}
        protected,_=ad['protected'](extra);found=ad['parse_source'](old[ad['RAW']]);blocked=ad['filter_domains'](found,protected|after)
        if len(blocked)<8000:raise RuntimeError('Blocklist unexpectedly small')
        enabled=ad['LINE'] in new[DNS].decode().splitlines()
        new[ad['BLOCK']]=ad['render'](blocked)
        meta=json.loads(old[ad['META']]);meta.update(count=len(blocked),skipped=len(found)-len(blocked),enabled=enabled,last_changed=time.time(),test_domains=ad['block_samples'](blocked));new[ad['META']]=encoded(meta)
        with tempfile.TemporaryDirectory(prefix='hp-panel-domain-',dir='/run') as t:
            d=Path(t);(d/'core.json').write_bytes(new[CORE]);(d/'blocklist.conf').write_bytes(new[ad['BLOCK']]);(d/'dnsmasq.conf').write_bytes(new[DNS].replace(ad['LINE'].encode(),('conf-file='+str(d/'blocklist.conf')).encode()))
            run(XRAY,'run','-test','-format=json','-config',d/'core.json');run('/usr/sbin/dnsmasq','--test','--conf-file='+str(d/'dnsmasq.conf'))
        if any(p.read_bytes()!=v for p,v in old.items()):raise RuntimeError('Gateway config changed concurrently; retry')
        backup=Path(tempfile.mkdtemp(prefix='hp-panel-domains-',dir='/var/backups'))
        for i,(p,v) in enumerate(old.items()):(backup/(str(i)+'-'+p.name)).write_bytes(v)
        def apply(data):
            for p,b in data.items():
                if p.read_bytes()!=b:atomic(p,b,0o755 if p==MANAGER else 0o644 if p==ad['BLOCK'] else 0o600)
            ready()
        print('Validated Xray/DNS candidate; applying with rollback.',flush=True)
        try:
            apply(new)
            for d in sorted(after):
                if ad['query'](d)!='FAKE':raise RuntimeError('Local VPN DNS test failed: '+d)
            if action=='sync':verify_service_dns(ad)
            for d in ('example.com','www.youtube.com','discord.com'):
                if ad['query'](d)=='FAKE':raise RuntimeError('Direct route check failed')
            if ad['query']('example.com')!='PUBLIC':raise RuntimeError('Ordinary DNS unavailable')
            if enabled and any(ad['query'](d)!='DNS-RCODE-3' for d in meta['test_domains']):raise RuntimeError('Adblock DNS test failed')
            consistent(json.loads(POLICY.read_bytes()),json.loads(CORE.read_bytes()),DNS.read_bytes())
            print('VPN DOMAIN CHANGE: OK; node unchanged; local DNS verified.',flush=True)
        except BaseException:
            apply({p:old[p] for p in new});print('ROLLBACK: OK',flush=True);raise

if __name__=='__main__':
    os.umask(0o077)
    def interrupted(*_):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGHUP,interrupted)
    try:
        if len(sys.argv)!=4 and sys.argv[1:]!=['sync']:raise RuntimeError('Invalid domain action')
        edit(*sys.argv[1:])
    except (Exception,KeyboardInterrupt) as e:
        print('DOMAIN ERROR:',str(e) if isinstance(e,(RuntimeError,ValueError)) else type(e).__name__,flush=True);sys.exit(1)
