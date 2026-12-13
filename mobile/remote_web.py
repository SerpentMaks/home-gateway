#!/usr/bin/env python3
"""Loopback-only mobile facade with device pairing and PIN or passkey."""
import base64,hashlib,hmac,http.cookies,http.server,json,os,re,secrets,socket,threading,time
from pathlib import Path
BASE=Path(__file__).resolve().parent
PANEL=Path('/opt/hp-vpn-panel/static')
GETS={'/api/status':'status','/api/telemetry':'telemetry','/api/nodes':'nodes','/api/history':'history','/api/job':'job'}
FILES={'/':'mobile.html','/index.html':'mobile.html','/mobile.css':'mobile.css','/mobile.js':'mobile.js','/manifest.webmanifest':'manifest.webmanifest','/icon.png':'icon.png'}
MIME={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.webmanifest':'application/manifest+json','.png':'image/png'}
COOKIE='__Host-hp_mobile'; DEVICE_COOKIE='__Host-hp_device'; PORT=8766; HEADER='X-HP-Edge-Auth'
LOCK=threading.RLock(); SESSIONS={}; FAILURES=[]; CHALLENGES={}; PAIR_FAILURES=[]
TTL=30*60; IDLE=5*60; DEVICE_TTL=180*86400; CONF=None; STORE=None; DEVICE_STORE=None
try:
    from webauthn import generate_registration_options,verify_registration_response,generate_authentication_options,verify_authentication_response
    from webauthn.helpers import options_to_json
    from webauthn.helpers.structs import AuthenticatorAttachment,AuthenticatorSelectionCriteria,ResidentKeyRequirement,UserVerificationRequirement,PublicKeyCredentialDescriptor
    PASSKEY=True
except ImportError: PASSKEY=False

def b64(data): return base64.urlsafe_b64encode(data).decode().rstrip('=')
def unb64(data): return base64.urlsafe_b64decode(data+'='*(-len(data)%4))
def digest(value): return hashlib.sha256(value.encode()).hexdigest()
def pin_hash(pin,salt): return hashlib.scrypt(pin.encode('ascii'),salt=bytes.fromhex(salt),n=32768,r=8,p=1,dklen=32,maxmem=64*1024*1024).hex()
def rpc(req):
    if not CONF or CONF.get('mode')!='live':raise RuntimeError('Controller unavailable in probe')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(20);s.connect('/run/hp-vpn-panel-control/control.sock');s.sendall(json.dumps(req).encode()+b'\n')
        data=s.makefile('rb').readline(1024*1024+1)
    if len(data)>1024*1024: raise RuntimeError('Oversized response')
    result=json.loads(data)
    if not result.get('ok'): raise RuntimeError(str(result.get('error','Controller error'))[:200])
    return result['data']

def saved_key():
    if not STORE or not STORE.exists():return None
    return json.loads(STORE.read_text())
def save_json(path,key):
    tmp=path.with_name('.data-'+secrets.token_hex(6))
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f: json.dump(key,f);f.flush();os.fsync(f.fileno())
    tmp.replace(path)
def save_key(key):save_json(STORE,key)
def device_record():
    if not DEVICE_STORE or not DEVICE_STORE.exists():return None
    record=json.loads(DEVICE_STORE.read_text())
    return record if record.get('pairing_id')==CONF.get('pairing_id') else None
def new_session():
    now=time.monotonic()
    with LOCK:
        for k,(end,last) in list(SESSIONS.items()):
            if end<=now or last+IDLE<=now:SESSIONS.pop(k,None)
        while len(SESSIONS)>=16:SESSIONS.pop(next(iter(SESSIONS)))
        sid=secrets.token_urlsafe(32);SESSIONS[digest(sid)]=(now+TTL,now)
    return sid
def new_challenge(kind,challenge,sid):
    now=time.monotonic()
    with LOCK:
        for key,val in list(CHALLENGES.items()):
            if val[0]<=now:CHALLENGES.pop(key,None)
        while len(CHALLENGES)>=16:CHALLENGES.pop(next(iter(CHALLENGES)))
        token=secrets.token_urlsafe(24);CHALLENGES[token]=(now+120,kind,challenge,sid)
    return token
def consume_challenge(token,kind,sid):
    with LOCK:item=CHALLENGES.pop(token,None)
    if not item or item[0]<=time.monotonic() or item[1]!=kind or item[3]!=sid:raise ValueError('Invalid challenge')
    return item[2]

class Handler(http.server.BaseHTTPRequestHandler):
    server_version='HP Mobile';sys_version=''
    def setup(self):super().setup();self.connection.settimeout(15)
    def log_message(self,*args):pass
    def reply(self,code,value,ctype='application/json; charset=utf-8',cookie=None):
        body=value if isinstance(value,bytes) else json.dumps(value,ensure_ascii=False).encode()
        self.send_response(code);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(body)))
        for k,v in {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Strict-Transport-Security':'max-age=31536000','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}.items():self.send_header(k,v)
        if cookie:self.send_header('Set-Cookie',cookie)
        self.end_headers();self.wfile.write(body)
    def edge(self):
        host=self.headers.get_all('Host') or []
        if CONF.get('provider')=='funnel':return host==[CONF['domain']]
        edge=self.headers.get_all(HEADER) or []
        return host==[CONF['domain']] and len(edge)==1 and hmac.compare_digest(edge[0],CONF['edge_key'])
    def origin(self):
        return self.headers.get_all('Origin')==['https://'+CONF['domain']]
    def trusted_device(self):
        if CONF.get('provider')!='funnel':return True
        if CONF.get('mode')!='live':return False
        try:
            c=http.cookies.SimpleCookie(self.headers.get('Cookie',''));token=c[DEVICE_COOKIE].value
            if not re.fullmatch(r'[A-Za-z0-9_-]{43}',token):return False
            with LOCK:record=device_record()
            return bool(record and record.get('expires',0)>time.time() and hmac.compare_digest(record['digest'],digest(token)))
        except (KeyError,ValueError,OSError,http.cookies.CookieError):return False
    def pair(self,body):
        if CONF.get('provider')!='funnel':self.reply(404,{'error':'Not found'});return
        with LOCK:
            now=time.monotonic();PAIR_FAILURES[:]=[x for x in PAIR_FAILURES if x>now-60]
            if len(PAIR_FAILURES)>=8:self.reply(429,{'error':'Too many attempts. Try again in one minute.'});return
            record=device_record()
            # A consumed code cannot be reused even if its cookie expired or is lost.
            if record:
                self.reply(403,{'error':'Device already paired. Generate a new pairing code on HP.'});return
            code=body.get('code')
            if not isinstance(code,str) or not re.fullmatch(r'[A-Za-z0-9_-]{32}',code) or not hmac.compare_digest(digest(code),CONF['pairing_hash']):
                PAIR_FAILURES.append(now);self.reply(401,{'error':'Invalid pairing code'});return
            token=secrets.token_urlsafe(32)
            save_json(DEVICE_STORE,{'pairing_id':CONF['pairing_id'],'digest':digest(token),'expires':time.time()+DEVICE_TTL})
            PAIR_FAILURES.clear()
            cookie=f'{DEVICE_COOKIE}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={DEVICE_TTL}'
            self.reply(200,{'trustedDevice':True,'passkeyAvailable':PASSKEY,'passkeyRegistered':False},cookie=cookie)
    def session(self):
        if not self.trusted_device():return None
        try:c=http.cookies.SimpleCookie(self.headers.get('Cookie',''));sid=c[COOKIE].value
        except (KeyError,http.cookies.CookieError):return None
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}',sid):return None
        key=digest(sid);now=time.monotonic()
        with LOCK:
            r=SESSIONS.get(key)
            if r and r[0]>now and r[1]+IDLE>now:SESSIONS[key]=(r[0],now);return key
            SESSIONS.pop(key,None)
        return None
    def auth_reply(self):
        sid=new_session();self.reply(200,{'authenticated':True},cookie=f'{COOKIE}={sid}; Secure; HttpOnly; SameSite=Strict; Path=/')
    def valid_post(self):
        if not self.origin() or self.headers.get('Transfer-Encoding') or self.headers.get('Content-Type','').split(';')[0]!='application/json':raise ValueError()
        lengths=self.headers.get_all('Content-Length') or []
        if len(lengths)!=1:raise ValueError()
        size=int(lengths[0])
        if not 0<size<=65536:raise ValueError()
        obj=json.loads(self.rfile.read(size))
        if not isinstance(obj,dict):raise ValueError()
        return obj
    def do_GET(self):
        if not self.edge():self.reply(403,{'error':'Forbidden'});return
        if CONF['mode']=='probe':
            if self.path!=CONF.get('probe_path','/'):self.reply(404,{'error':'Not found'});return
            value=('<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>HP Gateway test</title><body style="background:#182328;color:#d8f7e8;font:18px system-ui;padding:32px"><h1>HP Gateway</h1><p>Protected tunnel works. No access to the gateway yet.</p><p>Confirmation code: <strong>'+CONF['challenge']+'</strong></p><p>Enter this code in the installer on your PC.</p>').encode()
            self.reply(200,value,'text/html; charset=utf-8');return
        if self.path in FILES or self.path in ('/style.css','/app.js'):
            p=BASE/FILES[self.path] if self.path in FILES else PANEL/self.path[1:]
            self.reply(200,p.read_bytes(),MIME[p.suffix]);return
        if self.path=='/api/session':
            trusted=self.trusted_device()
            self.reply(200,{'authenticated':bool(trusted and self.session()),'trustedDevice':trusted,'pairingRequired':CONF.get('provider')=='funnel' and not trusted,'passkeyAvailable':bool(trusted and PASSKEY),'passkeyRegistered':bool(trusted and PASSKEY and saved_key())});return
        if not self.session():self.reply(401,{'error':'Enter PIN or Face ID'});return
        op=GETS.get(self.path)
        if not op:self.reply(404,{'error':'Not found'});return
        try:self.reply(200,rpc({'op':op}))
        except Exception:self.reply(503,{'error':'Gateway unavailable'})
    def do_POST(self):
        if not self.edge() or CONF['mode']!='live':self.reply(403,{'error':'Forbidden'});return
        try:body=self.valid_post()
        except Exception:self.reply(403,{'error':'Invalid request'});return
        if self.path=='/api/pair':self.pair(body);return
        if not self.trusted_device():self.reply(403,{'error':'Pair this device first'});return
        sid=self.session()
        if self.path=='/api/login':
            pin=body.get('password')
            with LOCK:
                now=time.monotonic();FAILURES[:]=[t for t in FAILURES if t>now-600]
                if len(FAILURES)>=5:self.reply(429,{'error':'Too many PIN attempts. Wait 10 minutes.'});return
                good=isinstance(pin,str) and re.fullmatch(r'[0-9]{6}',pin) and hmac.compare_digest(pin_hash(pin,CONF['pin_salt']),CONF['pin_hash'])
                if not good:FAILURES.append(now);self.reply(401,{'error':'Invalid PIN'});return
                FAILURES.clear()
                if sid:SESSIONS.pop(sid,None)
                self.auth_reply()
            return
        if self.path in ('/api/logout','/api/lock'):
            with LOCK:
                if sid:SESSIONS.pop(sid,None)
            # Background lock never clears a newly issued cookie if its response arrives late.
            cookie=f'{COOKIE}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' if self.path=='/api/logout' else None
            self.reply(200,{'authenticated':False},cookie=cookie);return
        if self.path.startswith('/api/passkey/'):
            self.passkey(body,sid);return
        if not sid:self.reply(401,{'error':'Enter PIN or Face ID'});return
        if self.path!='/api/action':self.reply(404,{'error':'Not found'});return
        if len(json.dumps(body).encode())>15000:self.reply(413,{'error':'Request too large'});return
        try:self.reply(200,rpc({'op':'action','action':body.get('action'),'args':body.get('args',{})}))
        except Exception as e:self.reply(409,{'error':str(e)[:200] if isinstance(e,RuntimeError) else 'Controller unavailable'})
    def passkey(self,body,sid):
        if not PASSKEY:self.reply(404,{'error':'PIN only; passkeys not installed'});return
        try:
            kind=self.path.split('/')[-1];domain=CONF['domain'];origin='https://'+domain
            with LOCK:
                key=saved_key();user=unb64(CONF['user_id'])
                if kind=='register-options':
                    if not sid:raise ValueError('Sign in first')
                    opts=generate_registration_options(rp_id=domain,rp_name='HP Gateway',user_name='HP admin',user_id=user,authenticator_selection=AuthenticatorSelectionCriteria(authenticator_attachment=AuthenticatorAttachment.PLATFORM,resident_key=ResidentKeyRequirement.REQUIRED,user_verification=UserVerificationRequirement.REQUIRED),exclude_credentials=[PublicKeyCredentialDescriptor(id=unb64(key['id']))] if key else [])
                    self.reply(200,{'options':json.loads(options_to_json(opts)),'challengeId':new_challenge('register',opts.challenge,sid)});return
                if kind=='register-finish':
                    if not sid:raise ValueError('Sign in first')
                    challenge=consume_challenge(body.get('challengeId'),'register',sid)
                    v=verify_registration_response(credential=body['credential'],expected_challenge=challenge,expected_rp_id=domain,expected_origin=origin,require_user_verification=True)
                    save_key({'id':b64(v.credential_id),'public_key':b64(v.credential_public_key),'sign_count':v.sign_count})
                    self.reply(200,{'registered':True});return
                if not key:raise ValueError('No passkey')
                if kind=='auth-options':
                    opts=generate_authentication_options(rp_id=domain,allow_credentials=[PublicKeyCredentialDescriptor(id=unb64(key['id']))],user_verification=UserVerificationRequirement.REQUIRED)
                    self.reply(200,{'options':json.loads(options_to_json(opts)),'challengeId':new_challenge('auth',opts.challenge,None)});return
                if kind=='auth-finish':
                    challenge=consume_challenge(body.get('challengeId'),'auth',None)
                    cred=body['credential']
                    if cred.get('id')!=key['id']:raise ValueError('Wrong credential')
                    handle=cred.get('response',{}).get('userHandle')
                    if handle and unb64(handle)!=user:raise ValueError('Wrong user')
                    v=verify_authentication_response(credential=cred,expected_challenge=challenge,expected_rp_id=domain,expected_origin=origin,credential_public_key=unb64(key['public_key']),credential_current_sign_count=key['sign_count'],require_user_verification=True)
                    key['sign_count']=v.new_sign_count;save_key(key)
                    if sid:SESSIONS.pop(sid,None)
                    self.auth_reply();return
                raise ValueError('Unknown operation')
        except Exception:self.reply(401,{'error':'Passkey verification failed. Try PIN.'})

class BoundedServer(http.server.ThreadingHTTPServer):
    daemon_threads=True
    slots=threading.BoundedSemaphore(12)
    def process_request(self,request,client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request);return
        try:super().process_request(request,client_address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,client_address):
        try:super().process_request_thread(request,client_address)
        finally:self.slots.release()

if __name__=='__main__':
    os.umask(0o077)
    CONF=json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'remote-config').read_text())
    if CONF.get('mode') not in ('probe','live'):raise RuntimeError('Unknown remote mode')
    state=Path(os.environ['STATE_DIRECTORY']);DEVICE_STORE=state/'device.json'
    pairing=CONF.get('pairing_id','')
    if CONF.get('provider')=='funnel' and CONF['mode']=='live' and not re.fullmatch(r'[0-9a-f]{32}',pairing):raise RuntimeError('Missing mobile pairing configuration')
    STORE=state/('passkey-'+pairing+'.json' if pairing else 'passkey.json')
    with BoundedServer(('127.0.0.1',PORT),Handler) as srv:srv.serve_forever()
