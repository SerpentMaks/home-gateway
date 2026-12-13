#!/usr/bin/env python3
"""Unprivileged loopback-only web frontend, protected by login and same-origin requests."""
import contextlib,hashlib,hmac,http.cookies,http.server,json,os,secrets,socket,sqlite3,threading,time
from pathlib import Path
BASE=Path(__file__).resolve().parent;STATIC=BASE/'static';SOCK='/run/hp-vpn-panel-control/control.sock';HOST='127.0.0.1';PORT=8765;ORIGIN=f'http://{HOST}:{PORT}'
LOCK=threading.Lock();FAILURES=[];TTL=180*86400;MAX=1024*1024
STATIC_FILES={'/':'index.html','/index.html':'index.html','/style.css':'style.css','/app.js':'app.js'}
MIME={'html':'text/html; charset=utf-8','css':'text/css; charset=utf-8','js':'text/javascript; charset=utf-8'}

def rpc(req):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(20);s.connect(SOCK);s.sendall(json.dumps(req).encode()+b'\n');f=s.makefile('rb');data=f.readline(MAX+1)
        if len(data)>MAX:raise RuntimeError('Controller response too large')
        res=json.loads(data)
    if not res.get('ok'):raise RuntimeError(str(res.get('error','Controller error'))[:200])
    return res['data']

def password_hash():
    path=Path(os.environ['CREDENTIALS_DIRECTORY'])/'panel-secret';return json.loads(path.read_text())['sha256']

def session_db():
    # Only the local loopback service owns this private state directory.
    path=Path(os.environ['STATE_DIRECTORY'])/'sessions.sqlite3'
    c=sqlite3.connect(path,timeout=5)
    c.execute('CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY,expires REAL NOT NULL,secret TEXT NOT NULL)')
    return c

def session_secret():
    return hashlib.sha256(password_hash().encode('ascii')).hexdigest()

def sid_digest(sid):
    return hashlib.sha256(sid.encode('ascii')).hexdigest()

def session_get(sid):
    if not isinstance(sid,str) or len(sid)!=43 or not sid.isascii():return None
    with contextlib.closing(session_db()) as c, c:
        r=c.execute('SELECT expires,secret FROM sessions WHERE sid=?',(sid_digest(sid),)).fetchone()
        if r and r[0]>time.time() and hmac.compare_digest(r[1],session_secret()):return sid
        c.execute('DELETE FROM sessions WHERE sid=?',(sid_digest(sid),))
    return None

def session_new():
    sid=secrets.token_urlsafe(32);now=time.time();secret=session_secret()
    with contextlib.closing(session_db()) as c, c:
        c.execute('DELETE FROM sessions WHERE expires<=? OR secret<>?',(now,secret))
        c.execute('DELETE FROM sessions WHERE sid IN(SELECT sid FROM sessions ORDER BY expires DESC LIMIT -1 OFFSET 31)')
        c.execute('INSERT INTO sessions VALUES(?,?,?)',(sid_digest(sid),now+TTL,secret))
    return sid

def session_delete(sid):
    with contextlib.closing(session_db()) as c, c:c.execute('DELETE FROM sessions WHERE sid=?',(sid_digest(sid),))

class Handler(http.server.BaseHTTPRequestHandler):
    server_version='HPPanel';sys_version='';protocol_version='HTTP/1.0'
    def log_message(self,*_):pass
    def reply(self,code,data,ctype='application/json; charset=utf-8',cookie=None):
        if not isinstance(data,bytes):data=json.dumps(data,ensure_ascii=False).encode('utf-8')
        self.send_response(code);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if cookie:self.send_header('Set-Cookie',cookie)
        self.end_headers();self.wfile.write(data)
    def valid_host(self):return self.headers.get('Host')==f'{HOST}:{PORT}'
    def session(self):
        try:c=http.cookies.SimpleCookie(self.headers.get('Cookie',''));sid=c['hp_session'].value
        except (KeyError,http.cookies.CookieError):return None
        try:return session_get(sid)
        except (OSError,sqlite3.Error,ValueError):return None
    def body(self):
        if self.headers.get('Origin')!=ORIGIN or self.headers.get('Content-Type','').split(';')[0]!='application/json':raise RuntimeError('Same-origin JSON required')
        n=int(self.headers.get('Content-Length','0'))
        if not 0<n<=16384:raise RuntimeError('Invalid request size')
        return json.loads(self.rfile.read(n))
    def do_GET(self):
        if not self.valid_host():self.reply(403,{'error':'Invalid host'});return
        if self.path=='/health':self.reply(200,{'app':'hp-vpn-panel','version':2});return
        if self.path in STATIC_FILES:
            path=STATIC/STATIC_FILES[self.path];self.reply(200,path.read_bytes(),MIME[path.suffix[1:]]);return
        if self.path=='/api/session':self.reply(200,{'authenticated':bool(self.session())});return
        if not self.session():self.reply(401,{'error':'Sign in required'});return
        op={'/api/status':'status','/api/nodes':'nodes','/api/job':'job','/api/telemetry':'telemetry','/api/history':'history'}.get(self.path)
        if not op:self.reply(404,{'error':'Not found'});return
        try:self.reply(200,rpc({'op':op}))
        except Exception as e:self.reply(503,{'error':str(e)[:200] if isinstance(e,RuntimeError) else 'Controller unavailable'})
    def do_POST(self):
        if not self.valid_host():self.reply(403,{'error':'Invalid host'});return
        try:body=self.body()
        except Exception:self.reply(403,{'error':'Invalid request origin or body'});return
        if self.path=='/api/login':
            pw=body.get('password') if isinstance(body,dict) else None
            now=time.monotonic()
            with LOCK:
                FAILURES[:]=[t for t in FAILURES if t>now-60]
                if len(FAILURES)>=5:self.reply(429,{'error':'Too many attempts; wait one minute'});return
                good=isinstance(pw,str) and len(pw)<=160 and hmac.compare_digest(hashlib.sha256(pw.encode()).hexdigest(),password_hash())
                if not good:FAILURES.append(now);self.reply(401,{'error':'Invalid access code'});return
                sid=session_new();FAILURES.clear()
            self.reply(200,{'authenticated':True},cookie=f'hp_session={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={TTL}');return
        sid=self.session()
        if not sid:self.reply(401,{'error':'Sign in required'});return
        if self.path=='/api/logout':
            with LOCK:session_delete(sid)
            self.reply(200,{'authenticated':False},cookie='hp_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return
        if self.path!='/api/action' or not isinstance(body,dict):self.reply(404,{'error':'Not found'});return
        try:self.reply(200,rpc({'op':'action','action':body.get('action'),'args':body.get('args',{})}))
        except Exception as e:self.reply(409,{'error':str(e)[:200] if isinstance(e,RuntimeError) else 'Controller unavailable'})
    def setup(self):
        super().setup();self.connection.settimeout(20)

if __name__=='__main__':
    os.umask(0o077);password_hash();session_db().close()
    with http.server.ThreadingHTTPServer((HOST,PORT),Handler) as server:server.serve_forever()
