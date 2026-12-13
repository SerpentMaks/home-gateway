#!/usr/bin/env python3
"""Local, restricted HTTP CONNECT adapter for Tailscale's outbound proxy.
All target connections use the existing Xray SOCKS5 listener. Never MITM TLS.
"""
import re,select,socket,socketserver,struct,threading
LISTEN=('127.0.0.1',19490)
SOCKS=('127.0.0.1',19480)
ALLOWED_SUFFIXES=('tailscale.com','tailscale.io','tailscale.net','ts.net','letsencrypt.org')
def allowed(host,port):
    return port in (80,443) and len(host)<=253 and bool(re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',host)) and all(x and len(x)<=63 and not x.startswith('-') and not x.endswith('-') for x in host.split('.')) and any(host==s or host.endswith('.'+s) for s in ALLOWED_SUFFIXES)
def exact(sock,n):
    data=b''
    while len(data)<n:
        part=sock.recv(n-len(data))
        if not part:raise OSError('SOCKS closed')
        data+=part
    return data
def dial(host,port):
    if not allowed(host,port):raise ValueError('disallowed target')
    s=socket.create_connection(SOCKS,timeout=10)
    try:
        s.settimeout(12);s.sendall(b'\x05\x01\x00')
        if exact(s,2)!=b'\x05\x00':raise OSError('SOCKS auth failed')
        h=host.encode('ascii');s.sendall(b'\x05\x01\x00\x03'+bytes([len(h)])+h+struct.pack('!H',port))
        head=exact(s,4)
        if head[:3]!=b'\x05\x00\x00':raise OSError('SOCKS connect failed')
        if head[3]==1:exact(s,4)
        elif head[3]==4:exact(s,16)
        elif head[3]==3:exact(s,exact(s,1)[0])
        else:raise OSError('Unknown SOCKS address type')
        exact(s,2);return s
    except BaseException:s.close();raise
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        client=self.request;client.settimeout(10);target=None
        try:
            data=b''
            while b'\r\n\r\n' not in data:
                part=client.recv(4096)
                if not part:return
                data+=part
                if len(data)>16384:raise ValueError('Header size')
            header,rest=data.split(b'\r\n\r\n',1)
            request=header.split(b'\r\n',1)[0].decode('ascii')
            m=re.fullmatch(r'CONNECT ([a-zA-Z0-9.-]{1,253}):([0-9]{1,5}) HTTP/1\.[01]',request)
            if not m or not allowed(m[1].lower(),int(m[2])):
                client.sendall(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');return
            target=dial(m[1].lower(),int(m[2]))
            client.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            client.settimeout(30);target.settimeout(30)
            if rest:target.sendall(rest)
            while True:
                ready,_,errors=select.select([client,target],[],[client,target],120)
                if errors:return
                for src in ready:
                    dst=target if src is client else client
                    block=src.recv(65536)
                    if not block:return
                    dst.sendall(block)
        except Exception:
            if target is None:
                try:client.sendall(b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                except OSError:pass
        finally:
            if target:target.close()
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True;daemon_threads=True;slots=threading.BoundedSemaphore(20)
    def process_request(self,request,addr):
        if not self.slots.acquire(False):self.shutdown_request(request);return
        try:super().process_request(request,addr)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,addr):
        try:super().process_request_thread(request,addr)
        finally:self.slots.release()
    def handle_error(self,*_):pass
if __name__=='__main__':
    with Server(LISTEN,Handler) as s:s.serve_forever()
