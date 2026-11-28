"""Domain decisions and bounded HTTP proxy; no installation or TLS interception."""
from __future__ import annotations
from dataclasses import dataclass
import ipaddress
import re
import selectors
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit

GOOGLE_DOMAINS = ('google.com','google.it','google.co.uk','google.fr','google.de','google.es','google.pt','google.nl','google.be','google.ch','google.at','google.ie','google.ca','google.com.au','google.co.nz','google.co.in','google.com.br','google.com.mx','google.co.jp')
GOOGLE_NAMES=frozenset(GOOGLE_DOMAINS)|frozenset('www.'+s for s in GOOGLE_DOMAINS)
BING_NAMES=frozenset(('bing.com','www.bing.com','edgeservices.bing.com'))
MAX_HEADER=32768
MAX_BODY=16*1024*1024
class Rejected(ValueError):
    def __init__(self,message,status=403):super().__init__(message);self.status=status

def hostname(raw):
    if not isinstance(raw,str):raise Rejected('Invalid host',400)
    name=raw.lower().rstrip('.')
    if len(name)>253 or not name or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',label) for label in name.split('.')):
        raise Rejected('Invalid host',400)
    return name

@dataclass(frozen=True)
class Route:
    requested_host:str
    upstream_host:str
    port:int

class Filter:
    def __init__(self,domains=(),*,enabled=True,safe_search=True):
        self.domains=frozenset(hostname(s) for s in domains)
        self.enabled=enabled;self.safe_search=safe_search
    def route(self,host,port):
        # Literal IP URLs could bypass domain matching; no such fallback while
        # enabled. Upstream address validation is independent of this choice.
        try:literal=ipaddress.ip_address(host.strip('[]'))
        except ValueError:literal=None
        if literal is not None:
            if self.enabled:raise Rejected('OFFGRID blocks literal IP destinations while web protection is active')
            name=str(literal)
        else:name=hostname(host)
        if port not in (80,443,8443):raise Rejected('Destination port is outside supported web traffic')
        candidate=name
        if self.enabled:
            while candidate:
                if candidate in self.domains:raise Rejected('OFFGRID blocked this domain')
                candidate=candidate.partition('.')[2]
        target=name
        if self.enabled and self.safe_search:
            if name in GOOGLE_NAMES:target='forcesafesearch.google.com'
            elif name in BING_NAMES:target='strict.bing.com'
        return Route(name,target,port)

def public_address(value):
    ip=ipaddress.ip_address(value.split('%',1)[0])
    if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped:ip=ip.ipv4_mapped
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)

def connect(route):
    # Connect to the validated numeric result, without resolving it a second
    # time. Never turn a browser proxy into access to private host services.
    records=socket.getaddrinfo(route.upstream_host,route.port,type=socket.SOCK_STREAM)
    candidates=[]
    for family,kind,protocol,_,address in records:
        if not public_address(address[0]):continue
        if (family,address) not in candidates:candidates.append((family,address))
    if not candidates:raise Rejected('Destination has no permitted public address')
    last=None
    for family,address in candidates[:8]:
        connection=socket.socket(family,socket.SOCK_STREAM);connection.settimeout(5)
        try:connection.connect(address);return connection
        except OSError as error:last=error;connection.close()
    raise OSError('Unable to connect to the permitted destination') from last

@dataclass
class Request:
    method:str
    target:str
    host:str
    port:int
    path:str
    headers:list[tuple[str,str]]
    length:int
    leftover:bytes

def read_request(client):
    raw=bytearray()
    while b'\r\n\r\n' not in raw:
        part=client.recv(min(4096,MAX_HEADER+1-len(raw)))
        if not part:raise Rejected('Incomplete proxy request',400)
        raw.extend(part)
        if len(raw)>MAX_HEADER:raise Rejected('Proxy headers too large',431)
    head,leftover=bytes(raw).split(b'\r\n\r\n',1)
    try:
        lines=head.decode('latin1').split('\r\n');method,target,version=lines[0].split(' ')
    except ValueError:raise Rejected('Invalid request line',400)
    if version not in ('HTTP/1.0','HTTP/1.1') or not re.fullmatch('[A-Z]+',method) or any(ord(c)<33 or ord(c)>126 for c in target):raise Rejected('Invalid request line',400)
    headers=[];seen={}
    for line in lines[1:]:
        if ':' not in line or line.startswith((' ','\t')):raise Rejected('Invalid request header',400)
        key,value=line.split(':',1);value=value.strip()
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",key) or any(ord(c)<32 and c!='\t' or ord(c)==127 for c in value):raise Rejected('Invalid request header',400)
        lower=key.lower()
        if lower in ('host','content-length','transfer-encoding') and lower in seen:raise Rejected('Ambiguous request framing',400)
        seen[lower]=value;headers.append((key,value))
    if 'transfer-encoding' in seen or 'expect' in seen or 'upgrade' in seen:raise Rejected('This cleartext transfer mode is unsupported; use HTTPS',501)
    size=seen.get('content-length','0')
    if not re.fullmatch('[0-9]{1,10}',size) or int(size)>MAX_BODY:raise Rejected('Invalid or excessive cleartext body size',413)
    try:
        parsed=urlsplit('//'+target if method=='CONNECT' else target)
        if parsed.username is not None or parsed.password is not None or parsed.fragment:raise ValueError()
        host=parsed.hostname
        if host is None:raise ValueError()
        if method=='CONNECT':
            if parsed.path or parsed.query:raise ValueError()
            port=parsed.port or 443;path=''
            if port not in (443,8443) or int(size)!=0:raise ValueError()
        else:
            if parsed.scheme!='http':raise ValueError()
            port=parsed.port or 80;path=parsed.path or '/'
            if parsed.query:path+='?'+parsed.query
    except ValueError:raise Rejected('Invalid proxy destination',400)
    expected=host.lower().rstrip('.')
    if 'host' in seen:
        try:authority=urlsplit('//'+seen['host']);header_port=authority.port or (443 if method=='CONNECT' else 80)
        except ValueError:raise Rejected('Invalid Host header',400)
        if authority.hostname is None or authority.username is not None or authority.path or authority.query or authority.fragment or authority.hostname.lower().rstrip('.')!=expected or header_port!=port:raise Rejected('Destination and Host differ',400)
    return Request(method,target,host,port,path,headers,int(size),leftover)

def respond(client,status,message):
    body=message.encode('utf-8')
    client.sendall(f'HTTP/1.1 {status} OFFGRID\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n'.encode()+body)

def tunnel(client,upstream,initial=b'',idle=300,guard=None):
    client.setblocking(False);upstream.setblocking(False)
    peers={client:upstream,upstream:client};pending={client:bytearray(),upstream:bytearray(initial)}
    reading={client:True,upstream:True};shutdown={client:False,upstream:False}
    selector=selectors.DefaultSelector();last=time.monotonic()
    try:
        while time.monotonic()-last<idle:
            if guard is not None and not guard():return
            for sock in peers:
                if not reading[peers[sock]] and not pending[sock] and not shutdown[sock]:
                    try:sock.shutdown(socket.SHUT_WR)
                    except OSError:pass
                    shutdown[sock]=True
                flags=(selectors.EVENT_READ if reading[sock] and len(pending[peers[sock]])<65536 else 0)|(selectors.EVENT_WRITE if pending[sock] else 0)
                try:selector.unregister(sock)
                except KeyError:pass
                if flags:selector.register(sock,flags)
            if not any(reading.values()) and not any(pending.values()):return
            for event,flags in selector.select(1):
                if guard is not None and not guard():return
                sock=event.fileobj
                if flags&selectors.EVENT_READ:
                    try:data=sock.recv(min(65536,65536-len(pending[peers[sock]])))
                    except BlockingIOError:continue
                    if data:pending[peers[sock]].extend(data);last=time.monotonic()
                    else:reading[sock]=False
                if flags&selectors.EVENT_WRITE:
                    try:sent=sock.send(pending[sock])
                    except BlockingIOError:continue
                    del pending[sock][:sent]
                    if sent:last=time.monotonic()
    finally:selector.close()

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        client=self.request;client.settimeout(10);started=False
        try:
            request=read_request(client)
            policy=self.server.policy()
            if request.method=='GET' and request.target=='http://offgrid-filter.local/health':
                import json
                health=getattr(self.server.policy,'health',None)
                extra=health() if health is not None else {}
                respond(client,200,json.dumps({'manager':'offgrid-local-proxy-v1','ready':True,'domains':len(policy.domains),'active':policy.enabled,'safesearch_engines':['Google','Bing'] if policy.enabled and policy.safe_search else [],**extra}));return
            route=policy.route(request.host,request.port)
            with self.server.connector(route) as upstream:
                if request.method=='CONNECT':
                    client.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n');started=True
                    tunnel(client,upstream,request.leftover,guard=lambda:self.server.policy().route(request.host,request.port)==route);return
                connection_headers={value.lower().strip() for key,value in request.headers if key.lower()=='connection' for value in value.split(',')}
                if connection_headers & {'host','content-length','transfer-encoding'}:raise Rejected('Invalid framing connection token',400)
                excluded={'connection','proxy-connection','proxy-authorization','proxy-authenticate','keep-alive','te','trailer','host'}|connection_headers
                upstream.settimeout(30)
                host=('['+route.requested_host+']' if ':' in route.requested_host else route.requested_host)+(':'+str(route.port) if route.port!=80 else '')
                header=f'{request.method} {request.path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n'
                for key,value in request.headers:
                    if key.lower() not in excluded:header+=f'{key}: {value}\r\n'
                upstream.sendall(header.encode('latin1')+b'\r\n')
                remaining=request.length;initial=request.leftover[:remaining]
                if initial:upstream.sendall(initial);remaining-=len(initial)
                while remaining:
                    data=client.recv(min(65536,remaining))
                    if not data:raise Rejected('Incomplete request body',400)
                    upstream.sendall(data);remaining-=len(data)
                # One cleartext request per connection, preventing request
                # pipelining from introducing an unchecked second destination.
                while True:
                    data=upstream.recv(65536)
                    if not data:return
                    if self.server.policy().route(request.host,request.port)!=route:raise Rejected('OFFGRID policy changed; reconnect')
                    client.sendall(data);started=True
        except Rejected as error:
            if not started:
                try:respond(client,error.status,str(error))
                except OSError:pass
        except (OSError,ValueError):
            if not started:
                try:respond(client,502,'OFFGRID web filter is unavailable or destination cannot be reached')
                except OSError:pass

class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
    daemon_threads=True;block_on_close=False;allow_reuse_address=False
    def __init__(self,address,policy,*,connector=connect,listener=None):
        self.policy=policy;self.connector=connector;self.slots=threading.BoundedSemaphore(128)
        super().__init__(address,Handler,bind_and_activate=listener is None)
        if listener is not None:self.socket.close();self.socket=listener;self.server_address=listener.getsockname()
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            try:respond(request,503,'OFFGRID proxy connection limit reached')
            finally:self.shutdown_request(request)
            return
        try:super().process_request(request,address)
        except Exception:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
    def handle_error(self,request,address):
        # Intentionally no request, URL, address or browsing-history logging.
        pass
