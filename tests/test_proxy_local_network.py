"""Exercise actual curl traffic through local HTTP proxies, without remote services."""
import base64
import os
import select
import socket
import socketserver
import threading
import unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlsplit

from protocol.session import BrowserSession
from protocol.proxy_chain import _read_exact, _read_socks_address


class ThreadedProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ConnectProxy(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        header = b""
        while b"\r\n\r\n" not in header:
            chunk = self.request.recv(1)
            if not chunk:
                return
            header += chunk
        first = header.split(b"\r\n",1)[0].decode()
        self.server.requests.append((first,header))
        expected = b"Proxy-Authorization: basic " + base64.b64encode(b"user:p@ss")
        if expected.lower() not in header.lower():
            self.request.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            return
        method, destination, _ = first.split(" ",2)
        if method == "CONNECT":
            host, port = destination.rsplit(":",1)
        else:
            parsed = urlsplit(destination)
            host, port = parsed.hostname, parsed.port
        with socket.create_connection((host,int(port)),timeout=3) as remote:
            if method == "CONNECT":
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                lines=header.split(b"\r\n")
                lines[0]=f"GET {parsed.path} HTTP/1.1".encode()
                lines=[line for line in lines if not line.lower().startswith(b"proxy-authorization:")]
                remote.sendall(b"\r\n".join(lines))
            while True:
                readable, _, _ = select.select([self.request,remote],[],[],3)
                if not readable:
                    return
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    (remote if source is self.request else self.request).sendall(data)


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(dict(self.headers))
        self.send_response(200)
        self.send_header("Content-Length","2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self,*args):
        pass


class SocksProxy(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        version, count = _read_exact(self.request,2)
        assert version == 5
        assert 2 in _read_exact(self.request,count)
        self.request.sendall(b"\x05\x02")
        version, count = _read_exact(self.request,2)
        username = _read_exact(self.request,count)
        count = _read_exact(self.request,1)[0]
        password = _read_exact(self.request,count)
        assert version == 1 and username == b"user" and password == b"p@ss"
        self.request.sendall(b"\x01\x00")
        version, command, reserved, kind = _read_exact(self.request,4)
        assert (version,command,reserved) == (5,1,0)
        host, port = _read_socks_address(self.request,kind)
        self.server.requests.append((f"CONNECT {host}:{port}",b""))
        with socket.create_connection((host,port),timeout=3) as remote:
            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            while True:
                readable, _, _ = select.select([self.request,remote],[],[],3)
                if not readable:
                    return
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    (remote if source is self.request else self.request).sendall(data)


class LocalProxyTests(unittest.TestCase):
    def start(self,stack,server):
        server.requests = []
        thread = threading.Thread(target=server.serve_forever,kwargs={"poll_interval":0.02},daemon=True)
        thread.start()
        stack.callback(server.server_close)
        stack.callback(server.shutdown)
        return server

    def check_chain(self,handler,scheme):
        with ExitStack() as stack:
            origin = self.start(stack,ThreadingHTTPServer(("127.0.0.1",0),Origin))
            upstream = self.start(stack,ThreadedProxy(("127.0.0.1",0),ConnectProxy))
            target = self.start(stack,ThreadedProxy(("127.0.0.1",0),handler))
            url = f"http://127.0.0.1:{origin.server_port}/probe"
            target_url = f"{scheme}://user:p%40ss@127.0.0.1:{target.server_address[1]}"
            upstream_url = f"http://user:p%40ss@127.0.0.1:{upstream.server_address[1]}"
            env = {"PROXY_POOL":"[]","PROXY_POOL_UPSTREAM_PROXY":upstream_url,
                   "NO_PROXY":"*","no_proxy":"*","HTTP_PROXY":"http://127.0.0.1:1", "http_proxy":"http://127.0.0.1:1"}
            with patch.dict(os.environ,env):
                with BrowserSession(proxy=target_url,detect_exit_geo=False) as session:
                    response = session.get(url,timeout=4)
                    self.assertEqual(response.status_code,200)
                    self.assertEqual(response.text,"OK")
                    self.assertEqual(session.proxy_target,target_url)
                    self.assertIsNotNone(session._proxy_pool_relay)
                    relay = session._proxy_pool_relay
                self.assertIsNone(relay._listener)
                self.assertEqual(len(upstream.requests),1)
                self.assertEqual(len(target.requests),1)
                self.assertIn(f":{target.server_address[1]}",upstream.requests[0][0])
                self.assertIn(f":{origin.server_port}",target.requests[0][0])
                with BrowserSession(proxy="",detect_exit_geo=False) as direct:
                    self.assertEqual(direct.get(url,timeout=4).status_code,200)
                    self.assertIsNone(direct._proxy_pool_relay)
                self.assertEqual(len(upstream.requests),1)
                self.assertEqual(len(target.requests),1)
            self.assertEqual(len(origin.requests),2)
            self.assertFalse(any(key.lower()=="proxy-authorization" for key in origin.requests[0]))

    def test_authenticated_http_chain_and_direct_ignore_environment(self):
        self.check_chain(ConnectProxy,"http")

    def test_authenticated_socks_chain_and_direct_ignore_environment(self):
        self.check_chain(SocksProxy,"socks5h")
