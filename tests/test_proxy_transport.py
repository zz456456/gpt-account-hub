import os
import unittest
from unittest.mock import Mock, patch

from app import create_app
from protocol.proxy_transport import open_proxy_transport
from protocol.proxy_utils import normalize_proxy, mask_proxy_url
from protocol.session import BrowserSession
from settings import proxy as proxy_settings


class ProxyTransportTests(unittest.TestCase):
    def test_original_shorthand_encodes_credentials(self):
        for source, expected in (
            (" 127.0.0.1:7897 ","http://127.0.0.1:7897"),
            ("host.test:8080:user:p@ ss","http://user:p%40%20ss@host.test:8080"),
            ("user:p@ ss:host.test:8080","http://user:p%40%20ss@host.test:8080"),
            ("socks5h://user:pass\\@host.test:1080","socks5h://user:pass@host.test:1080"),
            ("[::1]:7897","http://[::1]:7897"),
        ):
            with self.subTest(source=source):
                self.assertEqual(normalize_proxy(source),expected)

    def test_invalid_urls_are_rejected_before_request(self):
        for value in (None,True,"ftp://host:80","http://host","http://host:0","http://host:65536",
                      "http://host:80/path","http://host:80?test","http://host:80#test","http://ho st:80"):
            with self.subTest(value=value),self.assertRaises(ValueError):
                normalize_proxy(value)

    def test_explicit_protocol_and_dns_mode_preserved(self):
        for scheme in ("http","https","socks4","socks4a","socks5","socks5h"):
            address=f"{scheme}://user:p%40ss@[::1]:1080"
            self.assertEqual(normalize_proxy(address),address)
            self.assertEqual(mask_proxy_url(address),f"{scheme}://***:***@[::1]:1080")

    def test_independent_pool_supports_json_and_multiline(self):
        for value in ('["host.test:8001","socks5h://host.test:8002"]',
                      "host.test:8001\nsocks5h://host.test:8002"):
            with patch.dict(os.environ,{"PROXY_POOL":value}):
                self.assertEqual(proxy_settings.pool(),["http://host.test:8001","socks5h://host.test:8002"])
        with patch.dict(os.environ,{"PROXY_POOL":"[]"}):
            self.assertEqual(proxy_settings.pick_proxy(),"")

    def test_direct_ignores_pool_and_upstream(self):
        with patch.dict(os.environ,{"PROXY_POOL":'not-valid',"PROXY_POOL_UPSTREAM_PROXY":"also-invalid"}):
            self.assertEqual(open_proxy_transport(""),("","",None))

    def test_explicit_target_does_not_use_pool(self):
        with patch.dict(os.environ,{"PROXY_POOL":"not-valid","PROXY_POOL_UPSTREAM_PROXY":""}):
            self.assertEqual(open_proxy_transport("host.test:8888"),("http://host.test:8888","http://host.test:8888",None))

    def test_upstream_uses_original_relay_and_retains_target(self):
        with patch.dict(os.environ,{"PROXY_POOL":'["socks5h://target.test:1080"]',
                                    "PROXY_POOL_UPSTREAM_PROXY":"127.0.0.1:7897"}), \
                patch("protocol.proxy_chain.ProxyChainRelay") as factory:
            relay=factory.return_value.start.return_value
            relay.proxy_url="http://127.0.0.1:12345"
            target, transport, actual=open_proxy_transport()
            self.assertEqual(target,"socks5h://target.test:1080")
            self.assertEqual(transport,relay.proxy_url)
            self.assertIs(actual,relay)
            factory.assert_called_once_with(target,"http://127.0.0.1:7897")

    def test_session_cleanup_closes_relay_if_client_initialization_fails(self):
        relay=Mock()
        with patch("protocol.proxy_transport.open_proxy_transport",return_value=("http://target:80","http://127.0.0.1:1234",relay)), \
                patch("protocol.session.Session",side_effect=RuntimeError("client init failed")):
            with self.assertRaises(RuntimeError):
                BrowserSession(proxy="http://target:80",detect_exit_geo=False)
        relay.close.assert_called_once()

    def test_session_disables_environment_proxies_for_direct_and_explicit_routes(self):
        with patch.dict(os.environ,{"PROXY_POOL":"[]","PROXY_POOL_UPSTREAM_PROXY":"",
                                    "HTTPS_PROXY":"http://invalid.test:8000","NO_PROXY":"*"}):
            for value in ("","127.0.0.1:7897"):
                with BrowserSession(proxy=value,detect_exit_geo=False) as session:
                    self.assertFalse(session.session.trust_env)
                    self.assertEqual(session.proxy_target,normalize_proxy(value))
                    if value:
                        self.assertEqual(session.session.proxies["https"],"http://127.0.0.1:7897")

    def test_unsupported_chain_never_falls_back_to_direct(self):
        with patch.dict(os.environ,{"PROXY_POOL_UPSTREAM_PROXY":"http://127.0.0.1:7897"}):
            for target in ("https://target.test:443","socks4://target.test:1080"):
                with self.assertRaises(ValueError):
                    open_proxy_transport(target)
