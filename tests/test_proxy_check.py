import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from protocol.proxy_check import check_proxy


class ProxyCheckTests(unittest.TestCase):
    def probe(self, *, response=None, error=None, proxy="socks5://user:secret@localhost:1080"):
        raw = Mock()
        raw.get.return_value = response
        raw.get.side_effect = error
        session = SimpleNamespace(session=raw)
        with patch("protocol.proxy_check.BrowserSession", return_value=session) as factory:
            result = check_proxy(proxy)
        factory.assert_called_once_with(proxy=proxy or None, detect_exit_geo=False)
        raw.get.assert_called_once_with("https://chatgpt.com/cdn-cgi/trace", timeout=15, allow_redirects=False)
        raw.close.assert_called_once()
        self.assertFalse(raw.trust_env)
        self.assertGreaterEqual(result["elapsed_ms"], 0)
        return result

    def test_success_reports_valid_exit_ip_for_proxy_and_direct(self):
        for proxy, ip in (("http://localhost:7890", "203.0.113.10"), ("", "2001:db8::1")):
            with self.subTest(proxy=proxy):
                result = self.probe(proxy=proxy, response=SimpleNamespace(status_code=200, text=f"fl=abc\nip={ip}\nloc=US\n"))
                self.assertTrue(result["ok"])
                self.assertEqual(result["ip"], ip)
                self.assertIn("直连" if not proxy else "代理", result["message"])

    def test_http_rejections_are_not_success(self):
        for status in (302, 403, 407, 502):
            result = self.probe(response=SimpleNamespace(status_code=status))
            self.assertFalse(result["ok"])
            self.assertIn("认证失败" if status == 407 else str(status), result["message"])

    def test_unexpected_body_is_not_success(self):
        for text in ("<html>login</html>", "ip=not-an-ip"):
            self.assertFalse(self.probe(response=SimpleNamespace(status_code=200, text=text))["ok"])

    def test_failure_does_not_expose_proxy_password(self):
        for code, expected in ((28, "超时"), (5, "解析"), (7, "无法连接"), (60, "TLS"), (97, "连接失败")):
            error = RuntimeError("socks5://user:secret@localhost:1080")
            error.code = code
            result = self.probe(error=error)
            self.assertFalse(result["ok"])
            self.assertIn(expected, result["message"])
            self.assertNotIn("secret", str(result))

    def test_initialization_failure_is_reported_without_credentials(self):
        with patch("protocol.proxy_check.BrowserSession", side_effect=RuntimeError("secret")):
            result = check_proxy("http://localhost:7890")
        self.assertFalse(result["ok"])
        self.assertNotIn("secret", str(result))
