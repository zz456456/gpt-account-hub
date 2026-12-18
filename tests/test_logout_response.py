"""Logout acknowledgements need a different response contract from MFA enrollment."""
import json
import unittest
from unittest.mock import Mock

from protocol.security import LogoutAllError, logout_all_devices


class Response:
    def __init__(self, status, text, headers=None):
        self.status_code, self.text, self.headers = status, text, headers or {}

    def json(self):
        return json.loads(self.text)


class LogoutResponseTests(unittest.TestCase):
    def session(self, response):
        session = Mock(device_id="test-device")
        session.navigator_language.return_value = "en-US"
        session.get_chatgpt_headers.return_value = {}
        session.post.return_value = response
        return session

    def test_success_allows_empty_null_true_and_object(self):
        for status, text in ((204,""),(200,""),(200," \n"),(200,"null"),(200,"true"),(200,"{}"),(200,'{"success":true}')):
            with self.subTest(status=status, text=text):
                session = self.session(Response(status,text))
                logout_all_devices(session,"test-token")
                session.post.assert_called_once()
                self.assertFalse(session.post.call_args.kwargs["allow_redirects"])
                self.assertEqual(session.post.call_args.kwargs["headers"]["authorization"],"Bearer test-token")

    def test_business_failure_still_rejects_http_200(self):
        for text in ('false','"error"','{"success":false}','{"ok":false}','{"status":"error"}'):
            with self.subTest(text=text):
                session = self.session(Response(200,text))
                with self.assertRaises(LogoutAllError) as raised:
                    logout_all_devices(session,"test-token")
                self.assertEqual(raised.exception.response.status_code,200)
                session.post.assert_called_once()

    def test_html_and_invalid_json_preserve_http_status(self):
        for text, kind in (("<html>challenge</html>","html"),("not json","non-json")):
            with self.subTest(kind=kind):
                session = self.session(Response(200,text))
                with self.assertRaises(LogoutAllError) as raised:
                    logout_all_devices(session,"test-token")
                self.assertEqual(raised.exception.response_format,kind)
                self.assertIn("HTTP 200",str(raised.exception))
                session.post.assert_called_once()

    def test_server_error_contains_safe_code_and_request_id(self):
        response = Response(403,json.dumps({"error":{"code":"access_denied","message":"do-not-log-secret"}}),
                            {"X-Request-ID":"request-123"})
        session = self.session(response)
        with self.assertRaises(LogoutAllError) as raised:
            logout_all_devices(session,"test-token")
        message = str(raised.exception)
        self.assertIn("HTTP 403",message)
        self.assertIn("access_denied",message)
        self.assertIn("request-123",message)
        self.assertNotIn("do-not-log-secret",message)
        self.assertNotIn("test-token",message)

    def test_redirect_is_not_a_success(self):
        session = self.session(Response(302,"",{"Location":"https://chatgpt.com/auth/login?secret=hidden"}))
        with self.assertRaises(LogoutAllError) as raised:
            logout_all_devices(session,"test-token")
        self.assertIn("HTTP 302",str(raised.exception))
        self.assertNotIn("hidden",str(raised.exception))
        session.post.assert_called_once()
