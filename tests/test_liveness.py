"""Verify the extracted liveness request sequence before any 2FA mutation."""
import json
from types import SimpleNamespace
from curl_cffi.requests import Cookies
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

from protocol import liveness
from fakes import EMAIL, SECRET, Response


class LoginSession:
    device_id = "device"
    auth_session_logging_id = "auth-session"

    def __init__(self):
        self.calls = []
        self._registration_password = "password"
        self._registration_totp_secret = SECRET
        self._pending_totp_enrollment = None
        self.authenticated = False
        self.session = SimpleNamespace(cookies=Cookies())
        self.omit_cookie = False
        self.callback_failures = 0
        self.fetch_failures = 0
        self.password_rejected = False
        self.challenge_rejected = False
        self.email = EMAIL

    def headers(self, **kwargs):
        return {}

    get_chatgpt_navigate_headers = headers
    get_auth_navigate_headers = headers
    get_nextauth_headers = headers
    get_auth_headers = headers

    def navigator_language(self):
        return "en-US"

    def get(self, url, **kwargs):
        path = urlparse(url).path
        self.calls.append(("GET", path))
        if path == "/api/auth/providers":
            return Response({"openai":{}})
        if path == "/api/auth/csrf":
            return Response({"csrfToken":"csrf"})
        if path == "/api/auth/session":
            if not self.authenticated:
                return Response({})
            if self.fetch_failures:
                self.fetch_failures -= 1
                return Response({},503)
            return Response({"accessToken":"fresh-token","user":{"email":self.email}})
        if path == "/authorize":
            response = Response({})
            response.url = "https://auth.openai.com/log-in/password"
            return response
        if path == "/authorize/continue":
            if self.callback_failures:
                self.callback_failures -= 1
                return Response({},503)
            self.authenticated = True
            if not self.omit_cookie:
                self.session.cookies.set("__Secure-next-auth.session-token","cookie-login",domain=".chatgpt.com",path="/",secure=True)
        return Response({})

    def post(self, url, **kwargs):
        path = urlparse(url).path
        self.calls.append(("POST",path))
        if path == "/api/auth/signin/openai":
            return Response({"url":"https://auth.openai.com/authorize"})
        if path == "/api/accounts/password/verify":
            assert json.loads(kwargs["data"])["password"] == "password"
            if self.password_rejected:
                return Response({"success":False})
            return Response({"page":{"type":"mfa_challenge","payload":{"factor_id":"old-factor"}},"continue_url":"https://auth.openai.com/mfa-challenge/old-factor"})
        if path == "/api/accounts/mfa/issue_challenge":
            return Response({"success":not self.challenge_rejected})
        if path == "/api/accounts/mfa/verify":
            assert len(json.loads(kwargs["data"])["code"]) == 6
            return Response({"continue_url":"https://auth.openai.com/authorize/continue"})
        raise AssertionError(url)


class LivenessTests(unittest.TestCase):
    def setUp(self):
        self.session = LoginSession()
        for target, kwargs in (
            ("protocol.chatgpt_bootstrap.anonymous_bootstrap",{}),
            ("protocol.openai_auth.request_sentinel_token",{"return_value":{}}),
            ("protocol.openai_auth.build_sentinel_header",{"return_value":("sentinel",None)}),
            ("protocol.liveness.sleep",{}),
        ):
            patcher = patch(target,**kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_original_web_login_sequence_and_totp(self):
        self.assertEqual(liveness.login_for_token(self.session,EMAIL)["accessToken"],"fresh-token")
        self.assertTrue(self.session.authenticated)
        self.assertEqual(self.session.calls,[
            ("GET","/auth/login"),
            ("GET","/api/auth/providers"),
            ("GET","/api/auth/session"),
            ("GET","/api/auth/csrf"),
            ("GET","/api/auth/session"),
            ("POST","/api/auth/signin/openai"),
            ("GET","/authorize"),
            ("POST","/api/accounts/password/verify"),
            ("POST","/api/accounts/mfa/issue_challenge"),
            ("POST","/api/accounts/mfa/verify"),
            ("GET","/authorize/continue"),
            ("GET","/api/auth/session"),
        ])

    def test_session_fetch_retry_never_replays_callback(self):
        self.session.fetch_failures = 1
        liveness.login_for_token(self.session,EMAIL)
        self.assertEqual(self.session.calls.count(("GET","/authorize/continue")),1)
        self.assertEqual(self.session.calls.count(("GET","/api/auth/session")),4)

    def test_password_or_totp_rejection_stops_before_callback(self):
        for attribute in ("password_rejected","challenge_rejected"):
            with self.subTest(attribute=attribute):
                session = LoginSession()
                setattr(session,attribute,True)
                with self.assertRaises(RuntimeError):
                    liveness.login_for_token(session,EMAIL)
                self.assertFalse(session.authenticated)

    def test_missing_password_stops_before_any_request(self):
        self.session._registration_password = ""
        with self.assertRaisesRegex(ValueError,"密码"):
            liveness.login_for_token(self.session,EMAIL)
        self.assertEqual(self.session.calls,[])

    def test_wrong_identity_is_rejected(self):
        self.session.email = "other@example.test"
        with self.assertRaisesRegex(RuntimeError,"邮箱不匹配"):
            liveness.login_for_token(self.session,EMAIL)
