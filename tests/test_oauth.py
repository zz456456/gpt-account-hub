"""Protocol OAuth, account isolation and receiver-compatible export contracts."""
import base64
import hashlib
import io
import json
import queue
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pyotp
from curl_cffi.requests import Cookies
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

from app import create_app
from protocol import codex_oauth
from protocol.session import BrowserSession
from storage import Store
from tests.fakes import EMAIL, SECRET, Response


def jwt(claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJSUzI1NiJ9.{payload}.test-signature"


def token_response(email=EMAIL, **overrides):
    claims = dict(email=email, iss="https://auth.openai.com", aud=[codex_oauth.CLIENT_ID],
                  sub="user-123", exp=int(time.time()) + 3600)
    claims[codex_oauth.AUTH_CLAIM] = dict(chatgpt_account_id="account-123", chatgpt_user_id="user-123", chatgpt_plan_type="plus")
    return dict(access_token="oauth-access-token-private", refresh_token="oauth-refresh-token-private",
                id_token=jwt(claims), expires_in=3600, **overrides)


class ProtocolSession:
    device_id = "oauth-device"
    auth_session_logging_id = "oauth-session-logging"

    def __init__(self, data=None):
        self.data = data or token_response()
        self.calls = []
        self.error = None
        self.status = 200
        self.closed = False
        self.session = SimpleNamespace(cookies=Cookies())
        self.need_mfa = True
        self.need_email = False
        self.need_phone = False
        self.phone_send_results = []
        self.phone_validate_results = []
        self.email_first = False
        self.direct_callback = False
        self.metadata_source = "response"
        self.callback_override = None
        self.password_result = None
        self.token_count = 0
        self.callback_count = 0
        self.before_token = lambda: None

    def get_auth_headers(self, **kwargs):
        return {}

    get_auth_navigate_headers = get_auth_headers

    def callback(self):
        return self.callback_override or codex_oauth.REDIRECT_URI + "?" + urlencode(dict(code="one-time-code-private", state=self.state))

    def ready(self):
        if self.need_phone:
            return {"page":{"type":"add_phone"}, "continue_url":"https://auth.openai.com/add-phone"}
        if self.direct_callback:
            return {"page":{"type":"external_url", "payload":{"url":self.callback()}}}
        metadata = {"workspaces":[{"id":"business-workspace", "type":"business"}, {"id":"personal-workspace", "type":"personal"}]}
        result = {"page":{"type":"consent"}, "continue_url":"https://auth.openai.com/consent"}
        if self.metadata_source == "response":
            result["oai-client-auth-session"] = metadata
        elif self.metadata_source in {"cookie", "foreign-cookie"}:
            payload = base64.urlsafe_b64encode(json.dumps(metadata).encode()).decode().rstrip("=")
            self.session.cookies.set("oai-client-auth-session", payload + ".signature", path="/", secure=True,
                                     domain="auth.openai.com" if self.metadata_source == "cookie" else "evil.example")
        return result

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        assert urlsplit(url).hostname == "auth.openai.com", url
        assert kwargs.get("allow_redirects") is False
        if urlsplit(url).path == "/oauth/authorize":
            self.auth_params = parse_qs(urlsplit(url).query)
            self.state = self.auth_params["state"][0]
            response = Response(None, 302)
            response.headers["location"] = "/log-in"
            return response
        return Response(None)

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        assert urlsplit(url).hostname == "auth.openai.com", url
        assert kwargs.get("allow_redirects") is False
        step = urlsplit(url).path
        if step == "/oauth/token":
            self.token_count += 1
            self.before_token()
            if self.error:
                raise self.error
            form = parse_qs(kwargs["data"])
            assert form["code"] == ["one-time-code-private"]
            challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"][0].encode()).digest()).decode().rstrip("=")
            assert [challenge] == self.auth_params["code_challenge"]
            return Response(self.data, self.status)
        data = json.loads(kwargs["data"])
        if step.endswith("/authorize/continue"):
            assert data["username"]["kind"] == "email"
            if self.email_first:
                return Response({"page":{"type":"email_otp_verification"}, "continue_url":"/email-verification"})
            return Response({"page":{"type":"login_password"}, "continue_url":"/log-in/password"})
        if step.endswith("/password/verify"):
            assert data["password"]
            if self.password_result is not None:
                return Response(self.password_result)
            if self.need_email:
                return Response({"page":{"type":"email_otp_verification"}, "continue_url":"/email-verification"})
            if self.need_mfa:
                return Response({"page":{"type":"mfa_challenge", "payload":{"factor_id":"factor-123"}}, "continue_url":"/mfa-challenge/factor-123"})
            return Response(self.ready())
        if step.endswith("/email-otp/validate"):
            self.callback_count += 1
            assert data["code"] == "123456"
            if self.email_first:
                return Response({"page":{"type":"login_password"}, "continue_url":"/log-in/password"})
            if self.need_mfa:
                return Response({"page":{"type":"mfa_challenge", "payload":{"factor_id":"factor-123"}}, "continue_url":"/mfa-challenge/factor-123"})
            return Response(self.ready())
        if step.endswith("/mfa/issue_challenge"):
            assert data == {"id":"factor-123", "type":"totp", "force_fresh_challenge":False}
            return Response({"success":True})
        if step.endswith("/mfa/verify"):
            assert pyotp.TOTP(SECRET).verify(data["code"], valid_window=1)
            return Response(self.ready())
        if step.endswith("/add-phone/send"):
            assert data["phone_number"].startswith("+")
            if self.phone_send_results:
                result = self.phone_send_results.pop(0)
                if isinstance(result, Exception):
                    raise result
                return result
            return Response({"page":{"type":"phone_otp_verification"}, "continue_url":"/phone-verification"})
        if step.endswith("/phone-otp/validate"):
            assert len(data["code"]) == 6
            if self.phone_validate_results:
                result = self.phone_validate_results.pop(0)
                if isinstance(result, Exception):
                    raise result
                return result
            self.need_phone = False
            return Response(self.ready())
        if step.endswith("/workspace/select"):
            assert data == {"workspace_id":"personal-workspace"}
            response = Response(None, 302)
            response.headers["location"] = self.callback()
            return response
        raise AssertionError(step)

    def close(self):
        self.closed = True


class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = create_app(self.root, workers=1)
        self.service = self.app.extensions["twofa_service"]
        self.store = self.app.extensions["twofa_store"]
        self.addCleanup(self.service.close)
        self.client = self.app.test_client()
        self.record = dict(email=EMAIL, password="password-private", access_token="web-token-private", totp_secret=SECRET)
        self.store.import_accounts([self.record])
        self.id = self.store.list()[0]["id"]
        self.path = f"/api/accounts/{self.id}/oauth"

    def start(self, proxy=None):
        response = self.client.post(self.path + "/start", json={"proxy":proxy})
        self.assertEqual(response.status_code, 202, response.get_json())
        self.assertEqual(response.get_json(), {"accepted":True, "id":self.id})
        return response.get_json()

    def drain(self):
        self.service.executor.submit(lambda: None).result(timeout=5)

    def authorize(self, session=None, proxy=None):
        session = session or ProtocolSession()
        with patch("service.BrowserSession", return_value=session), patch("protocol.codex_oauth.request_sentinel_token", return_value={}), patch("protocol.codex_oauth.build_sentinel_header", return_value=("sentinel-private", "so-private")):
            self.start(proxy)
            self.drain()
        return session

    def test_complete_protocol_chain_pkce_password_totp_workspace_and_tokens(self):
        session = self.authorize()
        row = self.store.get(self.id)
        self.assertEqual(row["oauth_status"], "authorized", row.get("oauth_error"))
        self.assertEqual(row["oauth"]["account_id"], "account-123")
        self.assertEqual(row["status"], "success")
        self.assertEqual(session.token_count, 1)
        steps = [urlsplit(url).path for method, url, _ in session.calls if method == "POST"]
        self.assertEqual(steps, ["/api/accounts/authorize/continue", "/api/accounts/password/verify", "/api/accounts/mfa/issue_challenge", "/api/accounts/mfa/verify", "/api/accounts/workspace/select", "/oauth/token"])
        self.assertEqual(session.auth_params["client_id"], [codex_oauth.CLIENT_ID])
        self.assertEqual(session.auth_params["code_challenge_method"], ["S256"])
        self.assertEqual(session.auth_params["ext-oai-did"], [session.device_id])
        self.assertEqual(session.callback_count, 0)
        self.assertTrue(session.closed)
        for field in ("access_token", "totp_secret", "password"):
            self.assertEqual(row[field], self.record[field])
        self.assertEqual(Store(self.store.path).get(self.id)["oauth"], row["oauth"])

    def test_direct_callback_cookie_workspace_and_absent_mfa(self):
        for mode in ("direct", "cookie", "no-mfa"):
            with self.subTest(mode=mode):
                session = ProtocolSession()
                session.direct_callback = mode == "direct"
                session.metadata_source = "cookie" if mode == "cookie" else "response"
                session.need_mfa = mode != "no-mfa"
                self.authorize(session)
                self.assertEqual(self.store.get(self.id)["oauth_status"], "authorized", self.store.get(self.id)["oauth_error"])
                self.assertEqual(session.token_count, 1)
                self.assertFalse(any(urlsplit(url).hostname == "localhost" for _, url, _ in session.calls))
                if mode == "no-mfa":
                    self.assertFalse(any("/mfa/" in url for _, url, _ in session.calls))

    def test_proxy_defaults_temporary_override_and_forced_direct(self):
        self.store.set_proxy(self.id, "socks5h://127.0.0.1:1080")
        for proxy, expected in ((None, "socks5h://127.0.0.1:1080"), ("http://127.0.0.1:7890", "http://127.0.0.1:7890"), ("", "")):
            with self.subTest(proxy=proxy), patch("service.BrowserSession", return_value=ProtocolSession()) as factory, patch("protocol.codex_oauth.request_sentinel_token", return_value={}), patch("protocol.codex_oauth.build_sentinel_header", return_value=("sentinel", None)):
                self.start(proxy)
                self.drain()
                self.assertEqual(factory.call_args.kwargs["proxy"], expected)
                self.assertEqual(self.store.get(self.id)["proxy"], "socks5h://127.0.0.1:1080")

    def test_invalid_callback_state_and_foreign_redirects_stop_before_token_exchange(self):
        for value in (codex_oauth.REDIRECT_URI + "?code=secret&state=wrong", "http://localhost:18680/?code=secret", "https://evil.example/?code=secret"):
            session = ProtocolSession()
            session.direct_callback = True
            session.callback_override = value
            self.authorize(session)
            self.assertEqual(self.store.get(self.id)["oauth_status"], "failed")
            self.assertEqual(session.token_count, 0)
            self.assertFalse(any(urlsplit(url).hostname != "auth.openai.com" for _, url, _ in session.calls))

    def test_email_otp_uses_existing_page_submission_and_resumes_mfa(self):
        ready = threading.Event()
        original = self.store.patch
        def record_status(*args, **changes):
            original(*args, **changes)
            if changes.get("status") == "awaiting_otp":
                ready.set()
        session = ProtocolSession()
        session.need_email = True
        with patch("service.BrowserSession", return_value=session), patch("protocol.codex_oauth.request_sentinel_token", return_value={}) as sentinel, patch("protocol.codex_oauth.build_sentinel_header", return_value=("sentinel", None)), patch.object(self.store, "patch", side_effect=record_status):
            self.start()
            self.assertTrue(ready.wait(3))
            row = self.store.get(self.id)
            self.assertEqual(row["status"], "awaiting_otp")
            self.assertEqual(row["otp_email"], EMAIL)
            self.assertEqual(self.client.post(f"/api/accounts/{self.id}/otp", json={"code":"123456"}).status_code, 200)
            self.drain()
            self.assertEqual(self.store.get(self.id)["oauth_status"], "authorized")
            self.assertIn("email_otp_validate", [call.args[1] for call in sentinel.call_args_list])
        self.assertEqual(session.callback_count, 1)

    def test_phone_and_sms_submission_resumes_oauth_and_rejects_stale_input(self):
        session = ProtocolSession()
        session.need_phone = True
        session.phone_send_results = [Response({"error":{"code":"phone_max_usage_exceeded"}}, 403)]
        session.phone_validate_results = [Response({"error":{"code":"wrong_phone_otp_code"}}, 400)]
        # Exercise the real 403 breaker: the corrected number must be allowed
        # through only after an explicit input rejection resets this breaker.
        session.blocked_until, session.blocked_reason = 0, ""
        session._observe_cf_cookie_changes = Mock()
        session._parse_retry_after = BrowserSession._parse_retry_after
        session.reset_circuit_breaker = Mock(side_effect=lambda: BrowserSession.reset_circuit_breaker(session))
        original_post = session.post
        def post(url, **kwargs):
            BrowserSession._raise_if_circuit_open(session)
            return BrowserSession._observe_response_for_circuit_breaker(session, original_post(url, **kwargs), url)
        session.post = post
        waiting = queue.Queue()
        original = self.store.patch
        def track(*args, **changes):
            original(*args, **changes)
            if changes.get("status") == "awaiting_otp":
                waiting.put(changes)
        def submit(kind, value, request_id, account_id=None):
            return self.client.post(f"/api/accounts/{account_id or self.id}/oauth/phone", json={
                "kind":kind, "value":value, "request_id":request_id})
        with patch("service.BrowserSession", return_value=session), patch("protocol.codex_oauth.request_sentinel_token", return_value={}), patch("protocol.codex_oauth.build_sentinel_header", return_value=("sentinel", None)), patch.object(self.store, "patch", side_effect=track):
            self.start()
            number = waiting.get(timeout=3)
            request_id = number["otp_request_id"]
            self.assertEqual(number["otp_kind"], "phone")
            self.assertIsNone(number["otp_email"])
            for kind, value, token in (("phone", "123", request_id), ("phone", "+14155552671", "stale"),
                                       ("sms", "654321", request_id), ([], "654321", request_id)):
                self.assertEqual(submit(kind, value, token).status_code, 400)
            self.assertEqual(submit("phone", "+14155552671", request_id, 999).status_code, 400)
            self.assertEqual(self.client.post(f"/api/accounts/{self.id}/otp", json={"code":"654321"}).status_code, 400)
            self.assertFalse(any(url.endswith("/add-phone/send") for _, url, _ in session.calls))
            self.assertEqual(submit("phone", "14155552671", request_id).status_code, 200)
            number_retry = waiting.get(timeout=3)
            self.assertEqual(number_retry["otp_kind"], "phone")
            self.assertIn("使用上限", number_retry["otp_message"])
            self.assertIn("重新输入", number_retry["otp_message"])
            self.assertNotEqual(number_retry["otp_request_id"], request_id)
            session.reset_circuit_breaker.assert_called_once()
            self.assertEqual(sum(url.endswith("/add-phone/send") for _, url, _ in session.calls), 1)
            self.assertEqual(submit("phone", "+14155552672", request_id).status_code, 400)
            self.assertEqual(submit("phone", "14155552672", number_retry["otp_request_id"]).status_code, 200)
            sms = waiting.get(timeout=3)
            self.assertEqual(sms["otp_kind"], "sms")
            self.assertEqual(submit("phone", "+14155552671", request_id).status_code, 400)
            self.assertEqual(submit("sms", "bad", sms["otp_request_id"]).status_code, 400)
            self.assertEqual(submit("sms", "654321", sms["otp_request_id"]).status_code, 200)
            retry = waiting.get(timeout=3)
            self.assertEqual(retry["otp_kind"], "sms")
            self.assertNotEqual(retry["otp_request_id"], sms["otp_request_id"])
            self.assertEqual(submit("sms", "654321", sms["otp_request_id"]).status_code, 400)
            self.assertEqual(submit("sms", "123456", retry["otp_request_id"]).status_code, 200)
            self.drain()
        row = self.store.get(self.id)
        self.assertEqual(row["oauth_status"], "authorized", row.get("oauth_error"))
        self.assertIsNone(row["otp_kind"])
        self.assertIsNone(row["otp_request_id"])
        self.assertEqual(session.token_count, 1)
        self.assertTrue(session.closed)
        self.assertEqual(sum(url.endswith("/add-phone/send") for _, url, _ in session.calls), 2)
        persisted = json.dumps(row) + self.client.get(f"/api/accounts/{self.id}/log").get_data(as_text=True)
        for secret in ("+14155552671", "+14155552672", "654321", "123456"):
            self.assertNotIn(secret, persisted)

    def test_phone_usage_rejections_stop_after_three_inputs(self):
        session = ProtocolSession()
        session.need_phone = True
        session.phone_send_results = [Response({"error":{"code":"phone_max_usage_exceeded"}}, 403) for _ in range(3)]
        with patch.object(self.service, "wait_otp", return_value="+14155552671") as wait:
            self.authorize(session)
        row = self.store.get(self.id)
        self.assertEqual(row["oauth_status"], "failed")
        self.assertIn("使用上限", row["oauth_error"])
        self.assertEqual(wait.call_count, 3)
        self.assertEqual(sum(url.endswith("/add-phone/send") for _, url, _ in session.calls), 3)
        self.assertEqual(session.token_count, 0)

    def test_phone_number_rejection_can_be_corrected_and_sms_only_step_is_supported(self):
        for sms_only in (False, True):
            session = ProtocolSession()
            session.need_phone = True
            if sms_only:
                session.password_result = {"page":{"type":"phone_otp_verification"}, "continue_url":"/phone-verification"}
            else:
                session.phone_send_results = [Response({"error":{"code":"phone_number_in_use"}}, 400)]
            inputs = []
            def provide(row, *, kind, message):
                inputs.append(kind)
                return "+14155552671" if kind == "phone" else "123456"
            with self.subTest(sms_only=sms_only), patch.object(self.service, "wait_otp", side_effect=provide):
                self.authorize(session)
                self.assertEqual(self.store.get(self.id)["oauth_status"], "authorized", self.store.get(self.id).get("oauth_error"))
                self.assertEqual(inputs, ["sms"] if sms_only else ["phone", "phone", "sms"])

    def test_phone_uncertain_responses_are_not_retried_and_preserve_previous_tokens(self):
        self.authorize()
        previous = self.store.get(self.id)["oauth"]
        for sending, response in ((True, TimeoutError("private-body")),
                                  (True, Response({"error":{"code":"rate_limited"}}, 429)),
                                  (True, Response({"page":{"type":"consent"}})),
                                  (False, TimeoutError("private-body")),
                                  (False, Response({"success":True})),
                                  (False, Response({"error_code":"denied", "continue_url":"/consent"})),
                                  (False, Response({"continue_url":"/phone-verification"})),
                                  (False, Response({"error":{"code":"wrong_phone_otp_code"}}, 503))):
            session = ProtocolSession()
            session.need_phone = True
            (session.phone_send_results if sending else session.phone_validate_results).append(response)
            with self.subTest(sending=sending, response=response), patch.object(self.service, "wait_otp", side_effect=lambda row, kind, message: "+14155552671" if kind == "phone" else "123456"):
                self.authorize(session)
                row = self.store.get(self.id)
                self.assertEqual(row["oauth_status"], "failed")
                self.assertEqual(row["oauth"], previous)
                self.assertEqual(session.token_count, 0)
                target = "/add-phone/send" if sending else "/phone-otp/validate"
                self.assertEqual(sum(url.endswith(target) for _, url, _ in session.calls), 1)
                self.assertNotIn("private-body", row["oauth_error"])

    def test_phone_403_diagnostics_preserve_tokens_without_resending_or_exposing_input(self):
        self.authorize()
        previous = self.store.get(self.id)["oauth"]
        for sending, code in ((True, "phone_number_blocked"), (False, "access_denied")):
            session = ProtocolSession()
            session.need_phone = True
            response = Response({"error":{"code":code, "message":"private-body +14155552671 654321"}}, 403)
            response.headers = {"X-Request-ID":"request-123", "CF-Ray":"ray-123"}
            (session.phone_send_results if sending else session.phone_validate_results).append(response)
            with self.subTest(sending=sending), patch.object(self.service, "wait_otp", side_effect=lambda row, kind, message: "+14155552671" if kind == "phone" else "654321"):
                self.authorize(session)
                row = self.store.get(self.id)
                self.assertEqual(row["oauth_status"], "failed")
                self.assertEqual(row["oauth"], previous)
                self.assertEqual(session.token_count, 0)
                target = "/add-phone/send" if sending else "/phone-otp/validate"
                self.assertEqual(sum(url.endswith(target) for _, url, _ in session.calls), 1)
                for expected in ("HTTP 403", "响应类型=JSON", f"错误码={code}", "请求ID=request-123", "CF-Ray=ray-123"):
                    self.assertIn(expected, row["oauth_error"])
                log = (self.service.log_dir / f"{self.id}.log").read_text(encoding="utf-8")
                for private in ("private-body", "+14155552671", "654321"):
                    self.assertNotIn(private, row["oauth_error"] + log)

    def test_phone_html_challenge_and_untrusted_metadata_are_reported_safely(self):
        response = Response(status=403)
        response.text = "<html>private-body +14155552671 654321</html>"
        response.headers = {"Cf-Mitigated":"challenge", "X-Request-ID":"bad\r\nid"}
        response.json = Mock(side_effect=ValueError("private-body"))
        session = ProtocolSession()
        session.phone_send_results = [response]
        flow = codex_oauth.ProtocolAuthorization(session, EMAIL)
        with self.assertRaises(codex_oauth.OAuthError) as caught:
            flow._phone_post("add-phone/send", {"phone_number":"+14155552671"})
        message = str(caught.exception)
        self.assertIn("响应类型=HTML", message)
        self.assertIn("Cloudflare", message)
        self.assertNotIn("请求ID", message)
        self.assertNotIn("private-body", message)
        self.assertEqual(len(session.calls), 1)
        for code in ({"code":"private"}, "private +14155552671", "654321"):
            with self.subTest(code=code):
                message = str(codex_oauth._phone_failure(response, None, "发送短信", code))
                self.assertNotIn("错误码", message)

    def test_previously_verified_phone_can_advance_without_sms(self):
        session = ProtocolSession()
        session.need_phone = True
        session.direct_callback = True
        # The first ready() enters add-phone; the send result then advances.
        session.phone_send_results = [Response({"page":{"type":"external_url", "payload":{
            "url":codex_oauth.REDIRECT_URI + "?code=one-time-code-private&state=phone-state"}}})]
        flow = codex_oauth.new_authorization(EMAIL)
        flow["state"] = "phone-state"
        parsed = parse_qs(urlsplit(flow["auth_url"]).query)
        parsed["state"] = [flow["state"]]
        flow["auth_url"] = codex_oauth.AUTHORIZE_URL + "?" + urlencode(parsed, doseq=True)
        with patch("protocol.codex_oauth.new_authorization", return_value=flow), patch.object(self.service, "wait_otp", return_value="+14155552671") as wait:
            self.authorize(session)
        self.assertEqual(self.store.get(self.id)["oauth_status"], "authorized", self.store.get(self.id).get("oauth_error"))
        self.assertEqual(wait.call_count, 1)
        self.assertFalse(any(url.endswith("/phone-otp/validate") for _, url, _ in session.calls))

    def test_phone_cancel_timeout_and_restart_clear_waiting_input(self):
        session = ProtocolSession()
        session.need_phone = True
        ready = threading.Event()
        original = self.store.patch
        def track(*args, **changes):
            original(*args, **changes)
            if changes.get("otp_kind") == "phone":
                ready.set()
        with patch("service.BrowserSession", return_value=session), patch("protocol.codex_oauth.request_sentinel_token", return_value={}), patch("protocol.codex_oauth.build_sentinel_header", return_value=("sentinel", None)), patch.object(self.store, "patch", side_effect=track):
            self.start()
            self.assertTrue(ready.wait(3))
            row = self.store.get(self.id)
            path = self.path + "/phone/cancel"
            self.assertEqual(self.client.post(path, json={"request_id":"stale"}).status_code, 400)
            self.assertEqual(self.client.post(path, json={"request_id":row["otp_request_id"]}).status_code, 200)
            self.drain()
        row = self.store.get(self.id)
        self.assertIn("已取消", row["oauth_error"])
        self.assertIsNone(row["otp_kind"])
        self.assertNotIn(self.id, self.service.codes)
        self.service.otp_timeout = 0.01
        self.authorize(session)
        self.assertIn("超时", self.store.get(self.id)["oauth_error"])
        self.assertIsNone(self.store.get(self.id)["otp_kind"])
        row = self.store.claim(self.id, "oauth")
        self.store.patch(self.id, row["run_id"], status="awaiting_otp", otp_kind="sms", otp_request_id="old")
        Store(self.store.path).recover()
        self.assertIsNone(self.store.get(self.id)["otp_kind"])
        self.assertIsNone(self.store.get(self.id)["otp_request_id"])

    def test_mismatched_email_and_ambiguous_exchange_preserve_previous_credentials(self):
        self.authorize()
        previous = self.store.get(self.id)["oauth"]
        for error in (None, TimeoutError("private-error-body-refresh-token")):
            session = ProtocolSession(token_response("wrong@example.test"))
            session.error = error
            self.authorize(session)
            row = self.store.get(self.id)
            self.assertEqual(row["oauth"], previous)
            self.assertEqual(row["oauth_status"], "failed")
            self.assertEqual(session.token_count, 1)
            self.assertNotIn("private-error-body", row["oauth_error"])
            self.assertNotIn("one-time-code-private", (self.root / "logs" / f"{self.id}.log").read_text(encoding="utf-8"))

    def test_missing_password_missing_totp_and_unsupported_steps(self):
        self.store.patch(self.id, None, password="")
        self.assertEqual(self.client.post(self.path + "/start", json={}).status_code, 400)
        self.store.patch(self.id, None, password=self.record["password"], totp_secret="")
        session = self.authorize()
        self.assertEqual(self.store.get(self.id)["oauth_status"], "failed")
        self.assertEqual(session.token_count, 0)
        self.assertFalse(any(url.endswith("/mfa/verify") for _, url, _ in session.calls))
        self.store.patch(self.id, self.store.get(self.id)["run_id"], totp_secret=SECRET)
        for page in ("about_you", "organization_selection"):
            session = ProtocolSession()
            session.password_result = {"page":{"type":page}}
            self.authorize(session)
            self.assertEqual(self.store.get(self.id)["oauth_status"], "failed")
            self.assertEqual(session.token_count, 0)

    def test_incomplete_tokens_invalid_client_and_expiry_are_not_saved(self):
        valid = token_response()
        candidates = [{**valid, "access_token":""}, {**valid, "refresh_token":""}, {**valid, "id_token":"invalid"}, {**valid, "expires_in":None}, {**valid, "expires_in":True}, {**valid, "expires_in":float("inf")}, {**valid, "expires_in":-1}]
        claims = codex_oauth.token_claims(valid["id_token"])
        candidates.extend({**valid, "id_token":jwt({**claims, **change})} for change in ({"aud":["wrong-client"]}, {"iss":"https://example.test"}, {"exp":0}, {codex_oauth.AUTH_CLAIM:{}}))
        for data in candidates:
            self.authorize(ProtocolSession(data))
            self.assertEqual(self.store.get(self.id)["oauth_status"], "failed")
        self.assertNotIn("oauth", self.store.get(self.id))

    def test_queued_authorization_locks_account_and_rejects_duplicates(self):
        entered, release = threading.Event(), threading.Event()
        session = ProtocolSession()
        def wait_token():
            entered.set()
            if not release.wait(3):
                raise TimeoutError
        session.before_token = wait_token
        with patch("service.BrowserSession", return_value=session), patch("protocol.codex_oauth.request_sentinel_token", return_value={}), patch("protocol.codex_oauth.build_sentinel_header", return_value=("sentinel", None)):
            try:
                self.start()
                self.assertTrue(entered.wait(2))
                self.assertEqual(self.client.post(self.path + "/start", json={}).status_code, 400)
                self.assertEqual(self.client.post("/api/accounts/delete", json={"account_ids":[self.id]}).status_code, 400)
                self.assertEqual(self.client.post(f"/api/accounts/{self.id}/proxy", json={"proxy":""}).status_code, 400)
            finally:
                release.set()
                self.drain()

    def test_browser_endpoints_and_ui_are_removed(self):
        for endpoint in ("complete", "cancel"):
            self.assertEqual(self.client.post(self.path + "/" + endpoint, json={}).status_code, 404)
        page = self.client.get("/")
        self.addCleanup(page.close)
        self.assertNotIn('id="oauth-dialog"', page.get_data(as_text=True))
        self.assertNotIn('id="oauth-callback"', page.get_data(as_text=True))
        self.assertIn('id="oauth-selected"', page.get_data(as_text=True))

    def test_list_log_and_credentials_do_not_leak_oauth_tokens(self):
        self.authorize()
        self.service.log(self.id, "opaque " + self.store.get(self.id)["oauth"]["refresh_token"])
        text = self.client.get("/api/accounts").get_data(as_text=True)
        text += self.client.get(f"/api/accounts/{self.id}/credentials").get_data(as_text=True)
        text += self.client.get(f"/api/accounts/{self.id}/log").get_data(as_text=True)
        for value in ("oauth-access-token-private", "oauth-refresh-token-private", self.store.get(self.id)["oauth"]["id_token"]):
            self.assertNotIn(value, text)
        self.assertTrue(self.client.get("/api/accounts").get_json()["accounts"][0]["oauth_ready"])

    def test_sub2api_export_schema_and_cpa_single_and_zip(self):
        self.authorize()
        def export(format_name, ids=None):
            response = self.client.post("/api/accounts/oauth/export", json={"account_ids":ids or [self.id], "format":format_name})
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True) if response.is_json else response.status)
            self.addCleanup(response.close)
            return response
        sub2 = export("sub2api").get_json()
        self.assertEqual(sub2["type"], "sub2api-data")
        self.assertEqual(sub2["version"], 1)
        self.assertEqual(sub2["proxies"], [])
        account = sub2["accounts"][0]
        self.assertNotIn("proxy_key", account)
        self.assertEqual((account["platform"], account["type"], account["name"]), ("openai", "oauth", EMAIL))
        self.assertEqual(account["credentials"]["chatgpt_account_id"], "account-123")
        self.assertTrue(account["credentials"]["expires_at"].endswith("Z"))
        cpa = export("cpa").get_json()
        self.assertEqual(cpa["type"], "codex")
        self.assertEqual(cpa["account_id"], "account-123")
        self.assertEqual(cpa["refresh_token"], "oauth-refresh-token-private")
        self.assertEqual(set(cpa), {"type", "access_token", "refresh_token", "id_token", "email", "account_id", "last_refresh", "expired"})
        self.store.import_accounts([{**self.record, "email":"other@example.test"}])
        other = self.store.list()[0]
        self.store.patch(other["id"], None, oauth={**self.store.get(self.id)["oauth"], "email":other["email"]})
        response = export("cpa", [self.id, other["id"], self.id])
        self.assertEqual(response.mimetype, "application/zip")
        with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
            self.assertEqual(len(archive.namelist()), 2)
            self.assertTrue(all(name.startswith("codex-") and "/" not in name for name in archive.namelist()))
            self.assertEqual({json.loads(archive.read(name))["email"] for name in archive.namelist()}, {EMAIL, other["email"]})
        for value in (self.record["password"], SECRET, self.record["access_token"]):
            self.assertNotIn(value, json.dumps(sub2))
            self.assertNotIn(value, json.dumps(cpa))

    def test_sub2_export_includes_shared_proxies_and_account_links(self):
        self.authorize()
        oauth = self.store.get(self.id)["oauth"]
        shared = "socks5h://user%40test:p%40ss%3A%2F%23@[2001:db8::1]:1080"
        self.store.set_proxy(self.id, shared)
        selected = [self.id]
        for email, proxy in (("shared@example.test", shared), ("http@example.test", "http://proxy.example.test:8080"),
                             ("direct@example.test", ""), ("excluded@example.test", "http://excluded.example.test:9999")):
            self.store.import_accounts([{**self.record, "email":email, "proxy":proxy}])
            row = next(row for row in self.store.list() if row["email"] == email)
            self.store.patch(row["id"], None, oauth={**oauth, "email":email})
            if not email.startswith("excluded"):
                selected.append(row["id"])
        for format_name in ("sub2api", "sub2"):
            response = self.client.post("/api/accounts/oauth/export", json={"account_ids":selected, "format":format_name})
            self.addCleanup(response.close)
            self.assertEqual(response.status_code, 200)
            data = response.get_json()
            self.assertEqual(len(data["proxies"]), 2)
            proxies = {proxy["proxy_key"]:proxy for proxy in data["proxies"]}
            accounts = {account["name"]:account for account in data["accounts"]}
            key = "socks5h|2001:db8::1|1080|user@test|p@ss:/#"
            self.assertEqual(accounts[EMAIL]["proxy_key"], key)
            self.assertEqual(accounts["shared@example.test"]["proxy_key"], key)
            self.assertEqual(proxies[key], dict(proxy_key=key, name="账号代理 1", protocol="socks5h",
                host="2001:db8::1", port=1080, username="user@test", password="p@ss:/#", status="active"))
            self.assertEqual(accounts["http@example.test"]["proxy_key"], "http|proxy.example.test|8080||")
            self.assertNotIn("proxy_key", accounts["direct@example.test"])
            self.assertNotIn("excluded.example.test", json.dumps(data))
            self.assertTrue(all(account.get("proxy_key") in proxies for account in data["accounts"] if "proxy_key" in account))

    def test_sub2_proxy_export_can_be_disabled_without_proxy_validation_or_leaks(self):
        self.authorize()
        for proxy in ("http://proxy-user:proxy-password@proxy.example.test:8080", "socks4://proxy-user:proxy-password@proxy.example.test:1080"):
            self.store.set_proxy(self.id, proxy)
            for format_name in ("sub2api", "sub2"):
                response = self.client.post("/api/accounts/oauth/export", json={
                    "account_ids":[self.id], "format":format_name, "include_proxy":False})
                self.addCleanup(response.close)
                self.assertEqual(response.status_code, 200)
                data = response.get_json()
                self.assertEqual(data["proxies"], [])
                self.assertTrue(all("proxy_key" not in account for account in data["accounts"]))
                self.assertEqual(data["accounts"][0]["credentials"]["refresh_token"], "oauth-refresh-token-private")
                for private in ("proxy-user", "proxy-password", "proxy.example.test"):
                    self.assertNotIn(private, response.get_data(as_text=True))
        for value in (None, "false", 0, 1, [], {}):
            response = self.client.post("/api/accounts/oauth/export", json={
                "account_ids":[self.id], "format":"sub2api", "include_proxy":value})
            self.assertEqual(response.status_code, 400)

    def test_sub2_proxy_protocols_and_cpa_keeps_credentials_only(self):
        self.authorize()
        path = "/api/accounts/oauth/export"
        for scheme in ("http", "https", "socks5", "socks5h"):
            self.store.set_proxy(self.id, f"{scheme}://proxy-user:proxy-password@proxy.example.test:8080")
            response = self.client.post(path, json={"account_ids":[self.id], "format":"sub2api"})
            self.addCleanup(response.close)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json()["proxies"][0]["protocol"], scheme)
        for scheme in ("socks4", "socks4a"):
            self.store.set_proxy(self.id, f"{scheme}://proxy-user:proxy-password@proxy.example.test:1080")
            response = self.client.post(path, json={"account_ids":[self.id], "format":"sub2api"})
            self.assertEqual(response.status_code, 400)
            self.assertIn("Sub2API 不支持", response.get_json()["error"])
            self.assertNotIn("proxy-password", response.get_data(as_text=True))
            cpa = self.client.post(path, json={"account_ids":[self.id], "format":"cpa"})
            self.addCleanup(cpa.close)
            self.assertEqual(cpa.status_code, 200)
            self.assertNotIn("proxy", cpa.get_json())
            self.assertNotIn("proxy-password", cpa.get_data(as_text=True))

    def test_export_rejects_invalid_ids_missing_authorization_and_expired_tokens(self):
        path = "/api/accounts/oauth/export"
        for ids in ([], [True], [0], "1", [999]):
            self.assertEqual(self.client.post(path, json={"account_ids":ids, "format":"cpa"}).status_code, 400)
        self.assertEqual(self.client.post(path, json={"account_ids":[self.id], "format":"cpa"}).status_code, 400)
        self.authorize()
        for format_name in (None, "backup", {}, []):
            self.assertEqual(self.client.post(path, json={"account_ids":[self.id], "format":format_name}).status_code, 400)
        row = self.store.get(self.id)
        self.store.patch(self.id, row["run_id"], oauth={**row["oauth"], "expires_at":1})
        self.assertEqual(self.client.post(path, json={"account_ids":[self.id], "format":"sub2api"}).status_code, 400)

    def test_restart_marks_interrupted_protocol_authorization(self):
        row = self.store.claim(self.id, "oauth")
        self.store.patch(self.id, row["run_id"], oauth_status="running", logout_status="success")
        Store(self.store.path).recover()
        row = self.store.get(self.id)
        self.assertEqual(row["status"], "interrupted")
        self.assertEqual(row["oauth_status"], "failed")


if __name__ == "__main__":
    unittest.main()
