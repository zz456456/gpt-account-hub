"""Email changes commit locally only after a confirmed remote change or identity check."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from app import create_app
from protocol import email_change
from protocol.chatgpt_auth import signin_openai
from protocol.session import BrowserSession
from storage import Store, normalize_email
from fakes import EMAIL, SECRET, Response

TARGET = "new@example.test"


class EmailServer:
    def __init__(self):
        self._chatgpt_auth_config = {"auth0ClientId": "web-client"}
        self.device_id = "device"
        self.auth_session_logging_id = "logging"
        self.eligible = {"eligible": True, "eligibility_type": "password"}
        self.begin_response = Response(None)
        self.verify_response = Response(None)
        self.verify_error = None
        self.calls = []
        self.on_verify = lambda: None

    def get_chatgpt_headers(self, **kwargs):
        return {}

    get_nextauth_headers = get_chatgpt_headers

    def get(self, url, **kwargs):
        self.calls.append((url.rsplit("/", 1)[-1], kwargs))
        return Response(self.eligible)

    def post(self, url, **kwargs):
        step = url.rsplit("/", 1)[-1]
        self.calls.append((step, kwargs))
        if step == "begin":
            return self.begin_response
        if step == "verify":
            self.on_verify()
            if self.verify_error:
                raise self.verify_error
            return self.verify_response
        raise AssertionError(url)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.server = EmailServer()
        self.info = {"accessToken": "fresh", "user": {"id": "user-1", "email": EMAIL}, "account": {"id": "account-1"}}
        self.wait = Mock(return_value="123456")
        self.mark = Mock()
        self.reject = Mock()

    def change(self):
        return email_change.change_email(self.server, self.info, TARGET, wait_code=self.wait,
                                        before_verify=self.mark, verify_rejected=self.reject)

    def test_real_request_order_and_payloads(self):
        self.change()
        self.assertEqual([step for step, _ in self.server.calls], ["eligibility", "begin", "verify"])
        for _, request in self.server.calls:
            self.assertEqual(request["headers"]["authorization"], "Bearer fresh")
            self.assertEqual(request["headers"]["ChatGPT-Account-ID"], "account-1")
            self.assertFalse(request["allow_redirects"])
        self.assertEqual(json.loads(self.server.calls[1][1]["data"]), {"email": TARGET, "auth0_client_id": "web-client"})
        self.assertEqual(json.loads(self.server.calls[2][1]["data"]), {"email": TARGET, "code": "123456"})
        self.mark.assert_called_once()
        self.reject.assert_not_called()

    def test_social_password_account_sends_disconnect_flag(self):
        self.server.eligible["eligibility_type"] = "social_password"
        self.change()
        for _, args in self.server.calls[1:]:
            self.assertTrue(json.loads(args["data"])["remove_social_subs"])

    def test_eligibility_or_missing_config_stops_before_mutations(self):
        for eligibility in ({}, {"eligible": False}, {"eligible": "true"}, {"eligible": True, "eligibility_type": "social"}):
            with self.subTest(eligibility=eligibility):
                self.server.eligible = eligibility
                self.server.calls.clear()
                with self.assertRaises(email_change.EmailChangeError):
                    self.change()
                self.assertEqual([step for step, _ in self.server.calls], ["eligibility"])
        self.server.eligible = {"eligible": True}
        self.server._chatgpt_auth_config = {}
        with self.assertRaises(email_change.EmailChangeError):
            self.change()

    def test_invalid_otp_can_retry_without_resending_email(self):
        self.server.verify_response = Response({"detail": "Invalid code"}, 422)
        with self.assertRaises(email_change.EmailChangeError):
            self.change()
        self.assertEqual(self.wait.call_count, 3)
        self.assertEqual(self.mark.call_count, 3)
        self.assertEqual(self.reject.call_count, 3)
        self.assertEqual([step for step, _ in self.server.calls].count("begin"), 1)

    def test_verify_timeout_is_never_replayed(self):
        self.server.verify_error = TimeoutError("123456 and secret transport data")
        with self.assertRaises(email_change.EmailChangeUncertain) as caught:
            self.change()
        self.assertNotIn("123456", str(caught.exception))
        self.assertEqual([step for step, _ in self.server.calls].count("verify"), 1)
        self.reject.assert_not_called()

    def test_unknown_success_body_and_server_error_require_reconciliation(self):
        for response in (Response({}, 503), Response("unexpected"), Response([1])):
            with self.subTest(response=response.data), self.assertRaises(email_change.EmailChangeUncertain):
                email_change._response(response, step="verify")
        response = Response()
        response.text = "<html>challenge</html>"
        response.json = Mock(side_effect=ValueError)
        with self.assertRaises(email_change.EmailChangeUncertain):
            email_change._response(response, step="verify")
        for status in (201, 202, 302, 503):
            response.status_code = status
            with self.subTest(status=status), self.assertRaises(email_change.EmailChangeUncertain):
                email_change._response(response, step="verify")

    def test_explicit_rejections_are_not_success_or_raw_remote_errors(self):
        for payload in (False, {"error": "denied"}, {"success": False}, {"ok": False}):
            with self.subTest(payload=payload), self.assertRaises(email_change.EmailChangeError):
                email_change._response(Response(payload), step="begin")
        for code in ("email_change_account_too_new", "email_change_rate_limited", "email_change_limit_reached", "sensitive_action_cooldown", "reauth_required"):
            with self.subTest(code=code), self.assertRaises(email_change.EmailChangeError) as caught:
                email_change._response(Response({"detail": {"code": code, "secret": "do-not-echo"}}, 403), step="begin")
            self.assertEqual(caught.exception.code, code)
            self.assertNotIn("do-not-echo", str(caught.exception))
        for payload in (None, {}, True):
            email_change._response(Response(payload), step="verify")

    def test_signin_reauthentication_uses_official_query_params(self):
        session = EmailServer()
        session.post = Mock(return_value=Response({"url": "https://auth.openai.com/authorize"}))
        signin_openai(session, "csrf", EMAIL, reauthenticate=True)
        query = parse_qs(urlsplit(session.post.call_args.args[0]).query)
        self.assertEqual(query["reauth"], ["password"])
        self.assertEqual(query["max_age"], ["0"])

    def test_bootstrap_configuration_is_read_from_actual_document(self):
        session = SimpleNamespace(browser_profile={}, client_version="old", client_build_number="old")
        response = SimpleNamespace(url="https://chatgpt.com/auth/login", text='<script id="client-bootstrap" type="application/json">{"auth":{"auth0ClientId":"dynamic-client"}}</script>')
        BrowserSession.observe_chatgpt_document(session, response)
        self.assertEqual(session._chatgpt_auth_config["auth0ClientId"], "dynamic-client")


class EmailJobTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = create_app(self.root, workers=1)
        self.store = self.app.extensions["twofa_store"]
        self.service = self.app.extensions["twofa_service"]
        self.addCleanup(self.service.close)
        self.client = self.app.test_client()
        self.record = {"email": EMAIL, "password": "password", "totp_secret": SECRET, "access_token": "old-token", "proxy": "socks5h://localhost:1080"}
        self.store.import_accounts([self.record])
        self.account_id = self.store.list()[0]["id"]
        self.server = EmailServer()
        self.info = {"accessToken": "fresh-token", "user": {"id": "user-1", "email": EMAIL}}
        self.enter = lambda context: self.addCleanup(context.__exit__, None, None, None) or context.__enter__()
        self.enter(patch("service.BrowserSession", return_value=self.server))
        self.enter(patch("service.close_browser_session"))
        self.login = self.enter(patch("service.login_for_token", side_effect=lambda session, email, **kwargs: {**self.info, "user": {**self.info["user"], "email": email}}))
        self.wait = self.enter(patch.object(self.service, "wait_otp", return_value="123456"))

    def run_job(self):
        return self.service.run(self.store.claim(self.account_id, "email", new_email=TARGET))

    def test_local_identity_changes_only_after_remote_verify(self):
        def before_verify():
            row = self.store.get(self.account_id)
            self.assertEqual(row["email"], EMAIL)
            self.assertEqual(row["email_change"]["stage"], "verifying")
        self.server.on_verify = before_verify
        self.assertTrue(self.run_job())
        row = self.store.get(self.account_id)
        self.assertEqual(row["email"], TARGET)
        self.assertEqual(row["password"], self.record["password"])
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertEqual(row["proxy"], self.record["proxy"])
        self.assertFalse(row["access_token"])
        self.assertIsNone(row["email_change"])
        self.assertEqual(row["status"], "success")
        self.login.assert_called_once_with(self.server, EMAIL, reauthenticate=True)
        self.wait.assert_called_once_with(unittest.mock.ANY, email=TARGET, message=unittest.mock.ANY)
        self.assertNotIn("123456", (self.service.log_dir / f"{self.account_id}.log").read_text(encoding="utf-8"))
        self.assertEqual(Store(self.store.path).get(self.account_id)["email"], TARGET)

    def test_rejected_begin_keeps_original_and_releases_target(self):
        self.server.begin_response = Response({"detail": "Email already linked to another account"}, 403)
        self.assertFalse(self.run_job())
        self.assertEqual(self.store.get(self.account_id)["email"], EMAIL)
        self.assertIsNone(self.store.get(self.account_id)["email_change"])
        self.wait.assert_not_called()
        self.store.import_accounts([{**self.record, "email": TARGET}])

    def test_uncertain_verify_preserves_target_and_reconciles_by_identity(self):
        self.server.verify_error = TimeoutError()
        self.assertFalse(self.run_job())
        row = self.store.get(self.account_id)
        self.assertEqual(row["email"], EMAIL)
        self.assertEqual(row["email_change"]["stage"], "unknown")
        for mode in ("reset", "setup", "logout"):
            with self.assertRaises(ValueError):
                self.store.claim(self.account_id, mode)
        with self.assertRaises(ValueError):
            self.store.import_accounts([{**self.record, "email": TARGET}])
        with self.assertRaises(ValueError):
            self.store.claim(self.account_id, "email", new_email="different@example.test")
        calls = len(self.server.calls)
        self.assertTrue(self.run_job())
        self.assertEqual(self.store.get(self.account_id)["email"], TARGET)
        self.assertEqual(len(self.server.calls), calls, "Reconciliation must not replay begin or verify")
        self.assertEqual(self.login.call_args.args[1], TARGET)

    def test_reconciliation_rejects_other_account_and_preserves_original(self):
        self.server.verify_error = TimeoutError()
        self.assertFalse(self.run_job())
        self.info["user"]["id"] = "unrelated-user"
        self.assertFalse(self.run_job())
        self.assertEqual(self.store.get(self.account_id)["email"], EMAIL)
        self.assertEqual(self.store.get(self.account_id)["email_change"]["stage"], "unknown")

    def test_restart_during_verification_retains_reservation(self):
        row = self.store.claim(self.account_id, "email", new_email=TARGET)
        self.store.patch(self.account_id, row["run_id"], email_change={"target":TARGET, "user_id":"user-1", "stage":"verifying"})
        Store(self.store.path).recover()
        row = self.store.get(self.account_id)
        self.assertEqual(row["email"], EMAIL)
        self.assertEqual(row["email_change"]["stage"], "unknown")
        with self.assertRaises(ValueError):
            self.store.import_accounts([{**self.record, "email":TARGET}])

    def test_restart_before_verification_allows_retry(self):
        self.store.claim(self.account_id, "email", new_email=TARGET)
        Store(self.store.path).recover()
        self.assertIsNone(self.store.get(self.account_id)["email_change"])
        self.assertTrue(self.run_job())

    def test_duplicate_current_pending_and_reserved_targets_rejected(self):
        self.store.import_accounts([{**self.record, "email":"other@example.test"}])
        other = self.store.list()[0]["id"]
        for target in (EMAIL, "other@example.test", "invalid", None):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.store.claim(self.account_id, "email", new_email=target)
        self.store.claim(self.account_id, "email", new_email=TARGET)
        with self.assertRaises(ValueError):
            self.store.claim(other, "email", new_email=TARGET)
        with self.assertRaises(ValueError):
            self.store.claim(self.account_id, "email", new_email="again@example.test")

    def test_email_routes_pass_draft_and_proxy_and_reject_unknown_fields(self):
        with patch.object(self.service, "enqueue", return_value={"id":self.account_id, "accepted":True}) as enqueue:
            response = self.client.post(f"/api/accounts/{self.account_id}/email", json={"new_email":TARGET,"proxy":"socks5h://localhost:1080"})
            self.assertEqual(response.status_code, 202)
            enqueue.assert_called_once_with(self.account_id, "email", "socks5h://localhost:1080", new_email=TARGET)
            enqueue.reset_mock()
            for data in ({}, {"new_email":TARGET, "password":"other"}, {"new_email":TARGET,"proxy":"invalid"}):
                self.assertEqual(self.client.post(f"/api/accounts/{self.account_id}/email", json=data).status_code, 400)
            enqueue.assert_not_called()
        self.assertEqual(self.client.post("/api/accounts/999/email", json={"new_email":TARGET}).status_code, 400)

    def test_cancel_wakes_only_an_email_task_waiting_for_otp(self):
        import queue
        row = self.store.claim(self.account_id, "email", new_email=TARGET)
        self.store.patch(self.account_id, row["run_id"], status="awaiting_otp")
        channel = queue.Queue(maxsize=1)
        self.service.codes[self.account_id] = channel
        self.assertEqual(self.client.post(f"/api/accounts/{self.account_id}/email/cancel").status_code, 200)
        self.assertIsNone(channel.get_nowait())
        del self.service.codes[self.account_id]
        self.assertEqual(self.client.post(f"/api/accounts/{self.account_id}/email/cancel").status_code, 400)

    def test_local_write_failure_after_verify_requires_reconciliation(self):
        with patch.object(self.store, "finish_email_change", side_effect=RuntimeError("disk error")):
            self.assertFalse(self.run_job())
        self.assertEqual(self.store.get(self.account_id)["email"], EMAIL)
        self.assertEqual(self.store.get(self.account_id)["email_change"]["stage"], "unknown")

    def test_new_email_validation(self):
        self.assertEqual(normalize_email("  User+test@Example.com "), "user+test@example.com")
        for value in (None, 123, "invalid", "a@b", "a b@example.test", "a@example.test\r\nHeader: bad"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_email(value)
