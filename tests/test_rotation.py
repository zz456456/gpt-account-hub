"""Exercise real protocol and SQLite checkpoints with a fake remote server."""
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from protocol import twofa, liveness
from service import JobService
from storage import Store
from fakes import EMAIL, SECRET, Response, Server


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.store = Store(self.root / "twofa.sqlite3")
        self.store.import_accounts([dict(email=EMAIL, password="chatgpt-password", access_token="old-token", totp_secret=SECRET)])
        self.account_id = self.store.list()[0]["id"]
        self.service = JobService(self.store, self.root, workers=1, otp_timeout=1)
        self.addCleanup(self.service.close)
        self.server = Server()
        self.stack.enter_context(patch("service.BrowserSession", return_value=self.server))
        self.stack.enter_context(patch("service.close_browser_session"))
        self.fetch = self.stack.enter_context(patch.object(liveness, "fetch_session", return_value={"accessToken":"fresh-token","user":{"email":EMAIL}}))
        self.stack.enter_context(patch.object(liveness, "probe_auth_session"))
        self.stack.enter_context(patch("protocol.chatgpt_bootstrap.authenticated_bootstrap"))
        self.stack.enter_context(patch.object(liveness, "_warm_login_fingerprint_context"))
        self.stack.enter_context(patch.object(liveness, "get_csrf_token", return_value="csrf"))
        self.stack.enter_context(patch.object(liveness, "signin_openai", return_value="https://auth.openai.com/authorize"))
        self.stack.enter_context(patch.object(liveness, "follow_authorize", return_value="https://auth.openai.com/log-in/password"))
        self.send_email = self.stack.enter_context(patch.object(liveness, "send_email_otp"))
        self.password_verify = self.stack.enter_context(patch("protocol.liveness._password_verify", return_value={"continue_url":"https://auth.openai.com/authorize/continue"}))

    def run_job(self, mode="reset"):
        return self.service.run(self.store.claim(self.account_id, mode))

    def test_reset_order_and_checkpoints(self):
        original = self.server.post
        def post(url, **kwargs):
            row = self.store.get(self.account_id)
            if url.endswith("/enroll"):
                self.assertEqual(row["totp_secret"], "")
                self.assertEqual(row["access_token"], "old-token")
                self.assertEqual(kwargs["headers"]["authorization"], "Bearer fresh-token")
            if url.endswith("/activate_enrollment"):
                self.assertEqual(row["pending"]["secret"], SECRET)
            return original(url, **kwargs)
        self.server.post = post
        self.assertTrue(self.run_job())
        self.assertEqual(self.server.calls, ["disable_in_house", "enroll", "activate_enrollment", "logout_all"])
        row = self.store.get(self.account_id)
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertEqual(row["status"], "success")
        self.assertIsNone(row["pending"])
        self.assertEqual(row["password"], "chatgpt-password")
        self.password_verify.assert_called_once_with(self.server, "chatgpt-password")
        self.send_email.assert_not_called()

    def test_disable_rejection_keeps_old_secret(self):
        self.server.reject_disable = True
        self.assertFalse(self.run_job())
        self.assertEqual(self.server.calls, ["disable_in_house"])
        self.assertEqual(self.store.get(self.account_id)["totp_secret"], SECRET)

    def test_stop_after_confirmed_disable_clears_invalid_old_key_without_enrolling(self):
        from protocol.task_control import check_stop_requested
        original_post, original_get = self.server.post, self.server.get
        def post(url, **kwargs):
            response = original_post(url, **kwargs)
            if url.endswith("/disable_in_house"):
                self.service.stop_events[self.account_id].set()
            return response
        def get(url, **kwargs):
            check_stop_requested()
            return original_get(url, **kwargs)
        self.server.post, self.server.get = post, get
        self.service.enqueue(self.account_id)
        self.service.executor.submit(lambda: None).result(timeout=4)
        row = self.store.get(self.account_id)
        self.assertEqual(row["status"], "stopped")
        self.assertEqual(row["totp_secret"], "")
        self.assertEqual(self.server.calls, ["disable_in_house"])

    def test_saved_proxy_temporary_override_and_forced_direct(self):
        saved = "socks5://user:password@127.0.0.1:1080"
        self.service.set_proxy(self.account_id, saved)
        for override, expected in ((None, saved), ("http://127.0.0.1:7890", "http://127.0.0.1:7890"), ("", "")):
            with self.subTest(override=override), patch("service.BrowserSession", return_value=Server()) as session:
                self.assertTrue(self.service.run(self.store.claim(self.account_id, "reset"), override))
                self.assertEqual(session.call_args.kwargs["proxy"], expected)
                self.assertEqual(self.store.get(self.account_id)["proxy"], saved)

    def test_lost_disable_response_is_confirmed_without_replay(self):
        self.server.disable_timeout = True
        self.assertTrue(self.run_job())
        self.assertEqual(self.server.calls.count("disable_in_house"), 1)

    def test_failed_activation_resumes_after_restart_without_reenrolling(self):
        self.server.fail_activate = True
        self.assertFalse(self.run_job())
        row = self.store.get(self.account_id)
        self.assertEqual(row["pending"]["secret"], SECRET)
        self.assertFalse(row["totp_secret"])
        self.store = Store(self.root / "twofa.sqlite3")
        self.service.store = self.store
        self.server.fail_activate = False
        self.assertTrue(self.run_job("setup"))
        self.assertEqual(self.server.calls, ["disable_in_house", "enroll", "activate_enrollment", "activate_enrollment", "logout_all"])

    def test_failed_activation_reset_retry_preserves_pending(self):
        self.server.fail_activate = True
        self.assertFalse(self.run_job())
        self.server.fail_activate = False
        self.assertTrue(self.run_job())
        self.assertEqual(self.server.calls.count("disable_in_house"), 1)
        self.assertEqual(self.server.calls.count("enroll"), 1)

    def test_password_failure_stops_before_disable(self):
        self.password_verify.return_value = {"success":False}
        self.assertFalse(self.run_job())
        self.assertEqual(self.server.calls, [])
        self.send_email.assert_not_called()

    def test_identity_mismatch_stops_before_disable(self):
        self.fetch.return_value = {"accessToken":"fresh-token","user":{"email":"other@example.test"}}
        self.assertFalse(self.run_job())
        self.assertEqual(self.server.calls,[])
        self.assertEqual(self.store.get(self.account_id)["access_token"],"old-token")

    def test_old_totp_challenge(self):
        self.password_verify.return_value = {"page":{"type":"mfa_challenge","payload":{"factor_id":"old-factor"}},"continue_url":"https://auth.openai.com/mfa-challenge/old-factor"}
        with patch("protocol.login_steps._mfa_issue_challenge", return_value={"success":True}), patch("protocol.login_steps._mfa_verify", return_value={"continue_url":"https://auth.openai.com/authorize/continue"}) as verify:
            self.assertTrue(self.run_job())
            self.assertEqual(verify.call_args.args[:2], (self.server,"old-factor"))
            self.assertEqual(len(verify.call_args.args[2]), 6)

    def test_extra_email_challenge_uses_task_callback(self):
        self.password_verify.return_value = {"page":{"type":"email_otp_verification"},"continue_url":"https://auth.openai.com/email-verification"}
        with patch.object(self.service, "wait_otp", return_value="123456") as wait, patch.object(liveness,"validate_email_otp",return_value={"continue_url":"https://auth.openai.com/authorize/continue"}):
            self.assertTrue(self.run_job())
            wait.assert_called_once()
        self.send_email.assert_called_once_with(self.server)

    def test_no_imported_token_uses_fresh_login_token(self):
        self.store.import_accounts([dict(email=EMAIL,password="chatgpt-password",totp_secret=SECRET)])
        self.assertFalse(self.store.get(self.account_id)["access_token"])
        self.assertTrue(self.run_job())
        self.assertFalse(self.store.get(self.account_id)["access_token"])
        self.fetch.assert_called_once_with(self.server)

    def test_activation_response_lost_recovers_matching_factor(self):
        original = self.server.post
        def post(url, **kwargs):
            result = original(url, **kwargs)
            if url.endswith("/activate_enrollment"):
                raise TimeoutError("response lost")
            return result
        self.server.post = post
        self.assertTrue(self.run_job())
        self.assertIsNone(self.store.get(self.account_id)["pending"])

    def test_unknown_mfa_state_is_not_treated_as_disabled(self):
        for data in ({}, {"mfa_enabled":False}, {"mfa_enabled":"false", "factors":{}}):
            with self.subTest(data=data), self.assertRaises(RuntimeError):
                twofa._totp_is_disabled(data)

    def test_password_retry_requires_no_email_service_module(self):
        import sys
        self.assertNotIn("core", sys.modules)
        self.assertNotIn("config", sys.modules)
        self.assertTrue(self.run_job())

    def test_logout_runs_after_secret_is_committed_and_is_last_request(self):
        original_post, original_get = self.server.post, self.server.get
        revoked = False
        def post(url, **kwargs):
            nonlocal revoked
            if url.endswith("/logout_all"):
                row = self.store.get(self.account_id)
                self.assertEqual(row["totp_secret"], SECRET)
                self.assertIsNone(row["pending"])
                self.assertEqual(row["logout_status"], "running")
                revoked = True
            return original_post(url, **kwargs)
        def get(url, **kwargs):
            self.assertFalse(revoked, "No authenticated request is allowed after revoking sessions")
            return original_get(url, **kwargs)
        self.server.post, self.server.get = post, get
        self.assertTrue(self.run_job())
        row = self.store.get(self.account_id)
        self.assertEqual(row["logout_status"], "success")
        self.assertFalse(row["access_token"])

    def test_logout_failure_keeps_new_secret_and_can_retry_without_rotation(self):
        self.server.logout_status = 403
        self.assertTrue(self.run_job())
        row = self.store.get(self.account_id)
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertEqual(row["logout_status"], "failed")
        self.assertTrue(row["logout_error"])
        self.server.logout_status = 204
        self.assertTrue(self.run_job("logout"))
        self.assertEqual(self.server.calls.count("disable_in_house"), 1)
        self.assertEqual(self.server.calls.count("enroll"), 1)
        self.assertEqual(self.server.calls.count("logout_all"), 2)
        self.assertEqual(self.store.get(self.account_id)["logout_status"], "success")

    def test_logout_timeout_is_not_replayed_and_is_marked_unknown(self):
        self.server.logout_timeout = True
        self.assertTrue(self.run_job())
        row = self.store.get(self.account_id)
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertEqual(row["logout_status"], "unknown")
        self.assertEqual(self.server.calls.count("logout_all"), 1)

    def test_logout_accepts_confirmed_json_success(self):
        self.server.logout_status = 200
        self.assertTrue(self.run_job())
        self.assertEqual(self.store.get(self.account_id)["logout_status"], "success")

    def test_logout_business_failure_is_not_success(self):
        original = self.server.post
        def post(url, **kwargs):
            if url.endswith("/logout_all"):
                self.server.calls.append("logout_all")
                return Response({"success":False})
            return original(url, **kwargs)
        self.server.post = post
        self.assertTrue(self.run_job())
        self.assertEqual(self.store.get(self.account_id)["logout_status"], "failed")

    def test_failed_activation_never_logs_out_devices(self):
        self.server.fail_activate = True
        self.assertFalse(self.run_job())
        self.assertNotIn("logout_all", self.server.calls)

    def test_plain_setup_does_not_log_out_devices(self):
        self.store.import_accounts([dict(email=EMAIL, password="chatgpt-password", totp_secret="")])
        self.server.enabled = False
        self.assertTrue(self.run_job("setup"))
        self.assertNotIn("logout_all", self.server.calls)

    def test_recovery_retains_secret_after_logout_interruption(self):
        row = self.store.claim(self.account_id, "reset")
        self.store.patch(self.account_id, row["run_id"], status="running", totp_secret=SECRET,
                         pending=None, logout_status="running")
        self.store.recover()
        row = self.store.get(self.account_id)
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertEqual(row["logout_status"], "unknown")


if __name__ == "__main__":
    unittest.main()
