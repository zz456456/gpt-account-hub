"""Cancellation keeps task ownership until cleanup and preserves remote checkpoints."""
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from app import create_app
from protocol.task_control import sleep
from storage import Store
from tests.fakes import EMAIL, SECRET


class Session:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class TaskStopTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app(Path(self.temp.name), workers=1)
        self.service = self.app.extensions["twofa_service"]
        self.store = self.app.extensions["twofa_store"]
        self.addCleanup(self.service.close)
        self.client = self.app.test_client()
        self.store.import_accounts([dict(email=EMAIL, password="private-password", totp_secret=SECRET)])
        self.id = self.store.list()[0]["id"]
        self.session = Session()
        self.info = {"accessToken":"fresh-token", "user":{"id":"user-1", "email":EMAIL}}

    def stop(self, account_id=None, run_id=None):
        account_id = account_id or self.id
        run_id = run_id or self.store.get(account_id)["run_id"]
        return self.client.post(f"/api/accounts/{account_id}/stop", json={"run_id":run_id})

    def drain(self):
        self.service.executor.submit(lambda: None).result(timeout=4)

    def test_queued_task_is_cancelled_without_starting_and_can_restart(self):
        release = threading.Event()
        self.addCleanup(release.set)
        blocker = self.service.executor.submit(lambda: release.wait(4))
        with patch("service.BrowserSession", return_value=self.session) as factory:
            self.service.enqueue(self.id, "email", new_email="target@example.test")
            self.assertEqual(self.stop().status_code, 202)
            row = self.store.get(self.id)
            self.assertEqual(row["status"], "stopped")
            self.assertIsNone(row["email_change"])
            self.assertNotIn(self.id, self.service.jobs)
            self.assertNotIn(self.id, self.service.stop_events)
            self.assertEqual(self.stop().status_code, 400)
            release.set()
            blocker.result(timeout=2)
            self.drain()
            factory.assert_not_called()
        self.store.import_accounts([dict(email="target@example.test", password="password", totp_secret=SECRET)])
        with patch("service.BrowserSession", return_value=self.session), patch("protocol.codex_oauth.authorize_protocol", return_value={"email":EMAIL}):
            self.service.enqueue(self.id, "oauth")
            self.drain()
        self.assertEqual(self.store.get(self.id)["status"], "success")

    def test_running_request_keeps_account_locked_until_it_returns(self):
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        def login(*args, **kwargs):
            entered.set()
            if not release.wait(4):
                raise TimeoutError()
            return self.info
        with patch("service.BrowserSession", return_value=self.session), patch("service.login_for_token", side_effect=login), patch("service.twofa.update_authenticated_totp") as rotate:
            self.service.enqueue(self.id)
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.stop().status_code, 202)
            self.assertTrue(self.store.get(self.id)["stop_requested"])
            self.assertIn(self.id, self.service.jobs)
            self.assertEqual(self.store.get(self.id)["status"], "running")
            with self.assertRaises(ValueError):
                self.service.enqueue(self.id)
            self.assertEqual(self.client.post("/api/accounts/delete", json={"account_ids":[self.id]}).status_code, 400)
            release.set()
            self.drain()
            rotate.assert_not_called()
        row = self.store.get(self.id)
        self.assertEqual(row["status"], "stopped")
        self.assertFalse(row["stop_requested"])
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertTrue(self.session.closed)
        self.assertNotIn(self.id, self.service.jobs)

    def test_stop_interrupts_backoff_without_stopping_other_account(self):
        entered = threading.Event()
        self.store.import_accounts([dict(email="other@example.test", password="password", totp_secret=SECRET)])
        other = self.store.list()[0]["id"]
        def authorize(session, email):
            if email == EMAIL:
                entered.set()
                sleep(30)
            return {"email":email}
        with patch("service.BrowserSession", side_effect=lambda **kwargs: Session()), patch("protocol.codex_oauth.authorize_protocol", side_effect=authorize):
            self.service.enqueue(self.id, "oauth")
            self.assertTrue(entered.wait(2))
            self.service.enqueue(other, "oauth")
            self.assertEqual(self.stop().status_code, 202)
            self.drain()
        self.assertEqual(self.store.get(self.id)["status"], "stopped")
        self.assertEqual(self.store.get(self.id)["oauth_status"], "stopped")
        self.assertEqual(self.store.get(other)["status"], "success")
        self.assertFalse(self.service.closing.is_set())

    def test_stop_wakes_email_phone_and_sms_input_and_preserves_oauth(self):
        for kind in ("email", "phone", "sms"):
            with self.subTest(kind=kind):
                ready = threading.Event()
                current = self.store.get(self.id)
                self.store.patch(self.id, current.get("run_id"), oauth={"refresh_token":"saved-token"})
                original = self.store.patch
                def track(*args, **changes):
                    original(*args, **changes)
                    if changes.get("status") == "awaiting_otp":
                        ready.set()
                def authorize(session, email):
                    return self.service.wait_otp(self.store.get(self.id), kind=kind)
                with patch("service.BrowserSession", return_value=Session()), patch("protocol.codex_oauth.authorize_protocol", side_effect=authorize), patch.object(self.store, "patch", side_effect=track):
                    self.service.enqueue(self.id, "oauth")
                    self.assertTrue(ready.wait(2))
                    self.assertEqual(self.stop().status_code, 202)
                    self.drain()
                row = self.store.get(self.id)
                self.assertEqual(row["status"], "stopped")
                self.assertEqual(row["oauth"]["refresh_token"], "saved-token")
                self.assertIsNone(row["otp_kind"])
                self.assertIsNone(row["otp_request_id"])
                self.assertNotIn(self.id, self.service.codes)
                self.assertEqual(self.client.post(f"/api/accounts/{self.id}/otp", json={"code":"123456"}).status_code, 400)

    def test_stop_after_enrollment_keeps_pending_secret(self):
        ready = threading.Event()
        pending = {"secret":SECRET, "session_id":"pending-session", "factor_id":"factor"}
        def rotate(session, token, **kwargs):
            session._registration_credential_checkpoint(totp_secret="", pending=pending)
            ready.set()
            sleep(30)
        with patch("service.BrowserSession", return_value=self.session), patch("service.login_for_token", return_value=self.info), patch("service.twofa.update_authenticated_totp", side_effect=rotate), patch("service.logout_all_devices") as logout:
            self.service.enqueue(self.id)
            self.assertTrue(ready.wait(2))
            self.assertEqual(self.stop().status_code, 202)
            self.drain()
            logout.assert_not_called()
        row = self.store.get(self.id)
        self.assertEqual(row["pending"], pending)
        self.assertEqual(row["totp_secret"], "")
        self.assertEqual(row["status"], "stopped")
        self.assertEqual(self.store.claim(self.id, "setup")["pending"], pending)

    def test_stop_after_activation_keeps_new_secret_and_offers_logout_retry(self):
        ready = threading.Event()
        def rotate(session, token, **kwargs):
            session._registration_credential_checkpoint(totp_secret=SECRET, pending=None)
            ready.set()
            sleep(30)
        with patch("service.BrowserSession", return_value=self.session), patch("service.login_for_token", return_value=self.info), patch("service.twofa.update_authenticated_totp", side_effect=rotate):
            self.service.enqueue(self.id)
            self.assertTrue(ready.wait(2))
            self.assertEqual(self.stop().status_code, 202)
            self.drain()
        row = self.store.get(self.id)
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertIsNone(row["pending"])
        self.assertEqual(row["logout_status"], "failed")

    def test_stop_preserves_uncertain_email_change_and_reservation(self):
        ready = threading.Event()
        def change(session, info, target, *, before_verify, **kwargs):
            before_verify()
            ready.set()
            sleep(30)
        with patch("service.BrowserSession", return_value=self.session), patch("service.login_for_token", return_value=self.info), patch("service.email_change.change_email", side_effect=change):
            self.service.enqueue(self.id, "email", new_email="target@example.test")
            self.assertTrue(ready.wait(2))
            self.assertEqual(self.stop().status_code, 202)
            self.drain()
        row = self.store.get(self.id)
        self.assertEqual(row["email"], EMAIL)
        self.assertEqual(row["status"], "stopped")
        self.assertEqual(row["email_change"]["stage"], "unknown")
        with self.assertRaises(ValueError):
            self.store.import_accounts([dict(email="target@example.test", password="password", totp_secret=SECRET)])

    def test_completed_remote_logout_is_saved_when_stop_arrives_in_flight(self):
        ready, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        def logout(*args):
            ready.set()
            if not release.wait(4):
                raise TimeoutError()
        with patch("service.BrowserSession", return_value=self.session), patch("service.login_for_token", return_value=self.info), patch("service.logout_all_devices", side_effect=logout):
            self.service.enqueue(self.id, "logout")
            self.assertTrue(ready.wait(2))
            self.assertEqual(self.stop().status_code, 202)
            release.set()
            self.drain()
        row = self.store.get(self.id)
        self.assertEqual(row["logout_status"], "success")
        self.assertEqual(row["status"], "success")
        self.assertFalse(row["stop_requested"])

    def test_invalid_and_stale_stop_requests_do_not_cancel_current_task(self):
        release = threading.Event()
        self.addCleanup(release.set)
        blocker = self.service.executor.submit(lambda: release.wait(4))
        self.service.enqueue(self.id, "oauth")
        for body in ({}, {"run_id":None}, {"run_id":[]}, {"run_id":"old-run"}, {"run_id":"old-run", "extra":True}):
            self.assertEqual(self.client.post(f"/api/accounts/{self.id}/stop", json=body).status_code, 400)
            self.assertFalse(self.store.get(self.id)["stop_requested"])
        self.assertEqual(self.stop(account_id=999, run_id="old-run").status_code, 400)
        self.assertEqual(self.stop().status_code, 202)
        release.set()
        blocker.result(timeout=2)

    def test_restart_clears_incomplete_stop_and_waiting_input(self):
        row = self.store.claim(self.id, "oauth")
        self.store.patch(self.id, row["run_id"], status="awaiting_otp", stop_requested=True,
                         otp_kind="sms", otp_request_id="old-request")
        Store(self.store.path).recover()
        row = self.store.get(self.id)
        self.assertEqual(row["status"], "interrupted")
        self.assertFalse(row["stop_requested"])
        self.assertIsNone(row["otp_kind"])
        self.assertIsNone(row["otp_request_id"])


if __name__ == "__main__":
    unittest.main()
