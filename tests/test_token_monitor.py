"""Scheduled checks retry failures and recover expired tokens through login."""
import tempfile
import threading
import unittest
from collections import deque
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from app import create_app
from storage import Store
from tests.fakes import EMAIL, SECRET, Response


class Session:
    def __init__(self, owner, email):
        self.owner, self.email = owner, email
        self.closed = False

    def get_chatgpt_headers(self, **kwargs):
        return {}

    def get(self, url, **kwargs):
        self.owner.requests.append((url, kwargs))
        self.owner.checked.set()
        reply = self.owner.replies.popleft() if self.owner.replies else self.owner.reply
        if isinstance(reply, Exception):
            raise reply
        if callable(reply):
            return reply()
        return reply or Response({"id":"user", "email":self.email})

    def close(self):
        self.closed = True


class TokenMonitorTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch("token_monitor.TokenMonitor.start"))
        self.clock = self.stack.enter_context(patch("token_monitor.time.time", return_value=10000))
        self.app = create_app(self.root, workers=1)
        self.service = self.app.extensions["twofa_service"]
        self.stack.callback(self.service.close)
        self.monitor = self.service.token_monitor
        self.store = self.app.extensions["twofa_store"]
        self.client = self.app.test_client()
        self.record = dict(email=EMAIL, password="password-private", totp_secret=SECRET, access_token="saved-token-private")
        self.store.import_accounts([self.record])
        self.id = self.store.list()[0]["id"]
        self.requests, self.sessions = [], []
        self.replies = deque()
        self.reply = None
        self.checked = threading.Event()
        def factory(**kwargs):
            session = Session(self, kwargs["fingerprint_seed"].split(":", 1)[1])
            self.sessions.append(session)
            return session
        self.factory = self.stack.enter_context(patch("service.BrowserSession", side_effect=factory))
        self.login = self.stack.enter_context(patch("service.login_for_token", side_effect=AssertionError("must not log in")))
        self.retry_sleep = self.stack.enter_context(patch("service.task_sleep"))
        self.rotate = self.stack.enter_context(patch("service.twofa.update_authenticated_totp", side_effect=AssertionError("must not rotate")))
        self.logout = self.stack.enter_context(patch("service.logout_all_devices", side_effect=AssertionError("must not log out")))

    def configure(self, enabled=True, minutes=30):
        response = self.client.post("/api/token-monitor", json={"enabled":enabled, "interval_minutes":minutes})
        self.assertEqual(response.status_code, 200, response.get_json())
        return response.get_json()

    def drain(self):
        self.service.executor.submit(lambda: None).result(timeout=3)

    def test_defaults_validation_and_persistence_of_custom_interval(self):
        data = self.client.get("/api/token-monitor").get_json()
        self.assertFalse(data["enabled"])
        self.assertEqual(data["interval_minutes"], 30)
        self.assertEqual(self.monitor.run_due(), [])
        invalid = ({}, {"enabled":1, "interval_minutes":5}, {"enabled":True, "interval_minutes":True},
                   {"enabled":True, "interval_minutes":0}, {"enabled":True, "interval_minutes":1441},
                   {"enabled":True, "interval_minutes":1.5}, {"enabled":True, "interval_minutes":"5"},
                   {"enabled":True, "interval_minutes":5, "extra":1})
        for body in invalid:
            self.assertEqual(self.client.post("/api/token-monitor", json=body).status_code, 400)
        self.configure(minutes=17)
        saved = Store(self.store.path).get_setting("token_monitor")
        self.assertTrue(saved["enabled"])
        self.assertEqual(saved["interval_minutes"], 17)
        self.configure(enabled=False, minutes=1440)
        self.assertEqual(Store(self.store.path).get_setting("token_monitor")["interval_minutes"], 1440)
        self.assertEqual(self.monitor.run_due(), [])
        self.assertEqual(self.requests, [])

    def test_custom_interval_controls_due_time_and_prevents_duplicates(self):
        self.store.patch(self.id, None, password="", proxy="http://proxy.example.test:8080",
                         oauth={"access_token":"oauth-private"})
        self.configure(minutes=5)
        self.assertEqual(self.monitor.run_due(), [self.id])
        self.drain()
        row = self.store.get(self.id)
        self.assertEqual(row["liveness_status"], "valid")
        self.assertEqual(row["liveness_check_source"], "scheduled")
        self.assertEqual(row["access_token"], self.record["access_token"])
        self.assertEqual(row["oauth"], {"access_token":"oauth-private"})
        self.assertEqual(self.factory.call_args.kwargs["proxy"], "http://proxy.example.test:8080")
        self.assertEqual(self.monitor.status()["next_run_at"], 10300)
        self.clock.return_value = 10299
        self.assertEqual(self.monitor.run_due(), [])
        self.clock.return_value = 10300
        self.assertEqual(self.monitor.run_due(), [self.id])
        self.drain()
        self.configure(minutes=2)
        self.assertEqual(self.monitor.status()["next_run_at"], 10420)
        self.assertEqual(len(self.requests), 2)
        self.login.assert_not_called()
        self.rotate.assert_not_called()
        self.logout.assert_not_called()
        self.assertTrue(all(session.closed for session in self.sessions))

    def test_transient_failures_retry_twice_then_remain_unconfirmed_without_login(self):
        for reply, expected in ((Response({}, 403), "unknown"),
                                (Response({}, 429), "unknown"), (Response({}, 503), "unknown"),
                                (Response({}), "unknown"), (TimeoutError("saved-token-private"), "unknown")):
            self.reply = reply
            before = len(self.requests)
            self.service.enqueue(self.id, "token_check")
            self.drain()
            self.assertEqual(len(self.requests) - before, 3)
            row = self.store.get(self.id)
            self.assertEqual(row["liveness_status"], expected)
            self.assertEqual(row["access_token"], self.record["access_token"])
            self.assertEqual(row["liveness_check_source"], "scheduled")
            self.assertNotIn("saved-token-private", row["error"])
        self.login.assert_not_called()
        log = self.client.get(f"/api/accounts/{self.id}/log").get_json()["log"]
        self.assertNotIn("saved-token-private", log)

    def test_second_or_third_check_success_does_not_trigger_login(self):
        for failures in ([Response({}, 401)], [Response({}, 503), TimeoutError("private-response")]):
            self.replies.extend(failures)
            before = len(self.requests)
            self.service.enqueue(self.id, "token_check")
            self.drain()
            self.assertEqual(len(self.requests) - before, len(failures) + 1)
            self.assertEqual(self.store.get(self.id)["liveness_status"], "valid")
        self.login.assert_not_called()

    def test_expired_token_retries_then_auto_login_saves_and_verifies_new_token(self):
        self.replies.extend([Response({}, 401)] * 3)
        states = []
        original = self.store.patch
        def track(*args, **changes):
            original(*args, **changes)
            if "liveness_status" in changes:
                states.append(changes["liveness_status"])
        def login(session, email):
            self.assertEqual(len(self.requests), 3)
            self.assertEqual(self.store.get(self.id)["liveness_status"], "unknown")
            return {"accessToken":"fresh-token-private", "user":{"email":EMAIL}}
        def verify_saved():
            self.assertEqual(self.store.get(self.id)["access_token"], "fresh-token-private")
            return Response({"id":"user", "email":EMAIL})
        self.replies.append(verify_saved)
        self.login.side_effect = login
        with patch.object(self.store, "patch", side_effect=track):
            self.service.enqueue(self.id, "token_check")
            self.drain()
        row = self.store.get(self.id)
        self.assertEqual(row["liveness_status"], "valid")
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["access_token"], "fresh-token-private")
        self.assertNotIn("invalid", states)
        self.login.assert_called_once()
        self.assertEqual([kwargs["headers"]["authorization"] for _, kwargs in self.requests],
                         ["Bearer saved-token-private"] * 3 + ["Bearer fresh-token-private"])
        self.rotate.assert_not_called()
        self.logout.assert_not_called()

    def test_failed_auto_login_is_classified_as_invalid_without_leaking_credentials(self):
        self.replies.extend([Response({}, 401)] * 3)
        self.login.side_effect = RuntimeError("password-private saved-token-private " + SECRET)
        self.service.enqueue(self.id, "token_check")
        self.drain()
        row = self.store.get(self.id)
        self.assertEqual(len(self.requests), 3)
        self.login.assert_called_once()
        self.assertEqual(row["liveness_status"], "invalid")
        self.assertIn("自动查活失败", row["liveness_error"])
        self.assertEqual(row["access_token"], "saved-token-private")
        public = next(row for row in self.client.get('/api/accounts').get_json()['accounts'] if row['id'] == self.id)
        self.assertEqual(public['liveness_status'], 'invalid')
        text = row['liveness_error'] + self.client.get(f'/api/accounts/{self.id}/log').get_json()['log']
        for secret in ('password-private', 'saved-token-private', SECRET):
            self.assertNotIn(secret, text)

    def test_new_token_verification_is_bounded_and_does_not_repeat_login(self):
        for failure in (Response({}, 401), TimeoutError("private-response")):
            self.replies.extend([Response({}, 401)] * 3 + [failure] * 3)
            self.login.reset_mock()
            self.login.side_effect = None
            self.login.return_value = {"accessToken":"fresh-token-private", "user":{"email":EMAIL}}
            before = len(self.requests)
            self.service.enqueue(self.id, "token_check")
            self.drain()
            self.assertEqual(len(self.requests) - before, 6)
            self.login.assert_called_once()
            row = self.store.get(self.id)
            self.assertEqual(row["liveness_status"], "invalid")
            self.assertEqual(row["access_token"], "fresh-token-private")

    def test_missing_password_is_invalid_only_after_three_failed_checks(self):
        self.store.patch(self.id, None, password="")
        self.reply = Response({}, 401)
        self.service.enqueue(self.id, "token_check")
        self.drain()
        self.assertEqual(len(self.requests), 3)
        self.assertEqual(self.store.get(self.id)["liveness_status"], "invalid")
        self.assertIn("缺少 ChatGPT 密码", self.store.get(self.id)["liveness_error"])
        self.login.assert_not_called()

    def test_stop_during_retry_does_not_login_or_classify_as_invalid(self):
        from protocol.task_control import sleep
        retrying = threading.Event()
        def wait(seconds):
            retrying.set()
            sleep(30)
        self.retry_sleep.side_effect = wait
        self.reply = Response({}, 401)
        self.service.enqueue(self.id, "token_check")
        self.assertTrue(retrying.wait(2))
        row = self.store.get(self.id)
        self.service.stop(self.id, row["run_id"])
        self.drain()
        row = self.store.get(self.id)
        self.assertEqual(row["status"], "stopped")
        self.assertEqual(row["liveness_status"], "unknown")
        self.assertEqual(len(self.requests), 1)
        self.login.assert_not_called()

    def test_auto_login_can_wait_for_email_code_then_recover(self):
        waiting = threading.Event()
        original = self.store.patch
        def track(*args, **changes):
            original(*args, **changes)
            if changes.get("status") == "awaiting_otp":
                waiting.set()
        def login(session, email):
            self.assertEqual(session._email_otp_callback(), "123456")
            return {"accessToken":"fresh-token-private", "user":{"email":EMAIL}}
        self.replies.extend([Response({}, 401)] * 3)
        self.login.side_effect = login
        with patch.object(self.store, "patch", side_effect=track):
            self.service.enqueue(self.id, "token_check")
            self.assertTrue(waiting.wait(2))
            self.assertEqual(self.store.get(self.id)["liveness_status"], "unknown")
            response = self.client.post(f'/api/accounts/{self.id}/otp', json={"code":"123456"})
            self.assertEqual(response.status_code, 200)
            self.drain()
        self.assertEqual(self.store.get(self.id)["liveness_status"], "valid")
        self.login.assert_called_once()

    def test_busy_missing_token_and_pending_accounts_are_deferred(self):
        self.store.import_accounts([{**self.record, "email":"missing@example.test", "access_token":""},
                                    {**self.record, "email":"pending@example.test"}])
        pending = next(row for row in self.store.list() if row["email"].startswith("pending"))
        self.store.patch(pending["id"], None, pending={"secret":SECRET, "session_id":"session"})
        held = self.store.claim(self.id, "oauth")
        self.configure()
        self.assertEqual(self.monitor.run_due(), [])
        self.store.patch(self.id, held["run_id"], status="idle")
        self.assertEqual(self.monitor.run_due(), [self.id])
        self.drain()
        self.assertEqual(len(self.requests), 1)
        missing = next(row for row in self.store.list() if row["email"].startswith("missing"))
        with self.assertRaises(ValueError):
            self.service.enqueue(missing["id"], "token_check")
        self.login.assert_not_called()

    def test_full_queue_retries_remaining_accounts_without_rechecking_first(self):
        self.store.import_accounts([{**self.record, "email":"other@example.test"}])
        self.service.queue_limit = 1
        release = threading.Event()
        self.stack.callback(release.set)
        blocker = self.service.executor.submit(lambda: release.wait(3))
        self.configure()
        first = self.monitor.run_due()
        self.assertEqual(len(first), 1)
        self.assertEqual(self.monitor.run_due(), [])
        release.set()
        blocker.result(timeout=2)
        self.drain()
        second = self.monitor.run_due()
        self.assertEqual(len(second), 1)
        self.assertNotEqual(first, second)
        self.drain()
        self.assertEqual(self.monitor.run_due(), [])
        self.assertEqual(len(self.requests), 2)

    def test_stopped_check_waits_until_next_interval(self):
        release = threading.Event()
        self.stack.callback(release.set)
        blocker = self.service.executor.submit(lambda: release.wait(3))
        self.configure(minutes=1)
        self.assertEqual(self.monitor.run_due(), [self.id])
        row = self.store.get(self.id)
        self.service.stop(self.id, row["run_id"])
        self.assertEqual(self.store.get(self.id)["status"], "stopped")
        release.set()
        blocker.result(timeout=2)
        self.assertEqual(self.monitor.run_due(), [])
        self.clock.return_value = 10060
        self.assertEqual(self.monitor.run_due(), [self.id])
        self.drain()

    def test_background_loop_wakes_on_save_and_closes_cleanly(self):
        self.monitor.thread = threading.Thread(target=self.monitor._loop, daemon=True)
        self.monitor.thread.start()
        self.configure(minutes=7)
        self.assertTrue(self.checked.wait(2))
        self.drain()
        self.assertEqual(self.store.get(self.id)["liveness_status"], "valid")
        self.configure(enabled=False, minutes=7)
        self.service.close()
        self.assertFalse(self.monitor.thread.is_alive())
        self.assertEqual(len(self.requests), 1)


if __name__ == "__main__":
    unittest.main()
