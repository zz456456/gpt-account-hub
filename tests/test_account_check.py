"""Token reuse/refresh and subscription checks against a fake remote service."""
import tempfile
import unittest
from collections import deque
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from app import create_app
from protocol.account_check import ACCOUNTS_PATH, ME_PATH, USAGE_PATH, query_codex_usage, AccountCheckError
from protocol.task_control import StopRequested
from storage import Store
from fakes import EMAIL, SECRET, Response


def plans(plan="plus", active=True):
    return {"accounts": {"default": {
        "account": {"account_id": "personal", "plan_type": plan},
        "entitlement": {"subscription_plan": "chatgptplusplan" if active else "chatgptfreeplan",
                        "has_active_subscription": active, "expires_at": "2027-01-01T00:00:00Z",
                        "renews_at": "2027-01-01T00:00:00Z"},
        "last_active_subscription": {"plan_type": "pro"},
    }}}


def quota(used=25, weekly_used=80):
    return {"rate_limit": {
        "primary_window": {"used_percent": used, "limit_window_seconds": 18000,
                           "reset_at": 1900000000},
        "secondary_window": {"used_percent": weekly_used, "limit_window_seconds": 604800,
                             "reset_after_seconds": 3600},
    }}


class CheckSession:
    def __init__(self):
        self.responses = deque()
        self.usage_responses = deque()
        self.calls = []

    def get_chatgpt_headers(self, **kwargs):
        return {}

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        value = (self.usage_responses.popleft() if self.usage_responses else Response(quota())) if url.endswith(USAGE_PATH) else self.responses.popleft()
        if isinstance(value, Exception):
            raise value
        if callable(value):
            return value()
        return value


class AccountCheckTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.app = create_app(self.root, workers=1)
        self.service = self.app.extensions["twofa_service"]
        self.stack.callback(self.service.close)
        self.store = self.app.extensions["twofa_store"]
        self.client = self.app.test_client()
        self.store.import_accounts([dict(email=EMAIL, password="password-private", access_token="saved-private", totp_secret=SECRET)])
        self.id = self.store.list()[0]["id"]
        self.session = CheckSession()
        self.factory = self.stack.enter_context(patch("service.BrowserSession", return_value=self.session))
        self.close = self.stack.enter_context(patch("service.close_browser_session"))
        self.login = self.stack.enter_context(patch("service.login_for_token", return_value={
            "accessToken": "fresh-private", "user": {"email": EMAIL, "name": "Test User"}}))
        self.mutate = self.stack.enter_context(patch("service.twofa.update_authenticated_totp", side_effect=AssertionError("must not mutate")))
        self.logout = self.stack.enter_context(patch("service.logout_all_devices", side_effect=AssertionError("must not log out")))

    def run_job(self, mode="liveness"):
        return self.service.run(self.store.claim(self.id, mode))

    def me(self, email=EMAIL):
        return Response({"id": "user-123", "email": email})

    def test_valid_saved_token_is_reused_without_login_or_mutation(self):
        pending = {"secret": SECRET, "session_id": "enrollment"}
        self.store.patch(self.id, None, pending=pending, logout_after_setup=True)
        self.session.responses.append(self.me())
        self.assertTrue(self.run_job())
        row = self.store.get(self.id)
        self.assertEqual(row["access_token"], "saved-private")
        self.assertEqual(row["liveness_status"], "valid")
        self.assertEqual(row["totp_secret"], SECRET)
        self.assertEqual(row["pending"], pending)
        self.assertTrue(row["logout_after_setup"])
        self.login.assert_not_called()
        self.mutate.assert_not_called()
        self.logout.assert_not_called()
        url, kwargs = self.session.calls[0]
        self.assertTrue(url.endswith(ME_PATH))
        self.assertEqual(kwargs["headers"]["authorization"], "Bearer saved-private")
        self.assertFalse(kwargs["allow_redirects"])
        self.close.assert_called_once_with(self.session)

    def test_missing_token_logs_in_and_saves_before_validation(self):
        self.store.patch(self.id, None, access_token="")
        def verify_saved():
            self.assertEqual(self.store.get(self.id)["access_token"], "fresh-private")
            return self.me()
        self.session.responses.append(verify_saved)
        self.assertTrue(self.run_job())
        self.login.assert_called_once_with(self.session, EMAIL)
        self.assertEqual(Store(self.store.path).get(self.id)["display_name"], "Test User")

    def test_expired_token_is_cleared_before_login_and_revalidated(self):
        def login(session, email):
            self.assertEqual(self.store.get(self.id)["access_token"], "")
            return {"accessToken": "fresh-private", "user": {"email": email}}
        self.login.side_effect = login
        self.session.responses.extend([Response({}, 401), self.me()])
        self.assertTrue(self.run_job())
        self.assertEqual([call[1]["headers"]["authorization"] for call in self.session.calls],
                         ["Bearer saved-private", "Bearer fresh-private"])
        self.assertEqual(self.store.get(self.id)["liveness_status"], "valid")
        self.login.assert_called_once()

    def test_new_token_rejected_does_not_loop_or_keep_invalid_token(self):
        self.session.responses.extend([Response({}, 401), Response({}, 401)])
        self.assertFalse(self.run_job())
        self.login.assert_called_once()
        row = self.store.get(self.id)
        self.assertEqual(row["access_token"], "")
        self.assertEqual(row["liveness_status"], "invalid")

    def test_transient_errors_preserve_token_and_do_not_login(self):
        for response in [Response({}, 403), Response({}, 429), Response({}, 500),
                         Response({}, 302), TimeoutError("saved-private"), Response({}), Response({"error": "bad"})]:
            with self.subTest(response=response):
                self.session.responses.append(response)
                self.assertFalse(self.run_job())
                self.assertEqual(self.store.get(self.id)["access_token"], "saved-private")
                self.assertEqual(self.store.get(self.id)["liveness_status"], "unknown")
                self.login.assert_not_called()

    def test_wrong_saved_identity_triggers_login_but_wrong_login_identity_stops(self):
        self.session.responses.append(self.me("other@example.test"))
        self.login.return_value["user"]["email"] = "other@example.test"
        self.assertFalse(self.run_job())
        self.assertEqual(self.store.get(self.id)["access_token"], "")
        self.assertEqual(len(self.session.calls), 1)

    def test_subscription_returns_current_entitlements_and_all_workspaces(self):
        data = plans()
        data["accounts"]["team-id"] = {"account": {"plan_type": "team", "name": "My Team"},
                                        "entitlement": {"has_active_subscription": True}}
        self.session.responses.extend([self.me(), Response(data)])
        self.assertTrue(self.run_job("subscription"))
        row = self.store.get(self.id)
        self.assertEqual(row["subscription_status"], "success")
        personal, team = row["subscription"]["accounts"]
        self.assertEqual(personal["plan_type"], "plus")
        self.assertTrue(personal["is_default"])
        self.assertTrue(personal["has_active_subscription"])
        self.assertEqual(personal["renews_at"], "2027-01-01T00:00:00Z")
        self.assertEqual(team["plan_type"], "team")
        self.assertTrue(self.session.calls[1][0].endswith(ACCOUNTS_PATH))
        self.assertEqual([call[1]["headers"]["chatgpt-account-id"] for call in self.session.calls[2:]],
                         ["personal", "team-id"])
        usage = personal["codex_usage"]
        self.assertEqual(usage["status"], "success")
        self.assertEqual([window["remaining_percent"] for window in usage["windows"]], [75, 20])
        self.assertEqual(usage["windows"][1]["reset_at"], usage["checked_at"] + 3600)
        self.assertEqual(Store(self.store.path).get(self.id)["subscription"], row["subscription"])
        self.login.assert_not_called()
        public = self.client.get("/api/accounts").get_json()["accounts"][0]
        self.assertEqual(public["subscription"], row["subscription"])
        self.assertNotIn("saved-private", str(public))

    def test_free_is_not_replaced_by_old_paid_subscription(self):
        self.session.responses.extend([self.me(), Response(plans("free", False))])
        self.assertTrue(self.run_job("subscription"))
        item = self.store.get(self.id)["subscription"]["accounts"][0]
        self.assertEqual(item["plan_type"], "free")
        self.assertFalse(item["has_active_subscription"])

    def test_usage_failure_keeps_previous_quota_and_new_subscription(self):
        self.session.responses.extend([self.me(), Response(plans())])
        self.assertTrue(self.run_job("subscription"))
        old = self.store.get(self.id)["subscription"]["accounts"][0]["codex_usage"]
        for response in (Response({}, 401), Response({}, 403), Response({}, 429),
                         TimeoutError("saved-private"), Response({"rate_limit": None})):
            with self.subTest(response=response):
                self.session.responses.extend([self.me(), Response(plans("pro"))])
                self.session.usage_responses.append(response)
                self.assertTrue(self.run_job("subscription"))
                row = self.store.get(self.id)
                item = row["subscription"]["accounts"][0]
                self.assertEqual(item["plan_type"], "pro")
                self.assertEqual(item["codex_usage"]["status"], "failed")
                self.assertEqual(item["codex_usage"]["windows"], old["windows"])
                self.assertEqual(item["codex_usage"]["checked_at"], old["checked_at"])
                self.assertNotIn("saved-private", item["codex_usage"]["error"])
                self.assertEqual(row["liveness_status"], "valid")
                self.assertEqual(row["access_token"], "saved-private")
        self.login.assert_not_called()
        self.session.responses.extend([self.me(), Response(plans())])
        self.assertTrue(self.run_job("subscription"))
        self.assertNotIn("error", self.store.get(self.id)["subscription"]["accounts"][0]["codex_usage"])

    def test_usage_failure_does_not_reuse_another_workspaces_quota(self):
        self.store.patch(self.id, None, subscription={"accounts": [
            {"account_id": "other-space", "codex_usage": {"windows": [{"remaining_percent": 99}]}}]})
        self.session.responses.extend([self.me(), Response(plans())])
        self.session.usage_responses.append(Response({}, 503))
        self.assertTrue(self.run_job("subscription"))
        usage = self.store.get(self.id)["subscription"]["accounts"][0]["codex_usage"]
        self.assertEqual(usage["status"], "failed")
        self.assertNotIn("windows", usage)

    def test_usage_zero_full_missing_and_invalid_values(self):
        for used, expected in ((0, 100), (100, 0), (12.5, 87.5), (None, None),
                               (True, None), ("25", None), (-1, None), (101, None),
                               (float("nan"), None), (float("inf"), None)):
            with self.subTest(used=used):
                data = quota(used)
                data["rate_limit"]["primary_window"]["reset_at"] = None
                data["rate_limit"]["secondary_window"] = None
                self.session.usage_responses.append(Response(data))
                result = query_codex_usage(self.session, "token", "personal")
                self.assertEqual(result["windows"][0]["remaining_percent"], expected)
                self.assertIsNone(result["windows"][0]["reset_at"])

    def test_usage_validates_response_workspace_and_windows(self):
        for data in ({}, {"rate_limit": {}}, {"rate_limit": []},
                     {**quota(), "account_id": "other-space"}):
            with self.subTest(data=data):
                self.session.usage_responses.append(Response(data))
                with self.assertRaises(AccountCheckError):
                    query_codex_usage(self.session, "token", "personal")
        for workspace in (None, "", "default"):
            with self.assertRaises(AccountCheckError):
                query_codex_usage(self.session, "token", workspace)

    def test_usage_cancellation_is_not_swallowed_as_quota_failure(self):
        self.session.responses.extend([self.me(), Response(plans())])
        self.session.usage_responses.append(StopRequested("stopped"))
        with self.assertRaises(StopRequested):
            self.service.run_account_check(self.store.claim(self.id, "subscription"), self.session)
        self.assertIsNone(self.store.get(self.id).get("subscription"))

    def test_subscription_401_refreshes_once_then_retries_query(self):
        self.session.responses.extend([self.me(), Response({}, 401), self.me(), Response(plans())])
        self.assertTrue(self.run_job("subscription"))
        self.login.assert_called_once()
        self.assertEqual(self.store.get(self.id)["access_token"], "fresh-private")

    def test_malformed_subscription_preserves_last_result_and_valid_token(self):
        self.store.patch(self.id, None, subscription={"checked_at": 1, "accounts": []})
        for data in ({}, {"accounts": {}}, {"accounts": {"default": {}}},
                     {"accounts": {"default": {"account": {}, "entitlement": {}}}}):
            self.session.responses.extend([self.me(), Response(data)])
            self.assertFalse(self.run_job("subscription"))
            row = self.store.get(self.id)
            self.assertEqual(row["subscription"]["checked_at"], 1)
            self.assertEqual(row["subscription_status"], "failed")
            self.assertEqual(row["liveness_status"], "valid")
        self.login.assert_not_called()

    def test_login_failure_does_not_echo_credentials_or_keep_invalid_token(self):
        self.session.responses.append(Response({}, 401))
        self.login.side_effect = RuntimeError("password-private saved-private " + SECRET)
        self.assertFalse(self.run_job())
        row = self.store.get(self.id)
        self.assertEqual(row["access_token"], "")
        for private in ("password-private", "saved-private", SECRET):
            self.assertNotIn(private, row["error"])
            self.assertNotIn(private, (self.service.log_dir / f"{self.id}.log").read_text(encoding="utf-8"))

    def test_valid_token_works_without_password(self):
        self.store.patch(self.id, None, password="")
        self.session.responses.append(self.me())
        self.assertTrue(self.run_job())
        self.login.assert_not_called()

    def test_batch_api_supports_both_modes_and_duplicate_ids(self):
        for mode in ("liveness", "subscription"):
            self.session.responses.append(self.me())
            if mode == "subscription":
                self.session.responses.append(Response(plans()))
            response = self.client.post("/api/tasks", json={"account_ids": [self.id, self.id], "mode": mode, "proxy": ""})
            self.assertEqual(response.status_code, 202)
            self.assertEqual(len(response.get_json()["started"]), 1)
            self.service.executor.submit(lambda: None).result(timeout=5)
            self.assertEqual(self.store.get(self.id)["status"], "success")
            self.assertEqual(self.factory.call_args.kwargs["proxy"], "")

    def test_busy_accounts_are_rejected_and_restart_does_not_use_old_logout_state(self):
        self.store.patch(self.id, None, logout_status="success")
        self.store.claim(self.id, "subscription")
        response = self.client.post("/api/tasks", json={"account_ids": [self.id], "mode": "liveness"})
        self.assertEqual(len(response.get_json()["skipped"]), 1)
        self.store.recover()
        row = self.store.get(self.id)
        self.assertEqual(row["status"], "interrupted")
        self.assertEqual(row["subscription_status"], "failed")
        self.assertEqual(row["access_token"], "saved-private")

    def test_reimport_clears_stale_check_results(self):
        self.session.responses.extend([self.me(), Response(plans())])
        self.assertTrue(self.run_job("subscription"))
        response = self.client.post("/api/accounts/import", json={"text": f"{EMAIL}----new-password----{SECRET}"})
        self.assertEqual(response.status_code, 200)
        row = self.store.get(self.id)
        self.assertIsNone(row["subscription"])
        self.assertEqual(row["liveness_status"], "unknown")


if __name__ == "__main__":
    unittest.main()
