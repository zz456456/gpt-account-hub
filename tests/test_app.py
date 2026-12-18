import json
import queue
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from app import create_app
from storage import Store, normalize_record
from fakes import EMAIL, SECRET


class AppTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = create_app(self.root, workers=1)
        self.service = self.app.extensions["twofa_service"]
        self.addCleanup(self.service.close)
        self.store = self.app.extensions["twofa_store"]
        self.client = self.app.test_client()
        self.record = dict(email=EMAIL, password="chatgpt-password", access_token="old-token", totp_secret=SECRET)
        self.store.import_accounts([self.record])
        self.account_id = self.store.list()[0]["id"]

    def test_no_access_code_required(self):
        for path in ("/api/accounts",f"/api/accounts/{self.account_id}/credentials",f"/api/accounts/{self.account_id}/log"):
            self.assertEqual(self.client.get(path).status_code,200)
        self.assertFalse((self.root / "auth-code.txt").exists())

    def test_list_shows_password_but_hides_token_and_secret(self):
        response = self.client.get("/api/accounts")
        text = response.get_data(as_text=True)
        self.assertEqual(response.get_json()["accounts"][0]["password"], "chatgpt-password")
        for value in ("old-token", SECRET):
            self.assertNotIn(value, text)
        self.assertTrue(response.get_json()["accounts"][0]["totp_enabled"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_totp_code_matches_rfc_vector_and_expiration(self):
        self.store.import_accounts([{**self.record, "totp_secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}])
        with patch("app.time.time", return_value=59):
            response = self.client.get(f"/api/accounts/{self.account_id}/totp-code")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"code":"287082", "expires_at":60})

    def test_account_proxy_is_independent_persisted_and_exported(self):
        self.store.import_accounts([{**self.record, "email":"other@example.test"}])
        other_id = self.store.list()[0]["id"]
        proxies = {self.account_id:"http://user:password@127.0.0.1:7890", other_id:"socks5h://127.0.0.1:1080"}
        for account_id, proxy in proxies.items():
            path = f"/api/accounts/{account_id}/proxy"
            self.assertEqual(self.client.get(path).get_json(), {"proxy":""})
            response = self.client.post(path, json={"proxy":f"  {proxy}  "})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json(), {"proxy":proxy})
            self.assertEqual(self.client.get(path).get_json(), {"proxy":proxy})
        reopened = Store(self.store.path)
        for account_id, proxy in proxies.items():
            self.assertEqual(reopened.get(account_id)["proxy"], proxy)
        listing = self.client.get("/api/accounts")
        self.assertTrue(all(row["has_proxy"] for row in listing.get_json()["accounts"]))
        self.assertNotIn(proxies[self.account_id], listing.get_data(as_text=True))
        exported = self.client.post("/api/accounts/export", json={"account_ids":[self.account_id]}).get_json()
        self.assertEqual(exported["accounts"][0]["proxy"], proxies[self.account_id])

    def test_proxy_test_uses_draft_without_saving_or_starting_job(self):
        before = self.store.get(self.account_id)
        result = {"ok":True, "ip":"203.0.113.10", "elapsed_ms":123, "message":"代理连接成功"}
        with patch("app.check_proxy", return_value=result) as probe:
            for draft in ("socks5://user:password@localhost:1080", ""):
                response = self.client.post(f"/api/accounts/{self.account_id}/proxy/test", json={"proxy":f" {draft} "})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json(), result)
                probe.assert_called_with(draft)
        self.assertEqual(self.store.get(self.account_id), before)
        self.assertFalse(self.service.jobs)

    def test_proxy_test_rejects_invalid_input_and_missing_accounts(self):
        with patch("app.check_proxy") as probe:
            for data in ({}, {"proxy":None}, {"proxy":"invalid"}, {"proxy":"", "url":"https://example.test"}):
                self.assertEqual(self.client.post(f"/api/accounts/{self.account_id}/proxy/test", json=data).status_code, 400)
            self.assertEqual(self.client.post("/api/accounts/999/proxy/test", json={"proxy":""}).status_code, 404)
            probe.assert_not_called()

    def test_account_proxy_clear_and_reimport_preserve_credentials(self):
        path = f"/api/accounts/{self.account_id}/proxy"
        before = self.store.get(self.account_id)
        self.client.post(path, json={"proxy":"http://127.0.0.1:7890"})
        for key in ("password", "totp_secret", "access_token", "status", "run_id"):
            self.assertEqual(self.store.get(self.account_id)[key], before[key])
        response = self.client.post("/api/accounts/import", json={"text":f"{EMAIL}----new-password----{SECRET}"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.store.get(self.account_id)["proxy"], "http://127.0.0.1:7890")
        self.assertEqual(self.client.post(path, json={"proxy":""}).get_json(), {"proxy":""})
        self.assertFalse(self.client.get("/api/accounts").get_json()["accounts"][0]["has_proxy"])

    def test_account_proxy_rejects_invalid_values_without_changes(self):
        path = f"/api/accounts/{self.account_id}/proxy"
        for value in (None, 1, True, [], {}, "ftp://host:80", "http://", "http://host:invalid",
                      "http://host:65536", "http://host:0", "http://host:80/path", "http://host:80?query=1", "http://ho st:80"):
            with self.subTest(value=value):
                self.assertEqual(self.client.post(path, json={"proxy":value}).status_code, 400)
                self.assertEqual(self.store.get(self.account_id)["proxy"], "")
        for value in ({}, {"proxy":"", "password":"overwrite"}):
            self.assertEqual(self.client.post(path, json=value).status_code, 400)
        self.assertEqual(self.client.get("/api/accounts/999/proxy").status_code, 404)
        self.assertEqual(self.client.post("/api/accounts/999/proxy", json={"proxy":""}).status_code, 400)

    def test_account_proxy_accepts_supported_schemes_auth_and_ipv6(self):
        path = f"/api/accounts/{self.account_id}/proxy"
        for scheme in ("http", "https", "socks4", "socks4a", "socks5", "socks5h"):
            proxy = f"{scheme}://user:p%40ss@[::1]:1080"
            self.assertEqual(self.client.post(path, json={"proxy":proxy}).get_json(), {"proxy":proxy})

    def test_proxy_shorthand_shared_by_save_probe_and_tasks(self):
        raw = "proxy.example.test:8080:user:p@ ss"
        normalized = "http://user:p%40%20ss@proxy.example.test:8080"
        response = self.client.post(f"/api/accounts/{self.account_id}/proxy",json={"proxy":raw})
        self.assertEqual(response.get_json(),{"proxy":normalized})
        with patch("app.check_proxy",return_value={"ok":True}) as probe:
            self.client.post(f"/api/accounts/{self.account_id}/proxy/test",json={"proxy":raw})
            probe.assert_called_once_with(normalized)
        with patch.object(self.service,"enqueue",return_value={"accepted":True,"id":self.account_id}) as enqueue:
            self.client.post("/api/tasks",json={"account_ids":[self.account_id],"proxy":raw})
            enqueue.assert_called_once_with(self.account_id,"reset",normalized)

    def test_proxy_change_rejected_for_busy_or_unreleased_jobs(self):
        path = f"/api/accounts/{self.account_id}/proxy"
        for status in ("queued", "running", "awaiting_otp"):
            self.store.patch(self.account_id, None, status=status)
            self.assertEqual(self.client.post(path, json={"proxy":"http://localhost:7890"}).status_code, 400)
            self.assertEqual(self.store.get(self.account_id)["proxy"], "")
        self.store.patch(self.account_id, None, status="success")
        with self.service.lock:
            self.service.jobs[self.account_id] = None
        self.assertEqual(self.client.post(path, json={"proxy":"http://localhost:7890"}).status_code, 400)
        self.service.release(self.account_id)
        self.assertEqual(self.client.post(path, json={"proxy":"http://localhost:7890"}).status_code, 200)

    def test_totp_code_unavailable_during_modification(self):
        self.store.claim(self.account_id, "reset")
        self.assertEqual(self.client.get(f"/api/accounts/{self.account_id}/totp-code").status_code, 400)
        self.assertEqual(self.client.get("/api/accounts/999/totp-code").status_code, 404)

    def test_three_field_text_import_and_export(self):
        result = self.client.post("/api/accounts/import", json={"text":f"new@example.test----password----{SECRET}"})
        self.assertEqual(result.status_code,200)
        row = self.store.list()[0]
        self.assertEqual(row["password"],"password")
        self.assertFalse(row["access_token"])
        self.assertTrue(self.store.claim(row["id"],"reset"))
        response = self.client.post("/api/accounts/export",json={"account_ids":[row["id"]]})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.get_json()["accounts"][0]["totp_secret"],SECRET)

    def test_import_rejects_json_four_fields_and_empty_fields(self):
        for body in ({"accounts":[self.record]}, {"text":json.dumps([self.record])}, {"text":f"new@example.test----password----token----{SECRET}"}, {"text":f"new@example.test--------{SECRET}"}, {"text":"new@example.test----password----"}):
            self.assertEqual(self.client.post("/api/accounts/import",json=body).status_code,400)

    def test_import_mixed_formats_preserves_credentials(self):
        records = [
            ("four--part@example.test", "----", "password--with|symbols"),
            ("three@example.test", "---", "password--with|symbols"),
            ("two@example.test", "--", "password-with|symbols"),
            ("pipe@example.test", "|", "password----with---symbols"),
        ]
        text = "\ufeff\r\n" + "\r\n\r\n".join(
            f" {email}{separator}{password}{separator}{SECRET} "
            for email, separator, password in records
        )
        response = self.client.post("/api/accounts/import", json={"text":text})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"imported":4})
        stored = {row["email"]:row for row in self.store.list()}
        for email, _, password in records:
            self.assertEqual(stored[email]["password"], password)
            self.assertEqual(stored[email]["totp_secret"], SECRET)

    def test_import_rejects_invalid_rows_for_each_separator_atomically(self):
        for separator in ("----", "---", "--", "|"):
            invalid_rows = [
                separator.join(("new@example.test", "password", "token", SECRET)),
                separator.join(("new@example.test", "", SECRET)),
                separator.join(("new@example.test", "password", "")),
                separator.join(("", "password", SECRET)),
            ]
            for row in invalid_rows:
                with self.subTest(separator=separator, row=row):
                    response = self.client.post("/api/accounts/import", json={
                        "text":f"valid@example.test|password|{SECRET}\n{row}"
                    })
                    self.assertEqual(response.status_code, 400)
                    self.assertIn("第 2 行", response.get_json()["error"])
                    self.assertEqual(len(self.store.list()), 1)

    def test_import_rejects_inconsistent_or_unsupported_separators(self):
        for row in (f"new@example.test---password--{SECRET}",
                    f"new@example.test|password----{SECRET}",
                    f"new@example.test-password-{SECRET}",
                    f"new@example.test-----password-----{SECRET}"):
            with self.subTest(row=row):
                response = self.client.post("/api/accounts/import", json={"text":row})
                self.assertEqual(response.status_code, 400)
                self.assertEqual(len(self.store.list()), 1)

    def test_import_transaction_rolls_back_when_one_account_is_busy(self):
        self.store.claim(self.account_id, "reset")
        response = self.client.post("/api/accounts/import", json={"text":f"new@example.test----password----{SECRET}\n{EMAIL}----password----{SECRET}"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(self.store.list()), 1)

    def test_delete_account_removes_credentials_and_log(self):
        self.service.log(self.account_id, "task log")
        response = self.client.post("/api/accounts/delete", json={"account_ids":[self.account_id]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"deleted":[self.account_id]})
        self.assertIsNone(self.store.get(self.account_id))
        self.assertFalse((self.service.log_dir / f"{self.account_id}.log").exists())
        self.assertEqual(self.client.get("/api/accounts").get_json()["accounts"], [])
        for resource in ("credentials", "totp-code", "log"):
            self.assertEqual(self.client.get(f"/api/accounts/{self.account_id}/{resource}").status_code, 404)
        self.assertEqual(self.client.post("/api/accounts/export", json={"account_ids":[self.account_id]}).get_json(), {"accounts":[]})

    def test_bulk_delete_deduplicates_and_preserves_other_accounts(self):
        self.store.import_accounts([{**self.record, "email":"other@example.test"},
                                    {**self.record, "email":"keep@example.test"}])
        keep, other, _ = self.store.list()
        self.service.log(keep["id"], "keep this log")
        response = self.client.post("/api/accounts/delete", json={"account_ids":[self.account_id, other["id"], self.account_id]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["deleted"], [self.account_id, other["id"]])
        self.assertEqual([row["id"] for row in self.store.list()], [keep["id"]])
        self.assertTrue((self.service.log_dir / f"{keep['id']}.log").exists())

    def test_delete_rejects_invalid_ids(self):
        for body in ({}, {"account_ids":[]}, {"account_ids":"1"}, {"account_ids":[True]},
                     {"account_ids":[0]}, {"account_ids":[-1]}, {"account_ids":[1.5]},
                     {"account_ids":["1"]}, {"account_ids":[None]}, {"account_ids":[1] * 5001}):
            with self.subTest(body=str(body)[:80]):
                self.assertEqual(self.client.post("/api/accounts/delete", json=body).status_code, 400)
        self.assertEqual(self.client.post("/api/accounts/delete", json=[]).status_code, 400)
        self.assertEqual(len(self.store.list()), 1)

    def test_delete_missing_or_busy_account_preserves_entire_batch_and_logs(self):
        self.store.import_accounts([{**self.record, "email":"other@example.test"}])
        other_id = self.store.list()[0]["id"]
        self.service.log(self.account_id, "preserve log")
        for state in (None, "queued", "running", "awaiting_otp"):
            with self.subTest(state=state):
                self.store.patch(other_id, None, status=state)
                response = self.client.post("/api/accounts/delete", json={"account_ids":[self.account_id, other_id if state else 999]})
                self.assertEqual(response.status_code, 400)
                self.assertEqual(len(self.store.list()), 2)
                self.assertTrue((self.service.log_dir / f"{self.account_id}.log").exists())

    def test_delete_waits_for_job_release_even_after_final_status_saved(self):
        self.store.patch(self.account_id, None, status="success")
        with self.service.lock:
            self.service.jobs[self.account_id] = None
        response = self.client.post("/api/accounts/delete", json={"account_ids":[self.account_id]})
        self.assertEqual(response.status_code, 400)
        self.assertIsNotNone(self.store.get(self.account_id))
        self.service.release(self.account_id)
        self.assertEqual(self.client.post("/api/accounts/delete", json={"account_ids":[self.account_id]}).status_code, 200)

    def test_interrupted_account_with_pending_material_can_be_deleted(self):
        self.store.patch(self.account_id, None, status="interrupted", pending={"secret":SECRET, "session_id":"pending"})
        response = self.client.post("/api/accounts/delete", json={"account_ids":[self.account_id]})
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self.store.get(self.account_id))

    def test_deleted_id_is_not_reused_after_reopening_store(self):
        self.store.delete_accounts([self.account_id])
        reopened = Store(self.store.path)
        reopened.import_accounts([self.record])
        self.assertGreater(reopened.list()[0]["id"], self.account_id)

    def test_existing_database_migrates_without_changing_credentials_or_ids(self):
        path = self.root / "legacy.sqlite3"
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, data TEXT NOT NULL)")
            conn.execute("INSERT INTO accounts VALUES (?,?,?)", (42, EMAIL, json.dumps(self.record)))
        migrated = Store(path)
        self.assertEqual(migrated.get(42)["totp_secret"], SECRET)
        self.assertEqual(migrated.get(42)["password"], self.record["password"])
        migrated.delete_accounts([42])
        migrated.import_accounts([self.record])
        self.assertGreater(migrated.list()[0]["id"], 42)

    def test_pending_cannot_be_overwritten_and_survives_recovery(self):
        row = self.store.claim(self.account_id, "reset")
        pending = {"secret":SECRET,"session_id":"pending"}
        self.store.patch(self.account_id, row["run_id"], pending=pending, totp_secret="")
        self.store.recover()
        current = self.store.get(self.account_id)
        self.assertEqual(current["status"], "interrupted")
        self.assertEqual(current["pending"], pending)
        with self.assertRaises(ValueError):
            self.store.import_accounts([self.record])
        with self.assertRaises(RuntimeError):
            self.store.patch(self.account_id, row["run_id"], totp_secret="stale")

    def test_bulk_deduplicates_and_reports_missing_accounts(self):
        with patch.object(self.service, "executor") as executor:
            response = self.client.post("/api/tasks", json={"account_ids":[self.account_id,self.account_id,999],"mode":"reset"})
            self.assertEqual(response.status_code, 202)
            self.assertEqual(len(response.get_json()["started"]), 1)
            self.assertEqual(len(response.get_json()["skipped"]), 1)
            executor.submit.assert_called_once()

    def test_queue_capacity_and_duplicate_claim(self):
        self.service.queue_limit = 1
        with patch.object(self.service, "executor"):
            self.service.enqueue(self.account_id)
            with self.assertRaisesRegex(ValueError,"队列已满"):
                self.service.enqueue(self.account_id)
            self.service.queue_limit = 2
            with self.assertRaisesRegex(ValueError,"排队或执行"):
                self.service.enqueue(self.account_id)

    def test_otp_wait_and_submission(self):
        row = self.store.claim(self.account_id, "reset")
        self.store.patch(self.account_id, row["run_id"], status="running")
        # Wait until the waiting state has been committed, without timing guesses.
        ready = threading.Event()
        original = self.store.patch
        def patch_row(*args, **kwargs):
            original(*args, **kwargs)
            if kwargs.get("status") == "awaiting_otp":
                ready.set()
        values = []
        with patch.object(self.store,"patch",side_effect=patch_row):
            thread = threading.Thread(target=lambda: values.append(self.service.wait_otp(row)))
            thread.start()
            self.assertTrue(ready.wait(2))
            response = self.client.post(f"/api/accounts/{self.account_id}/otp",json={"code":"123456"})
            self.assertEqual(response.status_code,200)
            thread.join(2)
        self.assertEqual(values,["123456"])
        self.assertEqual(self.store.get(self.account_id)["status"],"running")

    def test_invalid_input_returns_400(self):
        for body in ({"account_ids":[True]}, {"account_ids":"1"}, {"account_ids":[1],"proxy":"provider:jp"}):
            self.assertEqual(self.client.post("/api/tasks",json=body).status_code,400)
        for body in ({"accounts":[{"email":[]}]}, {"text":"broken"}, {"text":"{broken"}):
            self.assertEqual(self.client.post("/api/accounts/import",json=body).status_code,400)

    def test_api_http_errors_return_json_and_keep_status_and_headers(self):
        response = self.client.get("/api/unknown")
        self.assertEqual(response.status_code, 404)
        self.assertIn("重启", response.get_json()["error"])
        response = self.client.get("/api/accounts/delete")
        self.assertEqual(response.status_code, 405)
        self.assertIn("POST", response.headers["Allow"])
        self.assertIn("error", response.get_json())
        self.app.config["MAX_CONTENT_LENGTH"] = 10
        response = self.client.post("/api/accounts/import", json={"text":"too much data"})
        self.assertEqual(response.status_code, 413)
        self.assertIn("过大", response.get_json()["error"])
        self.assertEqual(self.client.get("/unknown").mimetype, "text/html")

    def test_unexpected_api_error_returns_safe_json(self):
        with patch.object(self.store, "list", side_effect=RuntimeError("private-diagnostic")), self.assertLogs(self.app.logger, level="ERROR"):
            response = self.client.get("/api/accounts")
        self.assertEqual(response.status_code, 500)
        self.assertIn("服务端出错", response.get_json()["error"])
        self.assertNotIn("private-diagnostic", response.get_data(as_text=True))

    def test_ui_and_static_resources(self):
        page = self.client.get("/")
        self.assertEqual(page.status_code,200)
        self.assertIn("批量修改".encode(),page.data)
        self.assertNotIn(b'id="auth"',page.data)
        self.assertNotIn(b'type="file"',page.data)
        self.assertNotIn("JSON 导入".encode(),page.data)
        for path in ("/static/app.js","/static/app.css"):
            response = self.client.get(path)
            self.assertEqual(response.status_code,200)
            response.close()


if __name__ == "__main__":
    unittest.main()
