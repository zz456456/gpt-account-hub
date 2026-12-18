"""Independent SQLite storage; credential checkpoints commit before remote mutations."""
import json
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from protocol.proxy_utils import normalize_proxy

BUSY = {"queued", "running", "awaiting_otp"}


def normalize_email(value):
    if not isinstance(value, str):
        raise ValueError("请输入有效的新邮箱地址")
    email = value.strip().casefold()
    if len(email) > 254 or not re.fullmatch(r"[^\s@<>\x00-\x1f]+@[^\s@<>\x00-\x1f]+\.[^\s@<>\x00-\x1f]+", email):
        raise ValueError("请输入有效的新邮箱地址")
    return email




class Store:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, data TEXT NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS email_reservations (account_id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            schema = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='accounts'").fetchone()[0]
            if "AUTOINCREMENT" not in schema.upper():
                # Preserve existing IDs, and never assign a deleted account's ID
                # to a new import (open pages and log URLs can still reference it).
                conn.execute("CREATE TABLE accounts_migration (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, data TEXT NOT NULL)")
                conn.execute("INSERT INTO accounts_migration SELECT id,email,data FROM accounts")
                conn.execute("DROP TABLE accounts")
                conn.execute("ALTER TABLE accounts_migration RENAME TO accounts")

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def decode(row):
        return {**json.loads(row["data"]), "id": row["id"], "email": row["email"]} if row else None

    def get(self, account_id):
        with self.connection() as conn:
            return self.decode(conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone())

    def list(self):
        with self.connection() as conn:
            return [self.decode(row) for row in conn.execute("SELECT * FROM accounts ORDER BY id DESC")]

    def get_setting(self, key, default=None):
        with self.connection() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key=?", (key,)).fetchone()
            return json.loads(row["value"]) if row else default

    def set_setting(self, key, value):
        with self.connection() as conn:
            conn.execute("INSERT INTO app_settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (key, json.dumps(value, ensure_ascii=False)))

    def import_accounts(self, records):
        # Validation takes place before the first write. Imports cannot overwrite active
        # tasks or an enrollment whose one-time secret must be retained.
        normalized = [(row, normalize_record(row)) for row in records]
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for record, data in normalized:
                if conn.execute("SELECT 1 FROM email_reservations WHERE email=?", (data["email"],)).fetchone():
                    raise ValueError("该邮箱正在换绑或等待核对，请先完成换绑任务")
                row = self.decode(conn.execute("SELECT * FROM accounts WHERE email=?", (data["email"],)).fetchone())
                if row and (row.get("status") in BUSY or row.get("pending") or (row.get("email_change") or {}).get("stage") in {"verifying", "unknown"}):
                    raise ValueError(f"{data['email']} 正在执行或有待恢复密钥，请先完成任务")
                if row and "proxy" not in record and "proxy_used" not in record:
                    data["proxy"] = row.get("proxy") or ""
                old = row or {}
                old.update(data)
                old.update(status="idle", error="", run_id=None, updated_at=time.time(),
                           liveness_status="unknown", liveness_checked_at=None, liveness_error="",
                           subscription=None, subscription_status="idle", subscription_error="",
                           logout_status=None, logout_error="", logout_after_setup=False,
                           email_change=None, otp_email=None, otp_message=None, otp_kind=None, otp_request_id=None,
                           stop_requested=False, twofa_completed=False, token_check_attempted_at=None, liveness_check_source=None)
                conn.execute("INSERT INTO accounts(email,data) VALUES (?,?) ON CONFLICT(email) DO UPDATE SET data=excluded.data",
                             (data["email"], json.dumps(old, ensure_ascii=False)))
        return len(normalized)

    def set_proxy(self, account_id, proxy):
        proxy = normalize_proxy(proxy)
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self.decode(conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone())
            if not row:
                raise ValueError("账号不存在")
            if row.get("status") in BUSY:
                raise ValueError("账号正在排队或执行，请等待任务结束后修改代理")
            row.update(proxy=proxy, updated_at=time.time())
            conn.execute("UPDATE accounts SET data=? WHERE id=?", (json.dumps(row, ensure_ascii=False), account_id))
        return proxy

    def claim(self, account_id, mode, *, new_email=None):
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self.decode(conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone())
            if not row:
                raise ValueError("账号不存在")
            if row.get("status") in BUSY:
                raise ValueError("账号正在排队或执行")
            if mode == "token_check" and not row.get("access_token"):
                raise ValueError("没有已保存的 ChatGPT Token，请先手动查活")
            if not row.get("password") and not (mode in {"liveness", "subscription", "token_check"} and row.get("access_token")):
                raise ValueError("缺少 ChatGPT 密码，无法查活登录")
            change = row.get("email_change") or {}
            uncertain = change.get("stage") in {"verifying", "unknown"}
            if uncertain and mode != "email":
                raise ValueError("上次换绑邮箱结果未确认，请先点击换绑邮箱核对结果")
            if mode == "email":
                if row.get("pending"):
                    raise ValueError("请先恢复待完成的 2FA 设置，再换绑邮箱")
                target = normalize_email(new_email)
                if uncertain:
                    if target != change.get("target"):
                        raise ValueError("请先核对上次换绑结果，不能更换目标邮箱")
                else:
                    if target == row["email"].casefold():
                        raise ValueError("新邮箱不能与当前邮箱相同")
                    if conn.execute("SELECT 1 FROM accounts WHERE email=? COLLATE NOCASE", (target,)).fetchone():
                        raise ValueError("新邮箱已存在于本地账号列表，请使用其他邮箱")
                    reserved = conn.execute("SELECT account_id FROM email_reservations WHERE email=?", (target,)).fetchone()
                    if reserved and reserved["account_id"] != account_id:
                        raise ValueError("新邮箱正在被其他账号换绑，请使用其他邮箱")
                    conn.execute("INSERT OR REPLACE INTO email_reservations(account_id,email) VALUES (?,?)", (account_id, target))
                    row["email_change"] = {"target": target, "stage": "pending"}
            if mode == "setup" and row.get("totp_secret") and not row.get("pending"):
                raise ValueError("账号已有 2FA，请使用修改 2FA")
            if mode == "logout" and (row.get("pending") or not row.get("totp_secret")):
                raise ValueError("请先完成 2FA 设置，再退出全部设备")
            if mode == "reset":
                row.update(logout_after_setup=True, logout_status="pending", logout_error="")
            elif mode == "logout":
                row.update(logout_status="pending", logout_error="")
            elif mode == "oauth":
                row.update(oauth_status="queued", oauth_error="")
            elif mode == "token_check":
                row["token_check_attempted_at"] = time.time()
            row.update(status="queued", error="", run_id=uuid.uuid4().hex, mode=mode, updated_at=time.time(),
                       otp_email=None, otp_message=None, otp_kind=None, otp_request_id=None,
                       stop_requested=False, twofa_completed=False)
            conn.execute("UPDATE accounts SET data=? WHERE id=?", (json.dumps(row, ensure_ascii=False), account_id))
            return row

    def delete_accounts(self, account_ids):
        ids = list(dict.fromkeys(account_ids))
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for account_id in ids:
                row = self.decode(conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone())
                if not row:
                    raise ValueError(f"账号 #{account_id} 不存在，请刷新列表")
                if row.get("status") in BUSY:
                    raise ValueError(f"{row['email']} 正在排队或执行，请等待任务结束后删除")
            conn.executemany("DELETE FROM email_reservations WHERE account_id=?", ((account_id,) for account_id in ids))
            conn.executemany("DELETE FROM accounts WHERE id=?", ((account_id,) for account_id in ids))
        return ids

    def patch(self, account_id, expected_run_id, **changes):
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self.decode(conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone())
            if not row or row.get("run_id") != expected_run_id:
                raise RuntimeError("任务占位已变更，停止执行")
            row.update(changes, updated_at=time.time())
            conn.execute("UPDATE accounts SET data=? WHERE id=?", (json.dumps(row, ensure_ascii=False), account_id))

    def recover(self):
        for row in self.list():
            if row.get("stop_requested"):
                self.patch(row["id"], row.get("run_id"), stop_requested=False)
            if row.get("oauth_status") == "pending":
                self.patch(row["id"], row.get("run_id"), oauth_status="expired", oauth_error="服务已重启，请重新发起授权")
            if row.get("status") in BUSY:
                if row.get("mode") in {"liveness", "subscription", "token_check"}:
                    changes = dict(status="interrupted", run_id=None, error="程序已重启，查询已中断，请重新查询",
                                   liveness_status="unknown", liveness_error="查询已中断")
                    if row["mode"] == "subscription":
                        changes.update(subscription_status="failed", subscription_error="查询已中断")
                    self.patch(row["id"], row["run_id"], **changes)
                    continue
                if row.get("mode") == "oauth":
                    self.patch(row["id"], row["run_id"], status="interrupted", run_id=None,
                               oauth_status="failed", oauth_error="服务已重启，授权已中断，请重新发起授权",
                               otp_kind=None, otp_request_id=None, otp_email=None, otp_message=None)
                    continue
                if row.get("mode") == "email":
                    change = row.get("email_change") or {}
                    uncertain = change.get("stage") in {"verifying", "unknown"}
                    self.finish_email_failure(row["id"], row["run_id"], uncertain=uncertain,
                                              message="程序已重启，换绑结果未确认，请核对新邮箱登录" if uncertain else "程序已重启，邮箱换绑已中断，请重新发起")
                    continue
                if row.get("logout_status") == "success":
                    self.patch(row["id"], row["run_id"], status="success", run_id=None, error="")
                    continue
                if row.get("logout_status") == "running":
                    self.patch(row["id"], row["run_id"], status="success", run_id=None,
                               logout_status="unknown", logout_error="程序重启，退出设备的结果未确认，可单独重试", error="")
                    continue
                self.patch(row["id"], row["run_id"], status="interrupted", run_id=None,
                           error="程序已重启；已保存密钥，可点击继续 / 开启恢复")

    def finish_email_change(self, account_id, run_id):
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self.decode(conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone())
            if not row or row.get("run_id") != run_id:
                raise RuntimeError("任务占位已变更，停止更新邮箱")
            change = row.get("email_change") or {}
            target = normalize_email(change.get("target"))
            reservation = conn.execute("SELECT email FROM email_reservations WHERE account_id=?", (account_id,)).fetchone()
            if not reservation or reservation["email"] != target:
                raise RuntimeError("邮箱换绑占位丢失，请核对服务端结果")
            row.update(email=target, email_change=None, status="success", error="", access_token="",
                       liveness_status="unknown", liveness_checked_at=None, liveness_error="",
                       subscription=None, subscription_status="idle", subscription_error="",
                       oauth=None, oauth_status="idle", oauth_error="",
                       otp_email=None, otp_message=None, logout_after_setup=False,
                       logout_status=None, logout_error="", updated_at=time.time())
            conn.execute("UPDATE accounts SET email=?,data=? WHERE id=?", (target, json.dumps(row, ensure_ascii=False), account_id))
            conn.execute("DELETE FROM email_reservations WHERE account_id=?", (account_id,))

    def finish_email_failure(self, account_id, run_id, *, uncertain, message):
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self.decode(conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone())
            if not row or row.get("run_id") != run_id:
                raise RuntimeError("任务占位已变更，停止更新邮箱")
            change = row.get("email_change") or {}
            if uncertain:
                row["email_change"] = {**change, "stage": "unknown"}
            else:
                row["email_change"] = None
                conn.execute("DELETE FROM email_reservations WHERE account_id=?", (account_id,))
            row.update(status="failed", error=message, updated_at=time.time(), otp_email=None, otp_message=None)
            conn.execute("UPDATE accounts SET data=? WHERE id=?", (json.dumps(row, ensure_ascii=False), account_id))


def normalize_record(row):
    if not isinstance(row, dict):
        raise ValueError("每个账号必须是 JSON 对象")
    user = row.get("user")
    email = row.get("email") or (user.get("email") if isinstance(user, dict) else None)
    if not isinstance(email, str) or "@" not in email or any(c.isspace() for c in email):
        raise ValueError("账号邮箱格式无效")
    extra = row.get("extra_json") or row.get("extra") or {}
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except ValueError:
            raise ValueError("extra_json 不是有效 JSON") from None
    if not isinstance(extra, dict):
        raise ValueError("extra 必须是对象")
    # In the original project's DB, password can mean the mailbox password.
    # Only explicit ChatGPT credentials are accepted when importing that format.
    original = "extra_json" in row or "email_source" in row
    password = (row.get("chatgpt_password") or row.get("registration_password") or
                extra.get("registration_password") or ("" if original else row.get("password")) or "")
    data = dict(email=email.strip().casefold(), password=password,
                access_token=row.get("access_token") or row.get("accessToken") or "",
                totp_secret=row.get("totp_secret") or "",
                proxy=row.get("proxy") or row.get("proxy_used") or "",
                pending=row.get("pending") or extra.get("pending_totp_enrollment"))
    for key in ("password", "access_token", "totp_secret", "proxy"):
        if not isinstance(data[key], str):
            raise ValueError(f"{key} 必须是字符串")
    data["totp_secret"] = data["totp_secret"].replace(" ", "").upper()
    if data["totp_secret"]:
        import pyotp
        try:
            pyotp.TOTP(data["totp_secret"]).now()
        except Exception:
            raise ValueError("TOTP 密钥必须是有效的 Base32 字符串") from None
    proxy = data["proxy"]
    try:
        data["proxy"] = normalize_proxy(proxy)
    except ValueError:
        if original:
            data["proxy"] = ""  # Browser-provider environment labels aren't proxies.
        else:
            raise
    pending = data["pending"]
    if pending and (not isinstance(pending, dict) or any(not isinstance(pending.get(k), str) or not pending[k] for k in ("secret", "session_id"))):
        raise ValueError("待恢复的 enrollment 缺少 secret / session_id")
    return data


def public_account(row):
    return {k: row.get(k) for k in ("id", "email", "status", "error", "mode", "updated_at", "logout_status", "logout_error")} | {
        "password": row.get("password") or "", "display_name": row.get("display_name") or row.get("name") or "",
        "has_password": bool(row.get("password")), "has_access_token": bool(row.get("access_token")),
        "totp_enabled": bool(row.get("totp_secret")), "has_pending": bool(row.get("pending")),
        "has_proxy": bool(row.get("proxy")),
        "liveness_status": row.get("liveness_status") or "unknown",
        "liveness_checked_at": row.get("liveness_checked_at"), "liveness_error": row.get("liveness_error") or "",
        "liveness_check_source": row.get("liveness_check_source"),
        "subscription": row.get("subscription"),
        "subscription_status": row.get("subscription_status") or "idle",
        "subscription_error": row.get("subscription_error") or "",
        "email_change_target": (row.get("email_change") or {}).get("target"),
        "email_change_uncertain": (row.get("email_change") or {}).get("stage") in {"verifying", "unknown"},
        "otp_email": row.get("otp_email"), "otp_message": row.get("otp_message"),
        "otp_kind": row.get("otp_kind"), "otp_request_id": row.get("otp_request_id"),
        "run_id": row.get("run_id"), "stop_requested": bool(row.get("stop_requested")),
        "oauth_status": row.get("oauth_status") or "idle", "oauth_error": row.get("oauth_error") or "",
        "oauth_ready": bool(row.get("oauth") and row["oauth"].get("email") == row["email"]
                            and row["oauth"].get("expires_at", 0) > time.time()),
        "oauth_expires_at": (row.get("oauth") or {}).get("expires_at"),
    }
