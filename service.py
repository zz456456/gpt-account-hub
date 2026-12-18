"""Bounded local queue and resumable 2FA jobs."""
import logging
import queue
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from protocol import twofa
from protocol import email_change
from protocol import account_check
from protocol.liveness import login_for_token
from protocol.security import LogoutAllError, logout_all_devices
from protocol.session import BrowserSession, close_browser_session
from protocol.proxy_utils import normalize_proxy
from protocol.task_control import _THREAD_CTX, StopRequested, StopSignal, check_stop_requested, sleep as task_sleep


class TaskLog(logging.Handler):
    def __init__(self, service):
        super().__init__(logging.INFO)
        self.service = service

    def emit(self, record):
        task = getattr(_THREAD_CTX, "twofa_task", None)
        if task and task[0] is self.service:
            self.service.log(task[1], record.getMessage())


class JobService:
    def __init__(self, store, data_dir, workers=4, queue_limit=200, otp_timeout=300):
        self.store = store
        self.log_dir = data_dir / "logs"
        self.workers, self.queue_limit, self.otp_timeout = workers, queue_limit, otp_timeout
        self.executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="twofa")
        self.lock = threading.RLock()
        self.closing = threading.Event()
        self.jobs, self.codes = {}, {}
        self.stop_events = {}
        from oauth_service import OAuthService
        self.oauth = OAuthService(self)
        self.handler = TaskLog(self)
        logging.getLogger("protocol").setLevel(logging.INFO)
        logging.getLogger("protocol").addHandler(self.handler)
        from token_monitor import TokenMonitor
        self.token_monitor = TokenMonitor(self)
        self.token_monitor.start()

    def log(self, account_id, message, *, clear=False):
        row = self.store.get(account_id) or {}
        for key in ("access_token", "refresh_token", "id_token"):
            secret = (row.get("oauth") or {}).get(key)
            if isinstance(secret, str) and secret:
                message = message.replace(secret, "[隐藏]")
        for secret in (row.get("password"), row.get("access_token"), row.get("totp_secret"),
                       row.get("proxy"), (row.get("pending") or {}).get("secret")):
            if secret:
                message = message.replace(secret, "[隐藏]")
        message = re.sub(r"https://[^\s]+[?][^\s]+", "[认证地址]", message)
        message = re.sub(r"\beyJ[A-Za-z0-9_.-]+", "[Token]", message)
        message = re.sub(r"((?:https?|socks5h?|socks4a?)://)[^\s/]+@", r"\1***:***@", message)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        with (self.log_dir / f"{account_id}.log").open("w" if clear else "a", encoding="utf-8") as handle:
            handle.write(time.strftime("%H:%M:%S ") + message + "\n")

    def enqueue(self, account_id, mode="reset", proxy=None, *, new_email=None):
        if proxy is not None:
            proxy = normalize_proxy(proxy)
        if mode not in {"reset", "setup", "logout", "email", "oauth", "liveness", "subscription", "token_check"}:
            raise ValueError("mode 仅支持 reset / setup / logout / email / oauth / liveness / subscription / token_check")
        with self.lock:
            if self.closing.is_set():
                raise ValueError("服务正在关闭")
            if len(self.jobs) >= self.queue_limit:
                raise ValueError("队列已满，请稍后重试")
            if account_id in self.jobs:
                raise ValueError("账号正在排队或执行")
            row = (self.store.claim(account_id, mode, new_email=new_email)
                   if mode == "email" else self.store.claim(account_id, mode))
            self.jobs[account_id] = None
            self.stop_events[account_id] = threading.Event()
            try:
                future = self.executor.submit(self.run, row, proxy)
                self.jobs[account_id] = future
                future.add_done_callback(lambda _: self.release(account_id))
            except Exception:
                self.jobs.pop(account_id, None)
                self.stop_events.pop(account_id, None)
                if mode == "email":
                    self.store.finish_email_failure(account_id, row["run_id"],
                        uncertain=(row.get("email_change") or {}).get("stage") in {"unknown", "verifying"}, message="提交任务失败")
                else:
                    self.store.patch(account_id, row["run_id"], status="failed", error="提交任务失败")
                raise
            return {"accepted": True, "id": account_id}

    def release(self, account_id):
        with self.lock:
            self.jobs.pop(account_id, None)
            self.codes.pop(account_id, None)
            self.stop_events.pop(account_id, None)

    def stop(self, account_id, run_id):
        with self.lock:
            row = self.store.get(account_id)
            if (not row or account_id not in self.jobs or row.get("status") not in {"queued", "running", "awaiting_otp"}
                    or not isinstance(run_id, str) or not run_id or row.get("run_id") != run_id):
                raise ValueError("当前任务已结束或已变化，请刷新列表")
            event = self.stop_events.get(account_id)
            if event is None:
                raise ValueError("当前任务无法停止，请刷新列表")
            event.set()
            self.store.patch(account_id, run_id, stop_requested=True)
            future = self.jobs[account_id]
            if future is not None and future.cancel():
                self._finish_stopped(row)
            return {"ok": True, "id": account_id}

    def _finish_stopped(self, row):
        current = self.store.get(row["id"])
        if not current or current.get("run_id") != row["run_id"] or current.get("status") == "stopped":
            return
        if current.get("status") == "success":
            self.store.patch(row["id"], row["run_id"], stop_requested=False)
            return
        message = "任务已停止，已保存的凭证和恢复材料已保留"
        if row["mode"] == "email":
            uncertain = (current.get("email_change") or {}).get("stage") in {"verifying", "unknown"}
            if uncertain:
                message = "任务已停止，邮箱换绑结果未确认，请核对换绑"
            self.store.finish_email_failure(row["id"], row["run_id"], uncertain=uncertain, message=message)
        changes = dict(status="stopped", error=message, stop_requested=False,
                       otp_kind=None, otp_request_id=None, otp_email=None, otp_message=None)
        if row["mode"] == "oauth":
            changes.update(oauth_status="stopped", oauth_error=message)
        if current.get("logout_status") == "running":
            changes.update(logout_status="unknown", logout_error="退出设备结果未确认，可单独重试")
        elif current.get("twofa_completed") and current.get("logout_after_setup") and current.get("logout_status") == "pending":
            changes.update(logout_status="failed", logout_error="2FA 已保存，退出设备尚未执行，可单独重试")
        self.store.patch(row["id"], row["run_id"], **changes)
        self.log(row["id"], message)

    def delete_accounts(self, account_ids):
        # A job may have saved its final status while still closing its session
        # and writing logs. Serialize with enqueue/release until it fully exits.
        with self.lock:
            if any(account_id in self.jobs for account_id in account_ids):
                raise ValueError("选中账号正在排队或执行，请等待任务结束后删除")
            deleted = self.store.delete_accounts(account_ids)
            for account_id in deleted:
                try:
                    (self.log_dir / f"{account_id}.log").unlink(missing_ok=True)
                except OSError:
                    logging.getLogger(__name__).warning("账号 #%s 已删除，但日志清理失败", account_id)
            return deleted

    def set_proxy(self, account_id, proxy):
        with self.lock:
            if account_id in self.jobs:
                raise ValueError("账号正在排队或执行，请等待任务结束后修改代理")
            return self.store.set_proxy(account_id, proxy)

    def wait_otp(self, row, *, email=None, message=None, kind="email"):
        channel = queue.Queue(maxsize=1)
        request_id = uuid.uuid4().hex if kind in {"phone", "sms"} else None
        prompt = message or "请在页面输入邮箱刚收到的 6 位验证码"
        with self.lock:
            self.codes[row["id"]] = channel
            self.store.patch(row["id"], row["run_id"], status="awaiting_otp",
                             otp_email=(email or row["email"]) if kind == "email" else None,
                             otp_message=prompt, otp_kind=kind, otp_request_id=request_id)
        self.log(row["id"], prompt)
        try:
            deadline = time.monotonic() + self.otp_timeout
            while time.monotonic() < deadline:
                event = self.stop_events.get(row["id"])
                if event is not None and event.is_set():
                    raise StopRequested("任务已停止")
                if self.closing.is_set():
                    raise InterruptedError("服务已停止；恢复材料已保留")
                try:
                    code = channel.get(timeout=min(0.25, max(0.001, deadline - time.monotonic())))
                    if code is None:
                        raise InterruptedError("任务已取消")
                    self.store.patch(row["id"], row["run_id"], status="running", otp_email=None, otp_message=None,
                                     otp_kind=None, otp_request_id=None)
                    return code
                except queue.Empty:
                    continue
            raise TimeoutError("等待手机号或短信验证码超时，请重新授权" if kind != "email" else "等待邮箱验证码超时，请重新执行")
        finally:
            with self.lock:
                self.codes.pop(row["id"], None)

    def submit_otp(self, account_id, code):
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
            raise ValueError("请输入 6 位数字验证码")
        with self.lock:
            channel = self.codes.get(account_id)
            if not channel:
                raise ValueError("该任务当前没有等待邮箱验证码")
            row = self.store.get(account_id)
            if row and row.get("stop_requested"):
                raise ValueError("任务正在停止，请等待结束")
            if row and row.get("otp_kind") in {"phone", "sms"}:
                raise ValueError("请使用手机号验证入口提交当前输入")
            try:
                channel.put_nowait(code)
            except queue.Full:
                raise ValueError("验证码已提交，请等待验证结果") from None

    def submit_oauth_phone(self, account_id, kind, value, request_id):
        from protocol.codex_oauth import normalize_phone
        if not isinstance(kind, str) or kind not in {"phone", "sms"}:
            raise ValueError("kind 必须是 phone 或 sms")
        if kind == "phone":
            value = normalize_phone(value)
        elif not isinstance(value, str) or not re.fullmatch(r"[0-9]{6}", value):
            raise ValueError("请输入 6 位数字短信验证码")
        with self.lock:
            row = self.store.get(account_id)
            channel = self.codes.get(account_id)
            if (not row or row.get("stop_requested") or row.get("mode") != "oauth" or row.get("status") != "awaiting_otp"
                    or row.get("otp_kind") != kind or not isinstance(request_id, str) or not request_id
                    or row.get("otp_request_id") != request_id or not channel):
                raise ValueError("手机号验证步骤已变化，请刷新页面后重新输入")
            try:
                channel.put_nowait(value)
            except queue.Full:
                raise ValueError("已提交，请等待验证结果") from None
            self.store.patch(account_id, row["run_id"], otp_request_id=None)

    def cancel_oauth_phone(self, account_id, request_id):
        with self.lock:
            row = self.store.get(account_id)
            channel = self.codes.get(account_id)
            if (not row or row.get("mode") != "oauth" or row.get("status") != "awaiting_otp"
                    or row.get("otp_kind") not in {"phone", "sms"} or not request_id
                    or row.get("otp_request_id") != request_id or not channel):
                raise ValueError("当前没有等待输入的手机号验证任务，请刷新页面")
            try:
                channel.put_nowait(None)
            except queue.Full:
                raise ValueError("已提交，请等待验证结果") from None
            self.store.patch(account_id, row["run_id"], otp_request_id=None)

    def cancel_email(self, account_id):
        with self.lock:
            row = self.store.get(account_id)
            channel = self.codes.get(account_id)
            if not row or row.get("mode") != "email" or not channel:
                raise ValueError("只有等待验证码的邮箱换绑任务可以取消")
            try:
                channel.put_nowait(None)
            except queue.Full:
                raise ValueError("验证码已提交，请等待验证结果") from None

    def run_email(self, row, session):
        account_id, run_id = row["id"], row["run_id"]
        change = dict(row["email_change"])
        uncertain = change.get("stage") in {"verifying", "unknown"}
        completed = False
        try:
            login_email = change["target"] if uncertain else row["email"]
            session._email_otp_callback = lambda: self.wait_otp(row, email=login_email)
            self.log(account_id, "正在核对新邮箱登录" if uncertain else "正在使用密码和当前 2FA 验证账号身份")
            info = login_for_token(session, login_email, reauthenticate=True)
            user_id = (info.get("user") or {}).get("id")
            if not isinstance(user_id, str) or not user_id:
                raise email_change.EmailChangeError("登录未返回有效账号 ID，已停止换绑")
            if uncertain:
                if not change.get("user_id") or user_id != change["user_id"]:
                    raise email_change.EmailChangeError("新邮箱登录的账号 ID 与原账号不符，已停止更新本地邮箱")
            else:
                change["user_id"] = user_id
                self.store.patch(account_id, run_id, email_change=change)

                def before_verify():
                    nonlocal uncertain
                    self.store.patch(account_id, run_id, email_change={**change, "stage": "verifying"})
                    uncertain = True

                def verify_rejected():
                    nonlocal uncertain
                    self.store.patch(account_id, run_id, email_change=change)
                    uncertain = False

                email_change.change_email(session, info, change["target"],
                    wait_code=lambda email, message: self.wait_otp(row, email=email, message=message),
                    before_verify=before_verify, verify_rejected=verify_rejected)
            self.store.finish_email_change(account_id, run_id)
            completed = True
            self.log(account_id, "邮箱换绑已确认，本地邮箱已更新，密码和 2FA 密钥已保留")
            return True
        except StopRequested:
            raise
        except Exception as exc:
            if completed:
                return True
            message = str(exc) if isinstance(exc, email_change.EmailChangeError) else (
                "邮箱换绑已取消" if isinstance(exc, InterruptedError) and not self.closing.is_set()
                else "等待邮箱验证码超时，请重新发起换绑" if isinstance(exc, TimeoutError) and not uncertain
                else f"邮箱换绑未完成（{type(exc).__name__}），请查看任务日志后重试")
            if uncertain:
                message = "换绑结果未确认；" + message + "。请点击「核对换绑」验证新邮箱，确认前保留原邮箱记录"
            self.store.finish_email_failure(account_id, run_id, uncertain=uncertain, message=message)
            self.log(account_id, message)
            return False

    def run_account_check(self, row, session):
        account_id, run_id = row["id"], row["run_id"]
        token = row.get("access_token") or ""
        scheduled = row["mode"] == "token_check"
        source = "scheduled" if scheduled else "manual"

        def validate():
            invalid = None
            for attempt in range(3 if scheduled else 1):
                check_stop_requested()
                try:
                    account_check.validate_token(session, token, row["email"])
                    return
                except StopRequested:
                    raise
                except Exception as exc:
                    if isinstance(exc, account_check.InvalidTokenError):
                        invalid = exc
                    if not scheduled or attempt == 2:
                        if invalid is not None:
                            raise invalid
                        raise
                    self.log(account_id, f"Token 第 {attempt + 1} 次检查失败，准备第 {attempt + 2}/3 次检查")
                    task_sleep(attempt + 1)
                    check_stop_requested()
                    reset = getattr(session, "reset_circuit_breaker", None)
                    if callable(reset):
                        reset()

        def invalidate():
            self.store.patch(account_id, run_id, access_token="", liveness_status="invalid",
                             liveness_checked_at=time.time(), liveness_error="Token 已失效")

        def login():
            self.log(account_id, "正在使用密码和当前 2FA 重新登录获取 Token")
            info = login_for_token(session, row["email"])
            token = info.get("accessToken")
            actual = (info.get("user") or {}).get("email")
            if not isinstance(token, str) or not token.strip() or not isinstance(actual, str) or actual.strip().casefold() != row["email"].casefold():
                raise account_check.AccountCheckError("登录返回的 Token 或账号身份无效")
            changes = {"access_token": token, "liveness_status": "unknown", "liveness_error": ""}
            name = (info.get("user") or {}).get("name")
            if isinstance(name, str) and name.strip():
                changes["display_name"] = name.strip()
            self.store.patch(account_id, run_id, **changes)
            self.log(account_id, "新 Token 已保存，正在验证有效性")
            return token

        refreshed = validated = recovery_attempted = False
        try:
            if scheduled and not token:
                raise account_check.AccountCheckError("没有已保存的 ChatGPT Token，请先手动查活")
            if scheduled:
                self.store.patch(account_id, run_id, liveness_status="unknown", liveness_error="")
            if not token:
                token, refreshed = login(), True
            while True:
                try:
                    validated = False
                    self.log(account_id, "正在验证 Token 有效性")
                    validate()
                    validated = True
                    self.store.patch(account_id, run_id, liveness_status="valid",
                                     liveness_checked_at=time.time(), liveness_error="", liveness_check_source=source)
                    if row["mode"] == "subscription":
                        subscription = account_check.query_subscription(session, token)
                        previous = {item["account_id"]: item.get("codex_usage")
                                    for item in (row.get("subscription") or {}).get("accounts", [])}
                        usage_by_workspace = {}
                        self.log(account_id, "正在查询 Codex 剩余额度及刷新时间")
                        for item in subscription["accounts"]:
                            check_stop_requested()
                            workspace = item["account_id"]
                            if workspace not in usage_by_workspace:
                                try:
                                    usage = account_check.query_codex_usage(session, token, workspace)
                                except StopRequested:
                                    raise
                                except Exception as exc:
                                    message = str(exc) if isinstance(exc, account_check.AccountCheckError) else "Codex 额度查询失败，请检查网络或稍后重试"
                                    usage = {**(previous.get(workspace) or {}), "status": "failed",
                                             "error": message, "attempted_at": time.time()}
                                    self.log(account_id, "Codex 额度未确认：" + message)
                                usage_by_workspace[workspace] = usage
                            item["codex_usage"] = usage_by_workspace[workspace]
                        check_stop_requested()
                        subscription["checked_at"] = time.time()
                        self.store.patch(account_id, run_id, subscription=subscription,
                                         subscription_status="success", subscription_error="")
                        self.log(account_id, "当前订阅查询完成，结果已保存")
                    break
                except account_check.InvalidTokenError:
                    validated = False
                    if scheduled:
                        if refreshed:
                            raise account_check.AccountCheckError("自动查活获得的新 Token 仍未通过验证") from None
                        recovery_attempted = True
                        self.log(account_id, "Token 重试后确认失效，开始自动查活")
                        if not row.get("password"):
                            raise account_check.AccountCheckError("缺少 ChatGPT 密码，无法自动查活") from None
                        reset = getattr(session, "reset_circuit_breaker", None)
                        if callable(reset):
                            reset()
                    else:
                        invalidate()
                    if refreshed:
                        raise account_check.AccountCheckError("重新登录后的 Token 验证失败，请检查账号后重试") from None
                    token, refreshed = login(), True
            self.store.patch(account_id, run_id, status="success", error="")
            self.log(account_id, "查活完成，Token 有效" + ("，已重新登录保存" if refreshed else "，继续使用已保存的 Token"))
            return True
        except StopRequested:
            raise
        except Exception as exc:
            # Transport exceptions may contain a request, token or remote body.
            message = str(exc) if isinstance(exc, account_check.AccountCheckError) else f"查询未完成（{type(exc).__name__}），请检查网络、代理或登录凭证后重试"
            if recovery_attempted:
                message = "Token 失效，自动查活失败：" + message
            changes = {"status": "failed", "error": message, "liveness_check_source":source}
            current = self.store.get(account_id)
            if recovery_attempted:
                changes.update(liveness_status="invalid", liveness_error=message, liveness_checked_at=time.time())
            elif not validated and (scheduled or current.get("liveness_status") != "invalid"):
                changes.update(liveness_status="unknown", liveness_error=message,
                               liveness_checked_at=time.time())
            if row["mode"] == "subscription":
                changes.update(subscription_status="failed", subscription_error=message)
            self.store.patch(account_id, run_id, **changes)
            self.log(account_id, message)
            return False

    def run(self, row, proxy=None):
        account_id, run_id = row["id"], row["run_id"]
        session = None
        _THREAD_CTX.twofa_task = (self, account_id)
        stop_event = self.stop_events.get(account_id) or threading.Event()
        _THREAD_CTX.stop_event = StopSignal(self.closing, stop_event)
        try:
            check_stop_requested()
            self.store.patch(account_id, run_id, status="running")
            action = ("定时检查 Token" if row["mode"] == "token_check" else "查活" if row["mode"] == "liveness" else "查套餐" if row["mode"] == "subscription" else "OAuth 协议授权" if row["mode"] == "oauth" else "换绑邮箱" if row["mode"] == "email" else "退出全部设备" if row["mode"] == "logout"
                      else ("修改" if row["mode"] == "reset" else "开启 / 恢复") + " 2FA")
            self.log(account_id, "开始" + action, clear=True)
            session = BrowserSession(proxy=proxy if proxy is not None else row.get("proxy") or None,
                                     fingerprint_seed=f"account:{row['email']}")
            session._registration_password = row.get("password") or ""
            session._registration_totp_secret = row.get("totp_secret") or None
            session._pending_totp_enrollment = row.get("pending") or None
            session._twofa_reset = row["mode"] == "reset"
            session._email_otp_callback = lambda: self.wait_otp(row)
            check_stop_requested()
            if row["mode"] == "oauth":
                return self.oauth.run(row, session)
            if row["mode"] == "email":
                return self.run_email(row, session)
            if row["mode"] in {"liveness", "subscription", "token_check"}:
                return self.run_account_check(row, session)

            def checkpoint(*, totp_secret=None, pending=None):
                info = vars(session).get("_latest_authenticated_session") or {}
                actual = (info.get("user") or {}).get("email")
                if actual and actual.casefold() != row["email"].casefold():
                    raise RuntimeError("重认证邮箱与当前账号不匹配，已停止")
                changes = {"pending": pending}
                if totp_secret is not None:
                    changes["totp_secret"] = totp_secret
                    if totp_secret:
                        changes["twofa_completed"] = True
                name = (info.get("user") or {}).get("name")
                if isinstance(name, str) and name.strip():
                    changes["display_name"] = name.strip()
                self.store.patch(account_id, run_id, **changes)

            session._registration_credential_checkpoint = checkpoint
            self.log(account_id, "正在使用密码和当前 2FA 密钥执行查活登录")
            info = login_for_token(session, row["email"])
            session._latest_authenticated_session = info
            checkpoint(pending=vars(session).get("_pending_totp_enrollment"))
            check_stop_requested()
            if row["mode"] != "logout":
                secret = twofa.update_authenticated_totp(session, info["accessToken"], reset=row["mode"] == "reset")
                # Commit the confirmed secret before revoking the current session.
                self.store.patch(account_id, run_id, totp_secret=secret, pending=None, error="", twofa_completed=True)
                self.log(account_id, "2FA 已完成，新密钥已保存")
            check_stop_requested()
            if row["mode"] == "logout" or row.get("logout_after_setup"):
                self.store.patch(account_id, run_id, logout_status="running", logout_error="")
                self.log(account_id, "开始退出全部设备（包括当前登录会话）")
                try:
                    logout_all_devices(session, info["accessToken"])
                except StopRequested:
                    raise
                except Exception as exc:
                    unknown = isinstance(exc, (TimeoutError, ConnectionError)) or any(
                        word in type(exc).__name__.lower() for word in ("timeout", "connection"))
                    if isinstance(exc, LogoutAllError) and exc.response.status_code == 200 and exc.response_format in {"html", "non-json"}:
                        unknown = True
                    result = "unknown" if unknown else "failed"
                    # Do not echo remote bodies or credentials into account status.
                    message = ("退出请求结果未确认" if unknown else "退出全部设备失败") + f"（{type(exc).__name__}）"
                    status = getattr(getattr(exc, "response", None), "status_code", None)
                    if status:
                        message += f"，HTTP {status}"
                    if isinstance(exc, LogoutAllError):
                        message = ("退出请求结果未确认" if unknown else "退出全部设备失败") + "：" + str(exc)
                    self.store.patch(account_id, run_id, status="success", logout_status=result, logout_error=message, error="")
                    self.log(account_id, message + "；2FA 密钥已保存，可单独重试退出设备")
                    return True
                self.store.patch(account_id, run_id, logout_status="success", logout_error="",
                                 liveness_status="unknown", liveness_checked_at=None, liveness_error="",
                                 logout_after_setup=False, access_token="", logout_completed_at=time.time(),
                                 oauth=None, oauth_status="idle", oauth_error="")
                self.log(account_id, "服务端已确认退出全部设备请求，已清除本地旧 Token")
            self.store.patch(account_id, run_id, status="success", error="")
            return True
        except Exception as exc:
            if stop_event.is_set():
                return False
            # Exceptions may echo HTTP bodies. Keep persisted user-facing errors bounded.
            message = str(exc)[:500]
            for secret in (row.get("password"), row.get("access_token"), row.get("totp_secret"), row.get("proxy")):
                if secret:
                    message = message.replace(secret, "[隐藏]")
            message = re.sub(r"((?:https?|socks5h?|socks4a?)://)[^\s/]+@", r"\1***:***@", message)
            if row["mode"] in {"liveness", "subscription", "token_check"}:
                message = f"查询任务启动失败（{type(exc).__name__}），请检查代理后重试"
                changes = dict(status="failed", error=message, liveness_status="unknown", liveness_error=message)
                if row["mode"] == "token_check":
                    changes.update(liveness_checked_at=time.time(), liveness_check_source="scheduled")
                if row["mode"] == "subscription":
                    changes.update(subscription_status="failed", subscription_error=message)
                self.store.patch(account_id, run_id, **changes)
            elif row["mode"] == "email":
                self.store.finish_email_failure(account_id, run_id,
                    uncertain=(row.get("email_change") or {}).get("stage") in {"verifying", "unknown"},
                    message=f"邮箱换绑任务启动失败（{type(exc).__name__}）")
            elif row["mode"] == "oauth":
                self.store.patch(account_id, run_id, status="failed", oauth_status="failed",
                                 oauth_error=f"OAuth 协议任务启动失败（{type(exc).__name__}），请检查代理后重试")
            elif row["mode"] == "logout":
                self.store.patch(account_id, run_id, status="success", error="", logout_status="failed",
                                 logout_error=f"退出设备未完成：{type(exc).__name__}: {message}")
            else:
                self.store.patch(account_id, run_id, status="failed", error=f"{type(exc).__name__}: {message}")
            self.log(account_id, f"任务失败：{type(exc).__name__}；已保存的恢复材料保留")
            return False
        finally:
            if session is not None:
                try:
                    close_browser_session(session)
                except Exception:
                    pass
            if stop_event.is_set():
                self._finish_stopped(row)
            _THREAD_CTX.twofa_task = None
            _THREAD_CTX.stop_event = None

    def settings(self):
        with self.lock:
            return {"workers": self.workers, "outstanding": len(self.jobs), "queue_limit": self.queue_limit}

    def close(self):
        self.closing.set()
        self.token_monitor.close()
        self.executor.shutdown(wait=True)
        logging.getLogger("protocol").removeHandler(self.handler)
