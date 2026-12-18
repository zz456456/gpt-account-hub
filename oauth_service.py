"""Protocol-only OAuth tasks share the queue, credentials and proxy session."""
from protocol import codex_oauth
from protocol.task_control import StopRequested


class OAuthService:
    def __init__(self, jobs):
        self.jobs = jobs
        self.store = jobs.store

    def start(self, account_id, proxy=None):
        return self.jobs.enqueue(account_id, "oauth", proxy)

    def run(self, row, session):
        account_id, run_id = row["id"], row["run_id"]
        try:
            session._oauth_phone_callback = lambda kind, message: self.jobs.wait_otp(row, kind=kind, message=message)
            self.store.patch(account_id, run_id, oauth_status="running", oauth_error="")
            tokens = codex_oauth.authorize_protocol(session, row["email"])
            self.store.patch(account_id, run_id, oauth=tokens, oauth_status="authorized",
                             oauth_error="", status="success", error="")
            self.jobs.log(account_id, "OAuth 协议授权成功，凭证已保存，可选择 Sub2API 或 CPA 格式导出")
            return True
        except StopRequested:
            raise
        except Exception as exc:
            if isinstance(exc, InterruptedError):
                message = "OAuth 授权已取消"
            elif isinstance(exc, TimeoutError):
                message = "等待手机号或验证码超时，请重新授权"
            elif isinstance(exc, codex_oauth.OAuthError):
                message = str(exc)
            else:
                message = f"OAuth 协议授权未完成（{type(exc).__name__}），请检查代理或任务日志后重试"
            self.store.patch(account_id, run_id, status="failed", oauth_status="failed", oauth_error=message)
            self.jobs.log(account_id, message)
            return False
        finally:
            self.store.patch(account_id, run_id, otp_kind=None, otp_request_id=None, otp_email=None, otp_message=None)
