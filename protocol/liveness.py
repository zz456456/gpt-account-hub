"""Password/TOTP login extracted from the original account liveness protocol.

Uses the same live BrowserSession for the subsequent 2FA mutation.
"""
import logging
from protocol.session import BrowserSession
from protocol.chatgpt_auth import get_providers, probe_auth_session, get_csrf_token, signin_openai
from protocol.openai_auth import follow_authorize, send_email_otp, validate_email_otp, detect_account_unusable_text, AccountUnusableError
from protocol.twofa import follow_oauth_callback, fetch_session, _complete_twofa_mfa
from protocol.login_steps import _password_verify
from protocol.auth_steps import normalize_auth_url, step_info, needs_email_otp, landing_step
from protocol.task_control import sleep, check_stop_requested
logger = logging.getLogger(__name__)


def login_for_token(session, email, *, reauthenticate=False):
    """Original liveness Web login: preflight → authorize → password/TOTP → session."""
    password = vars(session).get("_registration_password")
    if not password:
        raise ValueError("缺少 ChatGPT 密码，无法执行查活登录")
    logger.info("[查活] 登录页 → Providers/Session/CSRF/Session → Signin → Authorize → 密码/TOTP → Session/AT")
    for attempt in range(1, 5):
        check_stop_requested()
        try:
            _warm_login_fingerprint_context(session)
            csrf = get_csrf_token(session)
            probe_auth_session(session)
            authorize_url = (signin_openai(session, csrf, email, reauthenticate=True)
                             if reauthenticate else signin_openai(session, csrf, email))
            break
        except Exception as exc:
            if attempt == 4 or not _is_retryable_network_error(exc):
                raise
            _clear_optional_bootstrap_circuit(session)
            logger.warning("[查活] 预检临时失败，保留当前会话重试（%s/4）", attempt)
            sleep(2)
    landing = follow_authorize(session, authorize_url)
    dead_code = detect_account_unusable_text(landing)
    if dead_code:
        raise AccountUnusableError(f"账号不可用（{dead_code}）", error_code=dead_code)
    result = _password_verify(session, password)
    if not isinstance(result, dict) or result.get("error") or result.get("success") is False:
        raise RuntimeError("查活密码登录失败，请检查账号密码")
    page, continue_url = step_info(result)
    referer = "https://auth.openai.com/log-in/password"
    if page in {"mfa_challenge", "mfa-challenge"} or landing_step(continue_url) == "mfa_challenge":
        referer = continue_url or "https://auth.openai.com/mfa-challenge"
        continue_url = _complete_twofa_mfa(session, continue_url, result)
    elif needs_email_otp(result) or page in {"email_verification", "email_otp_send"}:
        # Preserve the original liveness fallback only if the server asks for it.
        send_email_otp(session)
        callback = vars(session).get("_email_otp_callback")
        if not callable(callback):
            raise RuntimeError("登录需要额外邮箱验证")
        result = validate_email_otp(session, callback(), sentinel_header=None, so_header=None)
        page, continue_url = step_info(result)
        continue_url = _complete_twofa_mfa(session, continue_url, result)
        referer = "https://auth.openai.com/email-verification"
    if not continue_url or landing_step(continue_url) in {"login", "login_password", "new", "about_you", "add_phone"}:
        raise RuntimeError("查活登录未完成，未返回有效的回调地址")
    info = _follow_continue_and_fetch(session, normalize_auth_url(continue_url), referer=referer)
    if not info.get("accessToken"):
        raise RuntimeError("查活登录后未获取到 accessToken")
    actual = (info.get("user") or {}).get("email")
    if not isinstance(actual, str) or actual.strip().casefold() != email.strip().casefold():
        raise RuntimeError("查活登录返回的账号邮箱不匹配，已停止")
    logger.info("[查活] 登录成功，已获取新 Token")
    return info


_RETRYABLE_NETWORK_HINTS = (
    "403", "429", "502", "503", "504",
    "proxy", "socks", "timeout", "timed out",
    "connection", "closed", "reset",
)


def _warm_login_fingerprint_context(session: BrowserSession) -> None:
    """复现 plus 纯协议注册成功样本的登录页初始化顺序。"""
    from protocol.chatgpt_bootstrap import anonymous_bootstrap

    logger.info(
        "[查活] 登录链预热：/auth/login 顶层导航 → anonymous bootstrap → "
        "providers → session → CSRF → session"
    )
    nav = session.get(
        "https://chatgpt.com/auth/login",
        headers=session.get_chatgpt_navigate_headers(
            # 地址栏级顶层导航：无 Referer，Sec-Fetch-Site=none。
            referer="", user_initiated=True,
        ),
        allow_redirects=True,
        # 代理端口可连接不代表其上游 TLS 可用，避免坏节点长期占住 worker。
        timeout=12,
    )
    nav.raise_for_status()
    observe = getattr(session, "observe_chatgpt_document", None)
    if callable(observe):
        observe(nav)
    anonymous_bootstrap(session, strict=False)
    # best-effort bootstrap 的非关键接口不能阻断正式认证链。
    _clear_optional_bootstrap_circuit(session)
    get_providers(session)
    probe_auth_session(session)

def _is_retryable_network_error(exc: BaseException) -> bool:
    if isinstance(exc, AccountUnusableError):
        return False
    text = str(exc or "").lower()
    return any(h in text for h in _RETRYABLE_NETWORK_HINTS)


def _follow_continue_and_fetch(session: BrowserSession, continue_url: str, *, referer: str) -> dict:
    """完成 callback/session，并对 403 保留同会话 Cookie 做阶段内重试。

    callback 与 session 分开重试：callback 一旦成功就不重复消费 OAuth code；
    只有 callback 本身失败时才重放 continue_url。重试耗尽后抛给上层，由
    live_check_service 按既有策略换成独立直连会话完整兜底。
    """
    max_attempts = 3
    for attempt in range(1, max_attempts + 1):
        try:
            follow_oauth_callback(session, continue_url, referer=referer)
            break
        except Exception as exc:
            if attempt >= max_attempts or not _is_retryable_network_error(exc):
                raise
            _clear_optional_bootstrap_circuit(session)
            delay = float(2 ** (attempt - 1))
            logger.warning(
                "[查活] OAuth callback 临时失败（%s/%s），保留当前 "
                "session/deviceId/CF Cookie，%.1fs 后重试：%s",
                attempt, max_attempts, delay, str(exc)[:200],
            )
            sleep(delay)

    for attempt in range(1, max_attempts + 1):
        try:
            return fetch_session(session)
        except Exception as exc:
            if attempt >= max_attempts or not _is_retryable_network_error(exc):
                raise
            _clear_optional_bootstrap_circuit(session)
            delay = float(2 ** (attempt - 1))
            logger.warning(
                "[查活] Session/AT 拉取临时失败（%s/%s），保留当前 "
                "session/deviceId/CF Cookie，%.1fs 后重试：%s",
                attempt, max_attempts, delay, str(exc)[:200],
            )
            sleep(delay)
    raise RuntimeError("查活 Session/AT 拉取重试耗尽")


def _clear_optional_bootstrap_circuit(session: BrowserSession) -> None:
    """清理可选登录态预热造成的本地熔断，不影响后续正式认证请求。

    authenticated_bootstrap 是 best-effort 预热，其中个别旧接口返回 403 不等于
    reauth 链不可用；BrowserSession 的通用熔断器若保留该状态，会直接拦截后续
    `/api/auth/csrf`，导致稳定的 2FA 链也无法开始。
    """
    reset = getattr(session, "reset_circuit_breaker", None)
    if callable(reset):
        reset()
        return
    if getattr(session, "blocked_until", 0.0):
        session.blocked_until = 0.0
        session.blocked_reason = ""
