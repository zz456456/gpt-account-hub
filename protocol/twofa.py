"""TOTP rotation with the fresh access token from the current password/TOTP login."""
import json
import logging
import pyotp
from protocol.session import BrowserSession
logger = logging.getLogger(__name__)


def update_authenticated_totp(session, access_token, *, reset=True):
    """Reuse the authenticated session directly, without another login."""
    if not access_token:
        raise ValueError("查活登录未提供有效 Token")
    if reset and not vars(session).get("_pending_totp_enrollment"):
        _disable_totp(session, access_token)
    secret = _try_inline_totp(session, access_token)
    if not secret:
        raise RuntimeError("当前查活登录态无权设置 2FA，请重新执行登录")
    return secret


def _checkpoint_totp(session, *, secret=None, pending=None) -> None:
    callback = getattr(session, "_registration_credential_checkpoint", None)
    # MagicMock/旧会话没有显式安装的回调，不应意外执行动态属性。
    if "_registration_credential_checkpoint" in vars(session) and callable(callback):
        callback(totp_secret=secret, pending=pending)


def _clear_twofa_session_circuit(
    session: BrowserSession, *, source: str = "可选预热"
) -> None:
    """清理 2FA 可恢复步骤产生的熔断状态。

    登录态 bootstrap 会访问若干非关键前端接口；其中任意一个接口的 403 都会
    触发 BrowserSession 的通用熔断器。预热本身允许失败，因此不能让该熔断继续
    拦截后面的正式重认证请求（尤其是 ``/api/auth/csrf``）。
    """
    blocked_reason = str(getattr(session, "blocked_reason", "") or "")
    reset = getattr(session, "reset_circuit_breaker", None)
    if callable(reset):
        reset()
    elif getattr(session, "blocked_until", 0.0):
        # 兼容测试桩或旧版 BrowserSession。
        session.blocked_until = 0.0
        session.blocked_reason = ""
    if blocked_reason:
        logger.info("[2FA] 已清理%s产生的熔断状态：%s", source, blocked_reason)


def follow_oauth_callback(session: BrowserSession, continue_url: str, referer: str = "https://auth.openai.com/about-you") -> str:
    """
    步骤12.5: 跟随 create_account 返回的 continue_url，完成 OAuth 回调。

    create_account 成功后返回的 continue_url 一般指向
        https://auth.openai.com/authorize/continue?...
    它会再 302 到
        https://chatgpt.com/api/auth/callback/openai?code=...&state=...
    回调请求会让 chatgpt.com 设置 `__Secure-next-auth.session-token` cookie，
    之后 /api/auth/session 才能返回 accessToken。

    Returns:
        重定向链最终落点 URL（一般是 chatgpt.com 站内地址）
    """
    if not continue_url:
        raise ValueError("continue_url 为空，无法完成 OAuth 回调")

    # continue_url 通常是 auth.openai.com/authorize/continue；
    # OTP 后 external_url 分支也可能直接给 chatgpt.com 回调地址。
    # 按目标域名选择导航头，避免 auth step 正确但请求头语义不一致。
    if str(continue_url).startswith("https://chatgpt.com"):
        headers = session.get_chatgpt_navigate_headers(referer=referer)
    else:
        headers = session.get_auth_navigate_headers(referer=referer)

    logger.info(f"[OAuth回调] 跟随 continue_url 完成 OAuth 回调...")
    resp = session.get(continue_url, headers=headers, allow_redirects=True)
    # 必须在本阶段暴露 callback 的 403/429；否则 BrowserSession 虽已熔断，
    # 错误却会延迟到 fetch_session，查活无法针对 callback 原请求重试。
    resp.raise_for_status()
    observe = getattr(session, "observe_chatgpt_document", None)
    if callable(observe):
        observe(resp)
    log_cookies = getattr(session, "log_cookie_names", None)
    if callable(log_cookies):
        log_cookies("oauth_callback_complete")
    logger.info(f"[OAuth回调] 完成, 最终落点: {resp.url}")
    return resp.url


def fetch_session(session: BrowserSession) -> dict:
    """
    GET https://chatgpt.com/api/auth/session
    注册成功后立刻调用，拿到 accessToken / user / account / expires。

    Returns:
        完整 session JSON，包含字段:
            - accessToken: str (Bearer token, 用于 backend-api 调用)
            - user: {id, name, email, idp, iat, mfa}
            - account: {id, planType, structure, ...}
            - expires: ISO 时间字符串
    """
    url = "https://chatgpt.com/api/auth/session"
    headers = session.get_nextauth_headers(referer="https://chatgpt.com/")

    logger.info("[Session] 拉取 ChatGPT session 信息...")
    resp = session.get(url, headers=headers)
    resp.raise_for_status()
    if resp.status_code != 200:
        raise RuntimeError(f"session 返回非预期状态: {resp.status_code}")
    data = resp.json()

    if not isinstance(data, dict):
        raise RuntimeError("session 返回非对象 JSON")
    token = data.get("accessToken") or data.get("access_token")
    if token and not isinstance(token, str):
        raise RuntimeError("session 返回无效 accessToken 类型")
    if data.get("error") or data.get("success") is False:
        raise RuntimeError("session 返回业务失败")
    if token:
        data["accessToken"] = token

    if not data.get("accessToken"):
        logger.error(f"[Session] 响应中没有 accessToken: {data}")
        raise RuntimeError("未拿到 accessToken，登录态可能未建立")

    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    account = data.get("account") if isinstance(data.get("account"), dict) else {}
    data["user"], data["account"] = user, account
    logger.info(
        f"[Session] 成功，user_id={user.get('id')}, email={user.get('email')}, "
        f"plan={account.get('planType')}, mfa={user.get('mfa')}"
    )
    return data


def _complete_twofa_mfa(session: BrowserSession, continue_url: str, result: dict | None = None) -> str:
    """修改 2FA 重认证时，使用旧密钥或匹配因子的待确认密钥完成 MFA。"""
    from protocol.auth_steps import landing_step, normalize_auth_url, step_info
    from protocol.login_steps import _extract_factor_id, _mfa_issue_challenge, _mfa_verify
    url = normalize_auth_url(continue_url)
    page, _ = step_info(result or {})
    if landing_step(url) != "mfa_challenge" and page not in {"mfa_challenge", "mfa-challenge"}:
        return url
    factor_id = _extract_factor_id(result or {"continue_url": url}, url)
    secret = vars(session).get("_registration_totp_secret")
    pending = vars(session).get("_pending_totp_enrollment")
    if not secret and isinstance(pending, dict) and pending.get("factor_id") == factor_id:
        secret = pending.get("secret")
    if not factor_id or not secret:
        raise RuntimeError("重认证需要当前 TOTP，但缺少对应密钥或 factor_id，停止修改 2FA")
    logger.info("[2FA] 重认证要求 TOTP，正在验证当前密钥")
    issued = _mfa_issue_challenge(session, factor_id)
    if not isinstance(issued, dict) or issued.get("error") or issued.get("success") is False:
        raise RuntimeError("重认证 TOTP challenge 未成功，停止修改 2FA")
    verified = _mfa_verify(session, factor_id, pyotp.TOTP(secret).now())
    if not isinstance(verified, dict) or verified.get("error") or verified.get("success") is False:
        raise RuntimeError("重认证 TOTP 验证未成功，停止修改 2FA")
    _, next_url = step_info(verified)
    if not next_url or landing_step(next_url) == "mfa_challenge":
        raise RuntimeError("重认证 TOTP 验证未返回后续地址，停止修改 2FA")
    return normalize_auth_url(next_url)


def _enroll_totp(session: BrowserSession, access_token: str) -> tuple[str, str]:
    """
    步骤6: 注册 TOTP，返回 (secret, session_id)
    """
    url = "https://chatgpt.com/backend-api/accounts/mfa/enroll"
    headers = session.get_chatgpt_headers(referer="https://chatgpt.com/")
    headers["authorization"] = f"Bearer {access_token}"
    headers["oai-device-id"] = session.device_id
    headers["oai-language"] = session.navigator_language()

    body = json.dumps({"factor_type": "totp"})

    logger.info("[2FA] 注册 TOTP...")
    resp = session.post(url, headers=headers, data=body)
    if resp.status_code != 200:
        logger.error(f"[2FA] enroll 失败 {resp.status_code}: {resp.text}")
        resp.raise_for_status()
    from protocol.openai_auth import parse_auth_step_response
    data = parse_auth_step_response(resp, "mfa/enroll")
    secret = data.get("secret")
    session_id = data.get("session_id")
    if not isinstance(secret, str) or not secret or not isinstance(session_id, str) or not session_id:
        raise RuntimeError(f"enroll 响应字段缺失: {data}")
    factor = data.get("factor")
    session._totp_enrollment_factor_id = factor.get("id", "") if isinstance(factor, dict) else ""
    session._pending_totp_enrollment = {
        "secret": secret, "session_id": session_id,
        "factor_id": session._totp_enrollment_factor_id,
    }
    # secret 仅在 enroll 返回一次；必须先落库再发激活请求。
    _checkpoint_totp(session, pending=session._pending_totp_enrollment)
    logger.info(f"[2FA] TOTP secret 已获取: {secret[:4]}...{secret[-4:]}")
    return secret, session_id


def _activate_totp(
    session: BrowserSession,
    access_token: str,
    secret: str,
    session_id: str,
) -> bool:
    """
    步骤7: 用 secret 生成 6 位 TOTP 码，激活 2FA。
    """
    url = "https://chatgpt.com/backend-api/accounts/mfa/user/activate_enrollment"
    headers = session.get_chatgpt_headers(referer="https://chatgpt.com/")
    headers["authorization"] = f"Bearer {access_token}"
    headers["oai-device-id"] = session.device_id
    headers["oai-language"] = session.navigator_language()

    totp_code = pyotp.TOTP(secret).now()
    body = json.dumps({
        "code": totp_code,
        "factor_type": "totp",
        "session_id": session_id,
    })

    logger.info("[2FA] 激活 TOTP enrollment（验证码已隐藏）")
    resp = session.post(url, headers=headers, data=body)
    if resp.status_code != 200:
        logger.error(f"[2FA] activate 失败 {resp.status_code}: {resp.text}")
        resp.raise_for_status()
    from protocol.openai_auth import parse_auth_step_response
    data = parse_auth_step_response(resp, "mfa/activate_enrollment")
    if not data.get("success"):
        raise RuntimeError(f"激活返回 success=false: {data}")
    session._pending_totp_enrollment = None
    session._registration_totp_secret = secret
    _checkpoint_totp(session, secret=secret)
    # 与目标成功链一致：激活确认并保存后补一次只读复核，失败不丢失 secret。
    from protocol.task_control import StopRequested
    try:
        info = _read_totp_info(session, access_token)
        if not info.get("mfa_enabled"):
            logger.warning("[2FA] 激活接口已确认成功，但 mfa_info 尚未显示启用")
    except StopRequested:
        raise
    except Exception:
        logger.warning("[2FA] 激活已确认并保存，mfa_info 可选复核失败")
    return True


def _read_totp_info(session: BrowserSession, access_token: str) -> dict:
    from protocol.openai_auth import parse_auth_step_response
    headers = session.get_chatgpt_headers(referer="https://chatgpt.com/")
    headers["authorization"] = f"Bearer {access_token}"
    response = session.get("https://chatgpt.com/backend-api/accounts/mfa_info", headers=headers)
    return parse_auth_step_response(response, "mfa_info")


def _totp_factor(info: dict, factor_id: str | None = None) -> dict:
    """兼容 TOTP 对象和数组；恢复绑定时按本次 factor_id 查找。"""
    factors = info.get("factors")
    factor = factors.get("totp") if isinstance(factors, dict) else None
    candidates = [factor] if isinstance(factor, dict) else factor if isinstance(factor, list) else []
    candidates = [item for item in candidates if isinstance(item, dict)
                  and isinstance(item.get("id"), str) and item["id"].strip()
                  and not item.get("is_recovery")]
    selected_id = factor_id or info.get("native_default_factor_id")
    if selected_id:
        match = next((item for item in candidates if item["id"] == selected_id), None)
        if match is not None:
            return match
        if factor_id:
            return {}
    return candidates[0] if len(candidates) == 1 else {}


def _totp_is_disabled(info: dict) -> bool:
    """关闭必须由明确的服务端状态确认，不能把缺字段当作关闭。"""
    flags = [info[key] for key in ("mfa_enabled", "mfa_enabled_v2") if key in info]
    factors = info.get("factors")
    if not flags or any(type(flag) is not bool for flag in flags) or not isinstance(factors, dict):
        raise RuntimeError("服务端 2FA 状态无效，无法确认是否关闭")
    return not any(flags) and not factors.get("totp")


def _disable_totp(session: BrowserSession, access_token: str) -> None:
    """关闭当前 TOTP；响应丢失时只读复核，不重复关闭。"""
    from protocol.openai_auth import parse_auth_step_response
    from protocol.task_control import StopRequested
    info = _read_totp_info(session, access_token)
    if not _totp_is_disabled(info):
        factor_id = _totp_factor(info).get("id")
        if not isinstance(factor_id, str) or not factor_id:
            raise RuntimeError("没有可关闭的 TOTP factor，停止修改 2FA")
        headers = session.get_chatgpt_headers(referer="https://chatgpt.com/")
        headers.update({"authorization": f"Bearer {access_token}",
                        "oai-device-id": session.device_id,
                        "oai-language": session.navigator_language()})
        logger.info("[2FA] 正在关闭旧 TOTP")
        disable_confirmed = False
        try:
            response = session.post(
                "https://chatgpt.com/backend-api/accounts/mfa/user/disable_in_house",
                headers=headers, data=json.dumps({"factor_id": factor_id}),
            )
            if response.status_code != 204:
                parse_auth_step_response(response, "mfa/disable_in_house")
            else:
                disable_confirmed = True
        except StopRequested:
            raise
        except Exception:
            logger.warning("[2FA] 关闭请求未确认，仅复核服务端状态，不重复关闭")
            _clear_twofa_session_circuit(session, source="关闭 TOTP 结果只读确认")
        try:
            disabled = _totp_is_disabled(_read_totp_info(session, access_token))
        except StopRequested:
            if disable_confirmed:
                # HTTP 204 already confirmed the mutation; do not leave the
                # invalid old key marked as active when the follow-up is stopped.
                _checkpoint_totp(session, secret="")
            raise
        if not disabled:
            raise RuntimeError("旧 2FA 尚未确认关闭，停止修改；可查看日志后重试")
    session._pending_totp_enrollment = None
    session._registration_totp_secret = None
    # 空字符串明确表示旧密钥已经失效；必须落库后才能申请新密钥。
    _checkpoint_totp(session, secret="")
    logger.info("[2FA] 已确认旧 2FA 关闭，立即开启新 2FA")


def _try_inline_totp(session: BrowserSession, access_token: str) -> str | None:
    """复用刚完成认证的注册会话；只有 enroll 前的认证不足可回落重认证。"""
    from protocol.task_control import StopRequested
    from protocol.openai_auth import _check_stop_requested
    _check_stop_requested()
    pending = getattr(session, "_pending_totp_enrollment", None)
    pending = pending if isinstance(pending, dict) and pending else None
    if pending and any(not isinstance(pending.get(key), str) or not pending[key] for key in ("secret", "session_id")):
        raise RuntimeError("待恢复的 TOTP enrollment 信息无效，停止自动重绑")
    try:
        info = _read_totp_info(session, access_token)
        factors = info.get("factors")
        if (info.get("mfa_enabled") or info.get("mfa_enabled_v2")) and isinstance(factors, dict) and factors.get("totp"):
            if (pending and pending.get("factor_id") and pending.get("secret")
                    and _totp_factor(info, pending["factor_id"]).get("id") == pending["factor_id"]):
                secret = pending["secret"]
                session._pending_totp_enrollment = None
                session._registration_totp_secret = secret
                _checkpoint_totp(session, secret=secret)
                return secret
            # 已开启时 secret 不可再次读取，更不能新 enroll 覆盖未知 secret。
            raise RuntimeError("账号已启用 TOTP，未取得已保存 secret，不重复 enroll")
        if pending:
            secret, enrollment_id = pending.get("secret"), pending.get("session_id")
            if not isinstance(secret, str) or not secret or not isinstance(enrollment_id, str) or not enrollment_id:
                raise RuntimeError("待恢复的 TOTP enrollment 信息无效，停止自动重绑")
            session._totp_enrollment_factor_id = pending.get("factor_id") or ""
        else:
            secret, enrollment_id = _enroll_totp(session, access_token)
    except StopRequested:
        raise
    except Exception as exc:
        response = getattr(exc, "response", None)
        if getattr(response, "status_code", None) == 401:
            logger.info("[2FA] 注册 session 认证不足，回落邮箱重认证")
            return None
        raise
    # enroll 后无论激活结果如何都不能重新 enroll：新 secret 只返回一次。
    _check_stop_requested()
    try:
        _activate_totp(session, access_token, secret, enrollment_id)
    except StopRequested:
        raise
    except Exception:
        # 激活响应丢失时，只能用本次 factor_id 精确确认，不能凭已有 MFA 判成功。
        factor_id = getattr(session, "_totp_enrollment_factor_id", "")
        if not isinstance(factor_id, str) or not factor_id:
            raise
        _clear_twofa_session_circuit(session, source="TOTP 激活结果只读确认")
        try:
            info = _read_totp_info(session, access_token)
        except StopRequested:
            raise
        except Exception:
            raise RuntimeError("TOTP 激活未确认，停止自动重绑") from None
        if not ((info.get("mfa_enabled") or info.get("mfa_enabled_v2"))
                and _totp_factor(info, factor_id).get("id") == factor_id):
            raise RuntimeError("TOTP 激活未确认，服务端 factor_id 不匹配") from None
        logger.info("[2FA] 激活响应异常，已按本次 factor_id 确认启用")
    logger.info("[2FA] 已使用注册 session 完成 TOTP，无需再次收取邮箱 OTP")
    session._pending_totp_enrollment = None
    session._registration_totp_secret = secret
    _checkpoint_totp(session, secret=secret)
    return secret
