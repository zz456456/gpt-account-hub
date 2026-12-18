"""ChatGPT email change, following the web Account settings flow.

Protocol source: Account settings and EmailDialog public bundles (2026-12-17).
Password reauthentication -> eligibility -> begin -> new-mailbox OTP -> verify.
Mutations are never automatically retried after an uncertain response.
"""
import json
import logging

logger = logging.getLogger(__name__)
BASE = "https://chatgpt.com/backend-api/accounts/change_email/"


class EmailChangeError(RuntimeError):
    def __init__(self, message, *, code="", invalid_otp=False):
        super().__init__(message)
        self.code = code
        self.invalid_otp = invalid_otp


class EmailChangeUncertain(EmailChangeError):
    pass


def _headers(session, info):
    headers = session.get_chatgpt_headers(referer="https://chatgpt.com/settings/account")
    headers.update(authorization=f"Bearer {info['accessToken']}", **{"content-type": "application/json"})
    account_id = (info.get("account") or {}).get("id")
    if account_id:
        headers["ChatGPT-Account-ID"] = account_id
    return headers


def _response(response, *, step):
    status = response.status_code
    if step == "verify" and (status >= 500 or 300 <= status < 400 or 200 < status < 300 and status != 204):
        raise EmailChangeUncertain(f"确认换绑返回非预期状态（HTTP {status}），结果未确认，请核对新邮箱登录")
    text = (getattr(response, "text", "") or "").strip()
    try:
        payload = response.json() if text else None
    except ValueError:
        if step == "verify" and status in {200, 204}:
            raise EmailChangeUncertain("换绑响应内容异常，结果未确认，请核对新邮箱登录") from None
        raise EmailChangeError(f"换绑接口返回非预期内容（HTTP {status}）") from None
    if status in {200, 204} and payload is not None and not isinstance(payload, (dict, bool)):
        error_type = EmailChangeUncertain if step == "verify" else EmailChangeError
        raise error_type("换绑接口返回格式异常，无法确认结果")
    rejected = (payload is False or isinstance(payload, dict) and (
        payload.get("error") or payload.get("success") is False or payload.get("ok") is False
        or payload.get("error_code") or payload.get("status") in ("error", "failed")))
    if status in {200, 204} and not rejected:
        return payload
    error = payload.get("error") if isinstance(payload, dict) else None
    detail = payload.get("detail") if isinstance(payload, dict) else None
    code = (error.get("code") or error.get("type")) if isinstance(error, dict) else error
    if not code and isinstance(detail, dict):
        code = detail.get("code") or detail.get("error_code")
    if not code and isinstance(payload, dict):
        code = payload.get("error_code") or payload.get("code")
    code = str(code or "")
    messages = {
        "email_change_account_too_new": "账号创建未满 24 小时，暂时不能换绑邮箱",
        "email_change_rate_limited": "换绑过于频繁，24 小时内最多换绑两次，请稍后重试",
        "email_change_limit_reached": "账号已达到邮箱换绑次数上限（20 次）",
        "sensitive_action_cooldown": "账号处于敏感操作冷却期，请稍后在 ChatGPT 设置中重试",
        "reauth_required": "服务端要求重新验证密码，请重新发起换绑",
        "email_already_exists": "新邮箱已关联其他 OpenAI 账号，请更换邮箱",
        "email_already_in_use": "新邮箱已关联其他 OpenAI 账号，请更换邮箱",
    }
    invalid_otp = step == "verify" and status in {401, 422} and code != "reauth_required"
    if code in messages:
        message = messages[code]
    elif detail == "Email already linked to another account":
        message = "新邮箱已关联其他 OpenAI 账号，请更换邮箱"
    elif invalid_otp:
        message = "新邮箱验证码无效或已过期，请重新输入"
    elif status == 429:
        message = "请求过于频繁，请稍后重试"
    elif status == 403:
        message = "服务端拒绝换绑，请确认邮箱未被占用、账号类型符合要求，或在 ChatGPT 设置中查看原因"
    else:
        message = f"邮箱换绑未成功（HTTP {status}），请稍后重试"
    raise EmailChangeError(message, code=str(code or ""), invalid_otp=invalid_otp)


def eligibility(session, info):
    response = session.get(BASE + "eligibility", headers=_headers(session, info), timeout=20, allow_redirects=False)
    data = _response(response, step="eligibility")
    if not isinstance(data, dict) or type(data.get("eligible")) is not bool:
        raise EmailChangeError("无法确认账号是否支持换绑，服务端返回格式已变化")
    if not data["eligible"]:
        raise EmailChangeError("此账号暂不支持自助换绑，请在 ChatGPT 设置 → 账号 → 邮箱查看限制；组织或 SSO 账号需联系管理员")
    if data.get("eligibility_type") == "social":
        raise EmailChangeError("此账号需要先在 ChatGPT 安全设置中添加密码，再进行邮箱换绑")
    return data


def change_email(session, info, new_email, *, wait_code, before_verify, verify_rejected):
    data = eligibility(session, info)
    client_id = (vars(session).get("_chatgpt_auth_config") or {}).get("auth0ClientId")
    if not isinstance(client_id, str) or not client_id:
        raise EmailChangeError("未从 ChatGPT 登录页获取认证配置，请重新发起换绑")
    headers = _headers(session, info)
    body = {"email": new_email, "auth0_client_id": client_id}
    social = data.get("eligibility_type") == "social_password"
    if social:
        body["remove_social_subs"] = True
    logger.info("[换绑邮箱] 正在向新邮箱发送验证码")
    response = session.post(BASE + "begin", headers=headers, data=json.dumps(body), timeout=25, allow_redirects=False)
    _response(response, step="begin")
    for attempt in range(3):
        code = wait_code(new_email, "请输入新邮箱收到的 6 位验证码" if attempt == 0 else "验证码无效，请重新输入新邮箱验证码")
        body = {"email": new_email, "code": code}
        if social:
            body["remove_social_subs"] = True
        before_verify()
        logger.info("[换绑邮箱] 正在验证新邮箱验证码（验证码已隐藏）")
        try:
            response = session.post(BASE + "verify", headers=headers, data=json.dumps(body), timeout=25, allow_redirects=False)
        except Exception:
            raise EmailChangeUncertain("确认换绑请求未收到响应，结果未确认，请核对新邮箱登录") from None
        try:
            _response(response, step="verify")
            return
        except EmailChangeUncertain:
            raise
        except EmailChangeError as exc:
            verify_rejected()
            if not exc.invalid_otp or attempt == 2:
                raise
            logger.info("[换绑邮箱] 验证码无效，等待重新输入")
