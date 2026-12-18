"""Account security actions using the freshly authenticated session."""
import json
import logging
import re

logger = logging.getLogger(__name__)


class LogoutAllError(RuntimeError):
    """Keep HTTP context while exposing only safe response metadata."""
    def __init__(self, response, reason, *, response_format, code=""):
        self.response = response
        self.response_format = response_format
        self.error_code = code
        headers = {str(key).lower(): str(value) for key, value in (getattr(response, "headers", {}) or {}).items()}
        request_id = headers.get("x-request-id") or headers.get("cf-ray") or ""
        request_id = re.sub(r"[^A-Za-z0-9_-]", "", request_id)[:80]
        detail = f"HTTP {response.status_code}，响应类型={response_format}"
        if code:
            detail += f"，错误码={code}"
        if request_id:
            detail += f"，请求ID={request_id}"
        super().__init__(f"{reason}（{detail}）")


def _validate_logout_response(response):
    status = int(response.status_code)
    if status == 204:
        logger.info("[退出设备] 服务端响应 HTTP 204（无响应体）")
        return
    text = str(getattr(response, "text", "") or "").strip()
    payload = None
    response_format = "empty"
    if text:
        try:
            payload = response.json()
            response_format = ("null" if payload is None else "object" if isinstance(payload, dict)
                               else "array" if isinstance(payload, list) else "boolean" if type(payload) is bool
                               else "string" if isinstance(payload, str) else "number")
        except ValueError:
            response_format = "html" if text.startswith("<") else "non-json"
    logger.info("[退出设备] 服务端响应 HTTP %s，响应类型=%s", status, response_format)
    code = ""
    if isinstance(payload, dict):
        error = payload.get("error")
        value = (error.get("code") or error.get("type")) if isinstance(error, dict) else error
        value = value or payload.get("error_code") or payload.get("code") or ""
        code = str(value) if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", str(value)) else ""
    if status != 200:
        raise LogoutAllError(response, "退出接口返回非成功状态", response_format=response_format, code=code)
    if response_format in {"html", "non-json"}:
        raise LogoutAllError(response, "退出接口返回非预期内容，无法确认是否退出", response_format=response_format)
    rejected_text = isinstance(payload, str) and payload.strip().lower() in {"false", "error", "failed", "failure", "denied"}
    if payload is False or rejected_text or (isinstance(payload, dict) and (
            payload.get("success") is False or payload.get("ok") is False or payload.get("error")
            or payload.get("status") in ("error", "failed"))):
        raise LogoutAllError(response, "服务端拒绝退出请求", response_format=response_format, code=code)
    # This action can succeed without a JSON object (empty/JSON null/true).
    # Do not use the MFA enrollment parser, which requires object-shaped data.


def logout_all_devices(session, access_token):
    """Submit a global logout once; an unknown POST result must not be replayed."""
    if not access_token:
        raise ValueError("退出全部设备需要有效的登录凭证")
    headers = session.get_chatgpt_headers(referer="https://chatgpt.com/#settings/Security")
    headers.update({"authorization": f"Bearer {access_token}",
                    "oai-device-id": session.device_id,
                    "oai-language": session.navigator_language()})
    response = session.post("https://chatgpt.com/backend-api/accounts/logout_all",
                            headers=headers, data=json.dumps({}), allow_redirects=False)
    _validate_logout_response(response)
