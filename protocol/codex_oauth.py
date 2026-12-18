"""Codex authorization-code flow shared by Sub2API and CLIProxyAPI exports."""
import base64
import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import time
from urllib.parse import parse_qs, unquote, urlencode, urljoin, urlsplit

import pyotp

from protocol.cookie_scope import cookies_for_url
from protocol.login_steps import _extract_factor_id
from protocol.openai_auth import build_sentinel_header, request_sentinel_token
from protocol.task_control import StopRequested, check_stop_requested, sleep

logger = logging.getLogger(__name__)

CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
AUTHORIZE_URL = "https://auth.openai.com/oauth/authorize"
TOKEN_URL = "https://auth.openai.com/oauth/token"
REDIRECT_URI = "http://localhost:1455/auth/callback"
AUTH_CLAIM = "https://api.openai.com/auth"
PROFILE_CLAIM = "https://api.openai.com/profile"
FLOW_TTL = 30 * 60


class OAuthError(ValueError):
    """A bounded diagnostic safe to show in the dashboard."""


class PhoneInputError(OAuthError):
    """An explicit rejection that permits correcting the current input."""


def normalize_phone(value):
    if isinstance(value, str):
        value = value.strip()
        if re.fullmatch(r"[0-9]+", value):
            value = "+" + value
    if not isinstance(value, str) or not re.fullmatch(r"\+[1-9][0-9]{6,14}", value):
        raise ValueError("请输入包含国家区号的国际手机号，例如 +14155552671（7–15 位数字）")
    return value


def new_authorization(email):
    verifier = secrets.token_urlsafe(64)
    state = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
    params = dict(response_type="code", client_id=CLIENT_ID, redirect_uri=REDIRECT_URI,
                  scope="openid profile email offline_access", state=state,
                  code_challenge=challenge, code_challenge_method="S256",
                  id_token_add_organizations="true", codex_cli_simplified_flow="true",
                  prompt="login", login_hint=email)
    return dict(state=state, verifier=verifier, email=email,
                auth_url=AUTHORIZE_URL + "?" + urlencode(params), expires_at=time.time() + FLOW_TTL)


def callback_code(value, expected_state):
    if not isinstance(value, str) or not value.strip() or len(value) > 16384:
        raise OAuthError("OAuth 服务端未返回完整的回调地址")
    value = value.strip()
    try:
        parsed = urlsplit(value)
        target = urlsplit(REDIRECT_URI)
        if (parsed.scheme != target.scheme or parsed.hostname != target.hostname or parsed.port != target.port
                or parsed.path != target.path or parsed.username or parsed.password or parsed.fragment
                or any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value):
            raise ValueError
        query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=30)
    except ValueError:
        raise OAuthError("回调地址应为 http://localhost:1455/auth/callback 开头的完整地址") from None
    states = query.get("state", [])
    if len(states) != 1 or not hmac.compare_digest(states[0].encode(), expected_state.encode()):
        raise OAuthError("OAuth state 不匹配，已停止授权")
    if "error" in query:
        raise OAuthError("官方授权未完成或已取消，请重新授权")
    codes = query.get("code", [])
    if len(codes) != 1 or not codes[0].strip():
        raise OAuthError("回调地址缺少有效的授权 code")
    return codes[0]


def token_claims(token):
    # Metadata comes only from the HTTPS token endpoint, never user-uploaded JWTs.
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        if not isinstance(payload, dict):
            raise ValueError
        return payload
    except (ValueError, TypeError, AttributeError, UnicodeError):
        raise OAuthError("OAuth Token 的账号信息无法解析，请重新授权") from None


def _object(value):
    return value if isinstance(value, dict) else {}


def exchange_code(session, code, flow):
    response = session.post(TOKEN_URL,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        data=urlencode(dict(grant_type="authorization_code", client_id=CLIENT_ID, code=code,
                            redirect_uri=REDIRECT_URI, code_verifier=flow["verifier"])),
        allow_redirects=False, timeout=30)
    if response.status_code != 200:
        raise OAuthError(f"OAuth 换取凭证失败（HTTP {response.status_code}），请重新发起授权")
    try:
        data = response.json()
    except ValueError:
        raise OAuthError("OAuth 接口返回了非 JSON 响应，请重试") from None
    if not isinstance(data, dict) or data.get("error") or any(
            not isinstance(data.get(key), str) or not data[key].strip()
            for key in ("access_token", "refresh_token", "id_token")):
        raise OAuthError("OAuth 响应缺少完整的 Access / Refresh / ID Token，请重新授权")
    claims = token_claims(data["id_token"])
    profile = _object(claims.get(PROFILE_CLAIM))
    email = claims.get("email") or profile.get("email")
    if not isinstance(email, str) or email.strip().casefold() != flow["email"].casefold():
        raise OAuthError("授权账号邮箱与所选账号不一致，未保存凭证，请切换到正确账号后重试")
    audience = claims.get("aud")
    if claims.get("iss", "").rstrip("/") != "https://auth.openai.com" or (
            audience != CLIENT_ID and not (isinstance(audience, list) and CLIENT_ID in audience)):
        raise OAuthError("OAuth 身份凭证的签发方或客户端不匹配，未保存凭证")
    if (type(claims.get("exp")) not in (int, float) or not math.isfinite(claims["exp"])
            or claims["exp"] <= time.time()):
        raise OAuthError("OAuth 身份凭证已过期或有效期无效，请重新授权")
    try:
        lifetime = float(data.get("expires_in", 0))
        if isinstance(data.get("expires_in"), bool) or not math.isfinite(lifetime) or lifetime <= 0:
            raise ValueError
        expires_at = int(time.time() + lifetime)
        if expires_at > 253402300799:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise OAuthError("OAuth 响应中的有效期无效，请重新授权") from None
    auth = _object(claims.get(AUTH_CLAIM))
    account_id = auth.get("chatgpt_account_id")
    if not isinstance(account_id, str) or not account_id:
        raise OAuthError("OAuth 凭证缺少 ChatGPT account_id，请重新授权")
    return dict(access_token=data["access_token"], refresh_token=data["refresh_token"],
                id_token=data["id_token"], email=email.strip().casefold(), account_id=account_id,
                user_id=auth.get("chatgpt_user_id") or claims.get("sub") or "",
                plan_type=auth.get("chatgpt_plan_type") or "", client_id=CLIENT_ID,
                expires_at=expires_at, authorized_at=int(time.time()))


def _auth_url(value, base="https://auth.openai.com/"):
    if not isinstance(value, str) or not value.strip() or any(
            c.isspace() or ord(c) < 32 or c == "\\" for c in value):
        raise OAuthError("OAuth 认证返回了无效跳转地址")
    value = urljoin(base, value)
    try:
        parsed, callback = urlsplit(value), urlsplit(REDIRECT_URI)
        valid = ((parsed.scheme == "https" and parsed.hostname == "auth.openai.com" and parsed.port in (None, 443))
                 or (parsed.scheme == callback.scheme and parsed.hostname == callback.hostname
                     and parsed.port == callback.port and parsed.path == callback.path))
        if not valid or parsed.username or parsed.password or parsed.fragment:
            raise ValueError
    except ValueError:
        raise OAuthError("OAuth 认证要求跳转到不支持的地址，已停止授权") from None
    return value


def _next_url(result):
    page = _object(result.get("page"))
    for source in (result, page, _object(page.get("payload"))):
        for key in ("continue_url", "external_url", "redirect_url", "url", "next", "location"):
            if source.get(key):
                return _auth_url(source[key])
    return ""


def _metadata(value):
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return {}
    try:
        part = unquote(value).split(".", 1)[0]
        return _object(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))))
    except (ValueError, TypeError, UnicodeError):
        return {}


def _phone_failure(response, payload, label, code):
    # Never echo the response body/message: it may contain the phone or OTP.
    code = code if isinstance(code, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}", code) else ""
    headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
    text = str(getattr(response, "text", "") or "").strip()
    response_format = ("JSON" if payload is not None else "HTML" if text.startswith("<")
                       else "非 JSON" if text else "空响应")
    details = [f"HTTP {response.status_code}", f"响应类型={response_format}"]
    if code:
        details.append(f"错误码={code}")
    for key, title in (("x-request-id", "请求ID"), ("cf-ray", "CF-Ray")):
        value = headers.get(key, "")
        if re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value):
            details.append(f"{title}={value}")
    if headers.get("cf-mitigated", "").lower() == "challenge":
        reason = "请求被 Cloudflare 验证拦截，请检查代理出口后重新授权"
    elif code in {"phone_number_already_in_use", "phone_number_in_use", "phone_max_usage_exceeded"}:
        reason = "该手机号已被使用或达到使用上限，请更换手机号后重新授权"
    elif code in {"invalid_phone_number", "phone_number_invalid", "disallowed_phone", "voip_phone_disallowed",
                  "phone_number_blocked", "blocked_phone"}:
        reason = "服务端拒绝此手机号，请更换可用手机号后重新授权"
    elif code in {"unsupported_country", "unsupported_country_region_territory", "phone_country_not_supported"}:
        reason = "服务端不支持当前请求或手机号所属地区，请核对地区后重新授权"
    elif response.status_code == 429 or code in {"rate_limited", "rate_limit_exceeded", "too_many_requests"}:
        reason = "短信验证请求受到限流，请稍后重新授权"
    elif response.status_code == 403:
        reason = "服务端拒绝短信验证请求；仅凭 403 无法确定是手机号限制、会话校验还是代理出口风控"
    else:
        reason = "服务端拒绝短信验证请求，请核对验证状态后重新授权"
    return OAuthError(f"OAuth {label}失败（{'，'.join(details)}），{reason}")


class ProtocolAuthorization:
    """Drive Auth's returned steps with one HTTP session; never visit loopback."""
    def __init__(self, session, email):
        self.session, self.email = session, email
        self.flow = new_authorization(email)
        self.workspaces, self.visited = [], set()

    def _cache(self, result):
        sources = [result, _object(_object(result.get("page")).get("payload"))]
        for key in ("oai-client-auth-session", "auth_session", "authSession"):
            sources.append(_metadata(result.get(key)))
        for source in sources:
            workspaces = source.get("workspaces")
            if isinstance(workspaces, list):
                found = [item for item in workspaces if isinstance(item, dict)
                         and isinstance(item.get("id"), str) and item["id"]]
                if found:
                    self.workspaces = found

    def _read(self, response, label, *, document=False, base_url="https://auth.openai.com/"):
        if response.status_code >= 400:
            raise OAuthError(f"OAuth {label}失败（HTTP {response.status_code}），请检查账号信息或代理后重试")
        try:
            result = response.json()
        except ValueError:
            result = None
        location = response.headers.get("location") or response.headers.get("Location")
        if not isinstance(result, dict):
            if document or location:
                result = {}
            else:
                raise OAuthError(f"OAuth {label}返回了非 JSON 对象")
        if result.get("error") or result.get("success") is False:
            raise OAuthError(f"OAuth {label}被服务端拒绝，请检查账号信息后重试")
        self._cache(result)
        if location:
            result = {**result, "continue_url":_auth_url(location, base_url)}
        return result

    def _post(self, path, data, label, *, referer, sentinel_flow=None):
        headers = self.session.get_auth_headers(referer=referer)
        headers.pop("openai-sentinel-token", None)
        headers.pop("openai-sentinel-so-token", None)
        if sentinel_flow:
            challenge = request_sentinel_token(self.session, sentinel_flow)
            token, so = build_sentinel_header(self.session, challenge, sentinel_flow)
            headers["openai-sentinel-token"] = token
            if so:
                headers["openai-sentinel-so-token"] = so
        url = "https://auth.openai.com/api/accounts/" + path
        response = self.session.post(url,
                                     headers=headers, data=json.dumps(data), allow_redirects=False)
        return self._read(response, label, base_url=url)

    def _navigate(self, url, referer=""):
        for _ in range(15):
            check_stop_requested()
            url = _auth_url(url)
            if urlsplit(url).hostname == "localhost":
                callback_code(url, self.flow["state"])
                return {"callback":url}
            self.visited.add(url)
            response = self.session.get(url, headers=self.session.get_auth_navigate_headers(referer=referer),
                                        allow_redirects=False)
            result = self._read(response, "认证跳转", document=True, base_url=url)
            sync = getattr(self.session, "sync_device_id_from_cookies", None)
            if callable(sync):
                sync("auth.openai.com")
            rotate = getattr(self.session, "rotate_document_navigation_id", None)
            if callable(rotate):
                rotate()
            next_url = _next_url(result)
            if 300 <= response.status_code < 400:
                if not next_url:
                    raise OAuthError("OAuth 认证重定向缺少后续地址")
                referer, url = url, next_url
                continue
            result["document_url"] = url
            return result
        raise OAuthError("OAuth 认证重定向次数过多，已停止授权")

    def _workspace(self):
        deadline = time.monotonic() + 2
        while not self.workspaces:
            check_stop_requested()
            for cookie in cookies_for_url(self.session.session.cookies, "https://auth.openai.com/"):
                if cookie.name == "oai-client-auth-session":
                    self._cache(_metadata(cookie.value))
            if self.workspaces or time.monotonic() >= deadline:
                break
            sleep(0.1)
        if not self.workspaces:
            raise OAuthError("OAuth 未返回可用工作区，无法完成协议授权")
        workspace = next((item for item in self.workspaces if item.get("type") == "personal"), self.workspaces[0])
        logger.info("[OAuth] 正在选择授权工作区")
        return self._post("workspace/select", {"workspace_id":workspace["id"]}, "工作区授权",
                          referer="https://auth.openai.com/sign-in-with-chatgpt/codex/consent")

    def _phone_post(self, path, data):
        sending = path == "add-phone/send"
        label = "发送短信" if sending else "短信验证码验证"
        headers = self.session.get_auth_headers(referer="https://auth.openai.com/" + (
            "add-phone" if sending else "phone-verification"))
        try:
            response = self.session.post("https://auth.openai.com/api/accounts/" + path,
                headers=headers, data=json.dumps(data), timeout=25, allow_redirects=False)
        except StopRequested:
            raise
        except Exception:
            raise OAuthError(f"{label}请求结果未确认，已停止自动重试；请核对手机号验证状态后重新授权") from None
        try:
            payload = response.json()
        except ValueError:
            payload = None
        error = payload.get("error") if isinstance(payload, dict) else None
        code = (error.get("code") or error.get("type")) if isinstance(error, dict) else error
        if not code and isinstance(payload, dict):
            code = payload.get("error_code") or payload.get("code")
        retry_codes = ({"phone_number_already_in_use", "phone_number_in_use", "phone_max_usage_exceeded",
                        "invalid_phone_number", "phone_number_invalid", "disallowed_phone", "voip_phone_disallowed",
                        "phone_number_blocked", "blocked_phone"} if sending else
                       {"wrong_phone_otp_code", "invalid_phone_otp_code", "expired_phone_otp_code"})
        phone_usage_rejected = sending and response.status_code == 403 and code == "phone_max_usage_exceeded"
        if (response.status_code in {200, 400, 409, 422} or phone_usage_rejected) and isinstance(code, str) and code in retry_codes:
            if phone_usage_rejected:
                # This explicit number rejection can be corrected in the same
                # session; clear only the breaker caused by this response.
                reset = getattr(self.session, "reset_circuit_breaker", None)
                if callable(reset):
                    reset()
            if sending and code == "phone_max_usage_exceeded":
                raise PhoneInputError("该手机号已达到使用上限，请重新输入其他手机号")
            raise PhoneInputError("该手机号不可用或已被使用，请重新输入其他手机号" if sending else "短信验证码无效或已过期，请重新输入")
        if response.status_code >= 400 or isinstance(payload, dict) and (
                payload.get("error") or payload.get("error_code")
                or payload.get("ok") is False or payload.get("success") is False):
            raise _phone_failure(response, payload, label, code)
        return self._read(response, label)

    def _phone(self, *, needs_number):
        callback = vars(self.session).get("_oauth_phone_callback")
        if not callable(callback):
            raise OAuthError("OAuth 需要手机号验证，请在管理页面输入手机号和短信验证码")

        def wait(kind, message):
            value = callback(kind, message)
            check_stop_requested()
            if time.time() >= self.flow["expires_at"]:
                raise OAuthError("OAuth 协议授权超时，请重新授权")
            return value

        if needs_number:
            phone_message = "请输入包含国家区号的国际手机号，未填写 + 时会自动补齐"
            for attempt in range(3):
                phone = normalize_phone(wait("phone", phone_message))
                logger.info("[OAuth] 正在请求发送验证短信（手机号已隐藏）")
                try:
                    result = self._phone_post("add-phone/send", {"phone_number":phone})
                except PhoneInputError as exc:
                    if attempt == 2:
                        raise
                    phone_message = str(exc)
                    continue
                page = str(_object(result.get("page")).get("type") or "").lower().replace("-", "_")
                path = urlsplit(_next_url(result)).path.rstrip("/")
                if page not in {"phone_verification", "phone_otp_verification"} and path != "/phone-verification":
                    # Some previously verified numbers advance without a new SMS.
                    if _next_url(result) and page in {"external_url", "consent", "workspace_selection", "mfa_challenge"} and path != "/add-phone":
                        return result
                    raise OAuthError("发送短信后未返回短信验证码步骤，验证状态未确认，请重新授权")
                break
        for attempt in range(3):
            code = wait("sms", "请输入手机收到的 6 位短信验证码" if attempt == 0 else "短信验证码无效或已过期，请重新输入")
            if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
                raise OAuthError("请输入 6 位数字短信验证码")
            logger.info("[OAuth] 正在校验短信验证码（验证码已隐藏）")
            try:
                result = self._phone_post("phone-otp/validate", {"code":code})
            except PhoneInputError:
                if attempt == 2:
                    raise
                continue
            page = str(_object(result.get("page")).get("type") or "").lower().replace("-", "_")
            path = urlsplit(_next_url(result)).path.rstrip("/")
            if not _next_url(result) or page in {"phone_verification", "phone_otp_verification", "add_phone"} or path in {"/add-phone", "/phone-verification"}:
                raise OAuthError("短信验证后未返回后续授权步骤，手机号验证结果未确认，请重新授权")
            logger.info("[OAuth] 手机号验证已通过，继续授权")
            return result

    def run(self):
        password = vars(self.session).get("_registration_password")
        if not isinstance(password, str) or not password:
            raise OAuthError("缺少账号密码，无法执行协议授权")
        logger.info("[OAuth] 正在建立独立协议授权会话")
        self._navigate("https://auth.openai.com/log-in")
        params = {"ext-oai-did":self.session.device_id,
                  "auth_session_logging_id":self.session.auth_session_logging_id,
                  "screen_hint":"login_or_signup"}
        result = self._navigate(self.flow["auth_url"] + "&" + urlencode(params))
        if not result.get("callback"):
            logger.info("[OAuth] 正在提交账号邮箱")
            result = self._post("authorize/continue", {"username":{"kind":"email", "value":self.email}},
                                "邮箱提交", referer="https://auth.openai.com/log-in", sentinel_flow="authorize_continue")
        counts = {"password":0, "email":0, "mfa":0, "workspace":0, "phone":0}
        for _ in range(24):
            check_stop_requested()
            if time.time() >= self.flow["expires_at"]:
                raise OAuthError("OAuth 协议授权超时，请重试")
            if result.get("callback"):
                logger.info("[OAuth] 已完成协议登录，正在换取凭证")
                return exchange_code(self.session, callback_code(result["callback"], self.flow["state"]), self.flow)
            next_url = _next_url(result)
            if next_url and urlsplit(next_url).hostname == "localhost":
                result = {"callback":next_url}
                continue
            page = str(_object(result.get("page")).get("type") or "").lower().replace("-", "_")
            path = urlsplit(next_url or result.get("document_url", "")).path.rstrip("/")
            if page in {"phone_verification", "phone_otp_verification", "add_phone"} or path in {"/add-phone", "/phone-verification"}:
                counts["phone"] += 1
                if counts["phone"] > 1:
                    raise OAuthError("OAuth 再次返回手机号验证步骤，请重新授权")
                result = self._phone(needs_number=page == "add_phone" or path == "/add-phone")
                continue
            if page in {"about_you", "signup", "create_account", "organization_selection"} or path in {"/about-you", "/create-account"}:
                raise OAuthError("OAuth 要求补全资料或选择组织，当前账号暂不能完成协议授权")
            if page in {"login_password", "password", "password_entry"} or path == "/log-in/password":
                counts["password"] += 1
                if counts["password"] > 1:
                    raise OAuthError("OAuth 密码验证未通过，已停止重复提交")
                logger.info("[OAuth] 正在验证账号密码")
                result = self._post("password/verify", {"password":password}, "密码验证",
                                    referer="https://auth.openai.com/log-in/password", sentinel_flow="password_verify")
            elif page in {"mfa_challenge", "mfa", "totp"} or path.startswith("/mfa-challenge/"):
                counts["mfa"] += 1
                if counts["mfa"] > 1:
                    raise OAuthError("OAuth 2FA 验证未通过，已停止重复提交")
                factor_id = _extract_factor_id(result, urlsplit(next_url).path)
                secret = vars(self.session).get("_registration_totp_secret")
                pending = vars(self.session).get("_pending_totp_enrollment")
                if not secret and isinstance(pending, dict) and pending.get("factor_id") == factor_id:
                    secret = pending.get("secret")
                if not factor_id or not secret:
                    raise OAuthError("OAuth 要求 2FA，但缺少匹配的密钥或因子 ID")
                logger.info("[OAuth] 正在验证当前 2FA 密钥")
                self._post("mfa/issue_challenge", {"id":factor_id, "type":"totp", "force_fresh_challenge":False},
                           "2FA 验证准备", referer="https://auth.openai.com/mfa-challenge")
                result = self._post("mfa/verify", {"id":factor_id, "type":"totp", "code":pyotp.TOTP(secret).now()},
                                    "2FA 验证", referer="https://auth.openai.com/mfa-challenge")
            elif page in {"email_otp_verification", "email_verification", "passwordless_login", "email_otp_send"} or path == "/email-verification":
                counts["email"] += 1
                if counts["email"] > 2:
                    raise OAuthError("OAuth 邮箱验证未完成，请重新授权")
                callback = vars(self.session).get("_email_otp_callback")
                if not callable(callback):
                    raise OAuthError("OAuth 需要邮箱验证码，请在页面提交验证码")
                logger.info("[OAuth] 服务端要求额外邮箱验证码，等待页面提交")
                result = self._post("email-otp/validate", {"code":callback()}, "邮箱验证码验证",
                                    referer="https://auth.openai.com/email-verification", sentinel_flow="email_otp_validate")
            elif next_url and next_url not in self.visited:
                result = self._navigate(next_url, "https://auth.openai.com/")
            elif page in {"consent", "workspace", "workspace_selection", "choose_an_account"} or (
                    path in {"/consent", "/workspace", "/choose-an-account"} or "/consent" in path) or self.workspaces:
                counts["workspace"] += 1
                if counts["workspace"] > 1:
                    raise OAuthError("OAuth 工作区授权未返回有效回调，已停止重复提交")
                result = self._workspace()
            else:
                raise OAuthError("OAuth 返回了未支持的认证步骤，请查看任务日志并检查账号状态")
        raise OAuthError("OAuth 认证步骤过多，已停止授权")


def authorize_protocol(session, email):
    return ProtocolAuthorization(session, email).run()
