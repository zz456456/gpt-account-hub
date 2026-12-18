from urllib.parse import urljoin, urlparse
_AUTH = "https://auth.openai.com"

def normalize_auth_url(value: str) -> str:
    """认证返回地址仅允许注册涉及的 HTTPS 域名。"""
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or not value.strip() or any(c in value for c in ("\r", "\n", "\\")):
        raise RuntimeError("认证响应包含无效的跳转 URL")
    url = urljoin(_AUTH + "/", value.strip())
    try:
        parsed = urlparse(url)
        valid = (parsed.scheme == "https" and parsed.hostname in ("auth.openai.com", "chatgpt.com")
                 and not parsed.username and not parsed.password and parsed.port in (None, 443))
    except ValueError:
        valid = False
    if not valid:
        raise RuntimeError("认证响应包含非预期的跳转域名")
    return url


def step_info(data: dict) -> tuple[str, str]:
    data = data if isinstance(data, dict) else {}
    page = data.get("page") or {}
    page = page if isinstance(page, dict) else {}
    payload = page.get("payload") if page.get("type") == "external_url" else {}
    payload = payload if isinstance(payload, dict) else {}
    url = next((source.get(key) for source in (data, page, payload)
                for key in ("continue_url", "external_url", "url") if source.get(key)), "")
    return str(page.get("type") or ""), normalize_auth_url(url)


def landing_step(url: str) -> str:
    parsed = urlparse(normalize_auth_url(url))
    path = parsed.path.rstrip("/") or "/"
    if parsed.hostname == "chatgpt.com":
        return "external_url" if path in ("/", "/api/auth/callback/openai") else "unknown"
    if path == "/log-in/password":
        return "login_password"
    if path == "/log-in":
        return "login"
    if path == "/about-you":
        return "about_you"
    if path == "/add-phone":
        return "add_phone"
    if path.startswith("/mfa-challenge/"):
        return "mfa_challenge"
    if path in ("/create-account", "/create-account/password", "/email-verification"):
        # signup 的 email-verification 仍可能是需要补设密码的新账号。
        return "new"
    if (path in ("/authorize/continue", "/workspace", "/consent", "/choose-an-account")
            or path.startswith(("/workspace/", "/consent/", "/sign-in-with-chatgpt/"))):
        return "external_url"
    return "unknown"


def needs_email_otp(data: dict) -> bool:
    page, url = step_info(data)
    return page in ("email_otp_verification", "passwordless_login", "passwordless_signup") or (
        bool(url) and urlparse(url).hostname == "auth.openai.com"
        and urlparse(url).path.rstrip("/") == "/email-verification")
