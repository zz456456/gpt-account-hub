"""Probe a draft proxy without accessing account credentials or saving it."""
import ipaddress
import re
import time

from protocol.session import BrowserSession, close_browser_session
from protocol.proxy_utils import normalize_proxy


def check_proxy(proxy):
    proxy = normalize_proxy(proxy)
    session = None
    started = time.monotonic()
    result = {"ok": False}
    try:
        session = BrowserSession(proxy=proxy or None, detect_exit_geo=False)
        session.session.trust_env = False
        response = session.session.get(
            "https://chatgpt.com/cdn-cgi/trace", timeout=15, allow_redirects=False,
        )
        relay = getattr(session, "_proxy_pool_relay", None)
        relay_error = str(getattr(relay, "last_error", "") or "")
        if response.status_code == 407:
            result["message"] = "代理认证失败，请检查用户名和密码"
        elif response.status_code != 200:
            if response.status_code == 502 and relay_error:
                result["message"] = "代理链连接失败，请检查上游代理、目标代理及认证信息"
                socks_code = re.search(r"SOCKS5 code ([1-8])", relay_error)
                if socks_code:
                    result["message"] += f"（目标代理 SOCKS5 错误码 {socks_code[1]}）"
            else:
                result["message"] = f"已连接，但 ChatGPT 返回 HTTP {response.status_code}"
        else:
            trace = dict(line.split("=", 1) for line in response.text.splitlines() if "=" in line)
            try:
                address = str(ipaddress.ip_address(trace.get("ip", "")))
            except ValueError:
                result["message"] = "ChatGPT 返回内容异常，未能确认出口 IP"
            else:
                selected = getattr(session, "proxy_target", proxy)
                result.update(ok=True, ip=address, message="代理连接成功" if selected else "直连连接成功")
    except Exception as exc:
        # Transport errors can include the full proxy URL and its password.
        code = getattr(exc, "code", None)
        detail = str(exc).lower()
        if "connect tunnel failed, response 407" in detail or "user was rejected by the socks5 server" in detail:
            message = "代理认证失败，请检查用户名和密码"
        elif code == 28 or "timeout" in type(exc).__name__.lower():
            message = "连接超时（15 秒），请检查代理或更换节点"
        elif code in {5, 6}:
            message = "域名解析失败，请检查代理地址或 DNS"
        elif code == 7:
            message = "无法连接代理或目标服务器，请检查地址、端口及代理服务"
        elif code in {35, 60}:
            message = "TLS 连接失败，请检查代理的 HTTPS 支持及证书"
        elif code == 97 or "socks" in detail:
            message = "SOCKS 代理连接失败，请检查协议、端口、认证和目标访问权限"
        else:
            message = "连接失败，请检查代理地址、认证信息及网络"
        result["message"] = message
    finally:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        if session is not None:
            close_browser_session(session)
    return result
