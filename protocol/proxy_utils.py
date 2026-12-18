"""Common parsing helpers for HTTP and SOCKS proxy URLs."""
from __future__ import annotations

import socket
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit


SUPPORTED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h", "socks4", "socks4a"})


@dataclass(frozen=True)
class ProxySpec:
    raw: str
    scheme: str
    host: str
    port: int
    username: str = ""
    password: str = ""


def parse_proxy_url(value: str, *, allow_bare: bool = False) -> ProxySpec:
    text = str(value or "").strip()
    if not text:
        raise ValueError("代理地址为空")
    text = text.replace("\\@", "@")
    if allow_bare and "://" not in text:
        text = f"socks5://{text}"
    parsed = urlsplit(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in SUPPORTED_PROXY_SCHEMES:
        raise ValueError(f"不支持的代理协议: {scheme or '-'}")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment or any(c.isspace() or ord(c) < 32 for c in text):
        raise ValueError("代理格式无效，请检查地址和端口")
    if not parsed.hostname:
        raise ValueError("代理格式缺少 host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("代理端口无效") from exc
    if not port or not 1 <= port <= 65535:
        raise ValueError("代理格式缺少有效 port")
    return ProxySpec(
        raw=text,
        scheme=scheme,
        host=parsed.hostname,
        port=port,
        username=unquote(parsed.username or ""),
        password=unquote(parsed.password or ""),
    )


def mask_proxy_url(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        spec = parse_proxy_url(text)
    except ValueError:
        return "***"
    auth = "***:***@" if spec.username or spec.password else ""
    host = f"[{spec.host}]" if ":" in spec.host else spec.host
    return f"{spec.scheme}://{auth}{host}:{spec.port}"


def validate_proxy_lines(lines) -> None:
    for index, line in enumerate(lines or [], 1):
        try:
            parse_proxy_url(line)
        except ValueError as exc:
            raise ValueError(f"代理池第 {index} 行格式错误: {exc}") from exc


def diagnose_proxy_endpoint(value: str, *, timeout: float = 2.0) -> str:
    try:
        spec = parse_proxy_url(value)
        with socket.create_connection((spec.host, spec.port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            response = sock.recv(512)
    except Exception:
        return ""
    if response.startswith(b"HTTP/"):
        first_line = response.splitlines()[0].decode("latin1", errors="replace")
        return f"代理端口返回 {first_line}，当前端口可能不是 SOCKS5 或授权/白名单不匹配"
    if response[:1] == b"\x05":
        return "SOCKS5 握手响应正常，可能是账号密码或目标地址被拒绝"
    return "代理端口返回了非 SOCKS5 响应，请确认协议和端口"


def _valid_port(value: str) -> bool:
    return value.isdigit() and 1 <= int(value) <= 65535


def normalize_proxy_url(value: str, default_scheme: str = "http") -> str:
    """Normalize common proxy shorthand while preserving explicit URLs."""
    text = str(value or "").strip()
    if not text or "://" in text:
        return text
    parts = text.split(":", 3)
    if len(parts) == 4 and parts[0] and _valid_port(parts[1]) and parts[2] and parts[3]:
        host, port, username, password = parts
        return f"{default_scheme}://{quote(username, safe='')}:{quote(password, safe='')}@{host}:{port}"
    if len(parts) == 4 and parts[0] and parts[1] and parts[2] and _valid_port(parts[3]):
        username, password, host, port = parts
        return f"{default_scheme}://{quote(username, safe='')}:{quote(password, safe='')}@{host}:{port}"
    parsed = urlsplit(f"//{text}")
    try:
        port = parsed.port
    except ValueError:
        port = None
    if parsed.hostname and port:
        return f"{default_scheme}://{text}"
    return text


def normalize_proxy_list(values, default_scheme: str = "http") -> list[str]:
    """Normalize a multiline proxy list and omit empty entries."""
    if values is None:
        return []
    if isinstance(values, str):
        values = values.splitlines()
    return [
        normalized
        for value in values
        if (normalized := normalize_proxy_url(value, default_scheme=default_scheme))
    ]



def normalize_proxy(value):
    """Accept the original project's shorthand and validate before any request."""
    if not isinstance(value, str):
        raise ValueError("代理地址必须是字符串，留空表示直连")
    value = value.strip().replace("\\@", "@")
    if not value:
        return ""
    value = normalize_proxy_url(value)
    try:
        spec = parse_proxy_url(value)
    except ValueError:
        raise ValueError("代理格式无效，请使用 主机:端口、主机:端口:用户名:密码 或完整代理 URL") from None
    # Preserve a scheme explicitly selected by the user, including SOCKS DNS mode.
    return spec.raw
