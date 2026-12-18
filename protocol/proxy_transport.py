"""Use the same selection, chaining and validation for tests and live jobs."""
from protocol.proxy_utils import normalize_proxy, parse_proxy_url
from settings import proxy as settings


def open_proxy_transport(selected_proxy=None):
    target = settings.pick_proxy() if selected_proxy is None else normalize_proxy(selected_proxy)
    if not target:
        return "", "", None
    upstream = settings.upstream_proxy()
    if not upstream:
        return target, target, None
    if parse_proxy_url(target).scheme not in {"http", "socks5", "socks5h"}:
        raise ValueError("上游代理链的目标必须为 http://、socks5:// 或 socks5h://；HTTPS/SOCKS4 可单独使用")
    if parse_proxy_url(upstream).scheme not in {"http", "socks5", "socks5h"}:
        raise ValueError("上游代理必须为 http://、socks5:// 或 socks5h://")
    from protocol.proxy_chain import ProxyChainRelay
    relay = ProxyChainRelay(target, upstream).start()
    return target, relay.proxy_url, relay
