"""Standalone proxy pool. Explicit per-account/temporary proxies take priority."""
import json
import os
import random

from protocol.proxy_utils import normalize_proxy


def pool():
    value = os.environ.get("PROXY_POOL", "").strip()
    if value.startswith("["):
        try:
            values = json.loads(value)
        except ValueError:
            raise ValueError("PROXY_POOL 必须是代理 JSON 数组或每行一条代理") from None
        if not isinstance(values, list):
            raise ValueError("PROXY_POOL 必须是代理数组")
    else:
        values = value.splitlines()
    return [proxy for value in values if (proxy := normalize_proxy(value))]


def pick_proxy():
    values = pool()
    return random.choice(values) if values else ""


def upstream_proxy():
    return normalize_proxy(os.environ.get("PROXY_POOL_UPSTREAM_PROXY", ""))
