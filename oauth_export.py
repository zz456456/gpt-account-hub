"""Export authorized accounts using the receivers' credential formats."""
import io
import json
import re
import time
import zipfile
from datetime import datetime, timezone

from storage import BUSY
from protocol.proxy_utils import normalize_proxy, parse_proxy_url


def iso_time(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json_bytes(value):
    return json.dumps(value, ensure_ascii=False, indent=2).encode("utf-8")


def _sub2_proxy(value):
    try:
        spec = parse_proxy_url(normalize_proxy(value))
    except ValueError:
        raise ValueError("账号代理格式无效，请重新保存代理后导出") from None
    if spec.scheme not in {"http", "https", "socks5", "socks5h"}:
        raise ValueError("Sub2API 不支持此账号的代理协议，请使用 HTTP、HTTPS、SOCKS5 或 SOCKS5H")
    # Match Sub2API's buildProxyKey so imports can reuse existing proxies.
    key = "|".join((spec.scheme, spec.host, str(spec.port), spec.username.strip(), spec.password.strip()))
    return dict(proxy_key=key, protocol=spec.scheme, host=spec.host, port=spec.port,
                username=spec.username, password=spec.password, status="active")


def build_export(rows, format_name, *, include_proxy=True):
    if type(include_proxy) is not bool:
        raise ValueError("include_proxy 必须是布尔值")
    if not isinstance(format_name, str) or format_name not in {"sub2", "sub2api", "cpa"}:
        raise ValueError("导出格式请选择 Sub2API 或 CPA")
    if not rows:
        raise ValueError("请先选择账号")
    for row in rows:
        oauth = row.get("oauth") or {}
        if row.get("status") in BUSY or (row.get("email_change") or {}).get("stage") in {"unknown", "verifying"}:
            raise ValueError(f"{row['email']} 正在执行任务或等待核对，请完成后导出")
        if (not isinstance(oauth, dict) or any(not oauth.get(key) for key in
                ("access_token", "refresh_token", "id_token", "account_id", "email", "expires_at", "authorized_at"))
                or oauth["email"] != row["email"]):
            raise ValueError(f"{row['email']} 尚无完整的 OAuth 凭证，请先授权")
        if oauth["expires_at"] <= time.time():
            raise ValueError(f"{row['email']} 的 OAuth 凭证已过期，请重新授权后导出")
    if format_name in {"sub2", "sub2api"}:
        accounts = []
        proxies = {}
        for row in rows:
            token = row["oauth"]
            credentials = {key: token[key] for key in ("access_token", "refresh_token", "id_token", "email", "client_id")}
            credentials.update(chatgpt_account_id=token["account_id"], chatgpt_user_id=token.get("user_id", ""),
                               plan_type=token.get("plan_type", ""), expires_at=iso_time(token["expires_at"]))
            account = dict(name=row["email"], platform="openai", type="oauth", credentials=credentials,
                           concurrency=1, priority=1, rate_multiplier=1, auto_pause_on_expired=True)
            if include_proxy and row.get("proxy"):
                proxy = _sub2_proxy(row["proxy"])
                key = proxy["proxy_key"]
                if key in proxies:
                    if any(proxies[key][field] != value for field, value in proxy.items()):
                        raise ValueError("账号代理的认证信息无法唯一区分，请调整代理配置后导出")
                else:
                    proxies[key] = {**proxy, "name":f"账号代理 {len(proxies) + 1}"}
                account["proxy_key"] = key
            accounts.append(account)
        data = dict(type="sub2api-data", version=1, exported_at=iso_time(time.time()), proxies=list(proxies.values()), accounts=accounts)
        return _json_bytes(data), "sub2api-accounts.json", "application/json"
    files = []
    for row in rows:
        token = row["oauth"]
        data = {key: token[key] for key in ("access_token", "refresh_token", "id_token", "email", "account_id")}
        data.update(type="codex", last_refresh=iso_time(token["authorized_at"]), expired=iso_time(token["expires_at"]))
        safe_email = re.sub(r"[^a-zA-Z0-9@._+-]", "_", row["email"])[:160]
        files.append((f"codex-{safe_email}-{row['id']}.json", _json_bytes(data)))
    if len(files) == 1:
        return files[0][1], files[0][0], "application/json"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
        for name, content in files:
            handle.writestr(name, content)
    return archive.getvalue(), "cpa-auth-files.zip", "application/zip"
