"""Read-only checks of saved ChatGPT access tokens and current subscriptions."""

import math
import time

from protocol.task_control import check_stop_requested

ME_PATH = "/backend-api/me"
ACCOUNTS_PATH = "/backend-api/accounts/check/v4-2023-04-27"
USAGE_PATH = "/backend-api/wham/usage"


class AccountCheckError(RuntimeError):
    pass


class InvalidTokenError(AccountCheckError):
    pass


def _get(session, path, token, *, account_id=None):
    check_stop_requested()
    headers = session.get_chatgpt_headers(referer="https://chatgpt.com/")
    headers.update(authorization=f"Bearer {token}",
                   **{"x-openai-target-path": path, "x-openai-target-route": path})
    if account_id:
        headers["chatgpt-account-id"] = account_id
    response = session.get("https://chatgpt.com" + path, headers=headers,
                           allow_redirects=False, timeout=20)
    check_stop_requested()
    if response.status_code == 401:
        raise InvalidTokenError("Token 已失效，需要重新登录")
    if response.status_code != 200:
        raise AccountCheckError(f"账号查询失败（HTTP {response.status_code}），请检查代理或稍后重试")
    try:
        data = response.json()
    except ValueError:
        raise AccountCheckError("账号查询返回非 JSON 响应，请检查代理或稍后重试") from None
    if not isinstance(data, dict) or data.get("error") or data.get("success") is False:
        raise AccountCheckError("账号查询返回无效数据，请稍后重试")
    return data


def validate_token(session, token, email):
    data = _get(session, ME_PATH, token)
    if not isinstance(data.get("id"), str) or not data["id"].strip():
        raise AccountCheckError("Token 验证未返回有效账号身份")
    actual = data.get("email")
    if actual is not None and (not isinstance(actual, str) or actual.strip().casefold() != email.strip().casefold()):
        raise InvalidTokenError("Token 对应的邮箱与当前账号不匹配，需要重新登录")
    return data


def query_subscription(session, token):
    data = _get(session, ACCOUNTS_PATH, token)
    accounts = data.get("accounts")
    if not isinstance(accounts, dict) or not accounts:
        raise AccountCheckError("套餐响应缺少有效的 accounts 信息")
    results = []
    for key, item in accounts.items():
        if not isinstance(item, dict):
            raise AccountCheckError("套餐响应的账号信息格式异常")
        account, entitlement = item.get("account"), item.get("entitlement")
        if not isinstance(account, dict) or not isinstance(entitlement, dict):
            raise AccountCheckError("套餐响应缺少 account / entitlement 信息")
        plan = account.get("plan_type") or entitlement.get("subscription_plan")
        if not isinstance(plan, str) or not plan.strip():
            raise AccountCheckError("套餐响应未返回当前套餐类型")
        result = {"account_id": account.get("account_id") or key,
                  "name": account.get("name") or "", "plan_type": plan,
                  "is_default": key == "default"}
        for field in ("subscription_plan", "has_active_subscription", "expires_at", "renews_at", "cancels_at", "billing_period"):
            value = entitlement.get(field)
            if value is not None and not isinstance(value, (str, bool, int, float)):
                raise AccountCheckError("套餐响应的订阅信息格式异常")
            result[field] = value
        results.append(result)
    return {"accounts": results}


def _number(value, *, minimum=0, maximum=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return value if value >= minimum and (maximum is None or value <= maximum) else None


def query_codex_usage(session, token, account_id):
    """Read the selected workspace's quota; unknown values never imply unused quota."""
    if not isinstance(account_id, str) or not account_id.strip() or account_id == "default":
        raise AccountCheckError("缺少工作区 ID，无法查询 Codex 额度")
    data = _get(session, USAGE_PATH, token, account_id=account_id)
    if data.get("account_id") is not None and data["account_id"] != account_id:
        raise AccountCheckError("Codex 额度返回的工作区不匹配")
    rate = data.get("rate_limit")
    if not isinstance(rate, dict):
        raise AccountCheckError("接口未提供 Codex 额度")
    checked_at = time.time()
    windows = []
    for key in ("primary_window", "secondary_window"):
        window = rate.get(key)
        if not isinstance(window, dict):
            continue
        duration = _number(window.get("limit_window_seconds"), minimum=1)
        used = _number(window.get("used_percent"), maximum=100)
        reset = _number(window.get("reset_at"), minimum=1, maximum=253402300799)
        after = _number(window.get("reset_after_seconds"), maximum=366 * 86400)
        if reset is None and after is not None:
            reset = checked_at + after
        windows.append({"window_seconds": duration,
                        "remaining_percent": None if used is None else round(100 - used, 2),
                        "reset_at": reset})
    if not windows:
        raise AccountCheckError("接口未提供 Codex 额度窗口")
    return {"status": "success", "checked_at": checked_at, "windows": windows}
