"""Standalone local WebUI for ChatGPT 2FA rotation."""
import argparse
import io
import os
import re
import time
from pathlib import Path

import settings  # Loads only the local .env before application configuration.
from flask import Flask, jsonify, request, send_file
from werkzeug.exceptions import HTTPException

from service import JobService
from protocol.proxy_check import check_proxy
from storage import Store, normalize_proxy, public_account
from oauth_export import build_export

ROOT = Path(__file__).resolve().parent


def parse_import(body):
    value = body.get("text")
    if not isinstance(value, str) or set(body) != {"text"}:
        raise ValueError("只支持输入框文本：邮箱、密码、2FA密钥，分隔符支持 ----、---、-- 或 |")
    rows = []
    for line_number, line in enumerate(value.lstrip("\ufeff").splitlines(), 1):
        if not line.strip():
            continue
        line = line.strip()
        # Base32 secrets contain no delimiters; detect from the end so other
        # delimiter characters in an email or password are preserved.
        separators = re.findall(r"-{2,}|\|", line)
        separator = separators[-1] if separators else None
        parts = []
        if separator in ("----", "---", "--", "|"):
            pattern = r"\|" if separator == "|" else rf"(?<!-){separator}(?!-)"
            parts = re.split(pattern, line)
        if len(parts) != 3 or any(not part.strip() for part in parts):
            raise ValueError(f"第 {line_number} 行应包含邮箱、密码、2FA密钥，使用相同的 ----、---、-- 或 | 分隔，三个字段均不能为空")
        rows.append(dict(zip(("email", "password", "totp_secret"), parts)))
    if not rows or len(rows) > 5000:
        raise ValueError("请提供 1–5000 个账号")
    return rows


def create_app(data_dir=None, workers=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
    data_dir = Path(data_dir or os.environ.get("TWOFA_DATA_DIR") or ROOT / "data").resolve()
    store = Store(data_dir / "twofa.sqlite3")
    store.recover()
    service = JobService(store, data_dir,
                         workers=max(1, min(16, int(workers or os.environ.get("TWOFA_WORKERS", "4")))),
                         queue_limit=max(1, min(5000, int(os.environ.get("TWOFA_QUEUE_LIMIT", "200")))),
                         otp_timeout=max(1, int(os.environ.get("TWOFA_OTP_TIMEOUT", "300"))))
    app.extensions.update(twofa_store=store, twofa_service=service)

    @app.after_request
    def no_cache(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(ValueError)
    def bad_input(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(HTTPException)
    def http_error(exc):
        if not request.path.startswith("/api/"):
            return exc
        messages = {
            404: "接口不存在，请确认地址；新增功能请重启服务后刷新页面再试",
            405: "接口不支持该请求方式，请重启服务后刷新页面再试",
            413: "请求内容过大，请减少本次提交的数据量",
            500: "服务端出错，请查看服务日志后重试",
        }
        response = exc.get_response()
        response.set_data(app.json.dumps({"error": messages.get(exc.code, "请求失败，请稍后重试")}))
        response.content_type = "application/json"
        return response

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return data

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/accounts")
    def accounts():
        return jsonify(accounts=[public_account(row) for row in store.list()], queue=service.settings())

    @app.get("/api/token-monitor")
    def token_monitor_status():
        return jsonify(service.token_monitor.status())

    @app.post("/api/token-monitor")
    def configure_token_monitor():
        return jsonify(service.token_monitor.configure(body()))

    @app.post("/api/accounts/<int:account_id>/oauth/start")
    def start_oauth(account_id):
        data = body()
        if set(data) - {"proxy"}:
            raise ValueError("授权请求仅支持 proxy 字段")
        return jsonify(service.oauth.start(account_id, data.get("proxy"))), 202

    @app.post("/api/accounts/oauth/export")
    def export_oauth():
        data = body()
        ids = data.get("account_ids")
        if (not isinstance(ids, list) or not ids or len(ids) > 5000
                or any(type(i) is not int or i < 1 for i in ids)):
            raise ValueError("account_ids 必须是包含 1–5000 项的正整数数组")
        with service.lock:
            rows = [store.get(account_id) for account_id in dict.fromkeys(ids)]
            if any(row is None for row in rows):
                raise ValueError("选中账号已不存在，请刷新列表")
            if any(row["id"] in service.jobs for row in rows):
                raise ValueError("账号正在排队或执行，请完成任务后导出")
            content, name, mimetype = build_export(rows, data.get("format"), include_proxy=data.get("include_proxy", True))
        return send_file(io.BytesIO(content), mimetype=mimetype, as_attachment=True, download_name=name)

    @app.post("/api/accounts/<int:account_id>/oauth/phone")
    def submit_oauth_phone(account_id):
        data = body()
        if set(data) != {"kind", "value", "request_id"}:
            raise ValueError("请提供 kind、value 和 request_id 字段")
        service.submit_oauth_phone(account_id, data["kind"], data["value"], data["request_id"])
        return jsonify(ok=True)

    @app.post("/api/accounts/<int:account_id>/oauth/phone/cancel")
    def cancel_oauth_phone(account_id):
        data = body()
        if set(data) != {"request_id"} or not isinstance(data["request_id"], str):
            raise ValueError("请提供 request_id 字段")
        service.cancel_oauth_phone(account_id, data["request_id"])
        return jsonify(ok=True)

    @app.post("/api/accounts/import")
    def import_accounts():
        return jsonify(imported=store.import_accounts(parse_import(body())))

    @app.post("/api/accounts/delete")
    def delete_accounts():
        ids = body().get("account_ids")
        if not isinstance(ids, list) or not ids or len(ids) > 5000 or any(type(i) is not int or i < 1 for i in ids):
            raise ValueError("account_ids 必须是包含 1–5000 项的正整数数组")
        return jsonify(deleted=service.delete_accounts(ids))

    @app.post("/api/tasks")
    def enqueue():
        data = body()
        ids = data.get("account_ids")
        if not isinstance(ids, list) or not ids or len(ids) > 5000 or any(type(i) is not int or i < 1 for i in ids):
            raise ValueError("account_ids 必须是正整数数组")
        proxy = data.get("proxy")
        if proxy is not None:
            proxy = normalize_proxy(proxy)
        started, skipped = [], []
        for account_id in dict.fromkeys(ids):
            try:
                started.append(service.enqueue(account_id, data.get("mode", "reset"), proxy))
            except ValueError as exc:
                skipped.append({"id": account_id, "error": str(exc)})
        return jsonify(started=started, skipped=skipped), 202

    @app.post("/api/accounts/<int:account_id>/otp")
    def submit_otp(account_id):
        service.submit_otp(account_id, body().get("code"))
        return jsonify(ok=True)

    @app.post("/api/accounts/<int:account_id>/stop")
    def stop_account_task(account_id):
        data = body()
        if set(data) != {"run_id"}:
            raise ValueError("请提供当前任务的 run_id")
        return jsonify(service.stop(account_id, data["run_id"])), 202

    @app.post("/api/accounts/<int:account_id>/email")
    def change_account_email(account_id):
        data = body()
        if set(data) - {"new_email", "proxy"} or "new_email" not in data:
            raise ValueError("请提供 new_email 字段")
        proxy = data.get("proxy")
        if proxy is not None:
            proxy = normalize_proxy(proxy)
        result = service.enqueue(account_id, "email", proxy, new_email=data["new_email"])
        return jsonify(result), 202

    @app.post("/api/accounts/<int:account_id>/email/cancel")
    def cancel_account_email(account_id):
        service.cancel_email(account_id)
        return jsonify(ok=True)

    @app.get("/api/accounts/<int:account_id>/proxy")
    def account_proxy(account_id):
        row = store.get(account_id)
        if not row:
            return jsonify(error="账号不存在"), 404
        return jsonify(proxy=row.get("proxy") or "")

    @app.post("/api/accounts/<int:account_id>/proxy")
    def save_account_proxy(account_id):
        data = body()
        if set(data) != {"proxy"}:
            raise ValueError("请提供 proxy 字段，留空表示直连")
        return jsonify(proxy=service.set_proxy(account_id, data["proxy"]))

    @app.post("/api/accounts/<int:account_id>/proxy/test")
    def test_account_proxy(account_id):
        if not store.get(account_id):
            return jsonify(error="账号不存在"), 404
        data = body()
        if set(data) != {"proxy"}:
            raise ValueError("请提供 proxy 字段，留空测试直连")
        return jsonify(check_proxy(normalize_proxy(data["proxy"])))

    @app.get("/api/accounts/<int:account_id>/log")
    def task_log(account_id):
        if not store.get(account_id):
            return jsonify(error="账号不存在"), 404
        path = service.log_dir / f"{account_id}.log"
        if path.exists():
            with path.open("rb") as handle:
                handle.seek(max(0, path.stat().st_size - 64000))
                text = handle.read().decode("utf-8", errors="replace")
        else:
            text = "尚无日志"
        return jsonify(log=text)

    @app.get("/api/accounts/<int:account_id>/credentials")
    def credentials(account_id):
        row = store.get(account_id)
        if not row:
            return jsonify(error="账号不存在"), 404
        return jsonify({k: row.get(k) for k in ("email", "password", "access_token", "totp_secret", "pending")})

    @app.get("/api/accounts/<int:account_id>/totp-code")
    def totp_code(account_id):
        row = store.get(account_id)
        if not row:
            return jsonify(error="账号不存在"), 404
        if row.get("status") in {"queued", "running", "awaiting_otp"}:
            raise ValueError("2FA 正在修改，请等待完成后查看验证码")
        secret = row.get("totp_secret")
        if not secret:
            raise ValueError("账号暂无已启用的 2FA 密钥")
        import pyotp
        totp = pyotp.TOTP(secret)
        now = time.time()
        return jsonify(code=totp.at(now), expires_at=(int(now // totp.interval) + 1) * totp.interval)

    @app.post("/api/accounts/export")
    def export_accounts():
        ids = body().get("account_ids")
        if not isinstance(ids, list) or any(type(i) is not int for i in ids):
            raise ValueError("account_ids 必须是整数数组")
        selected = set(ids)
        rows = [row for row in store.list() if row["id"] in selected]
        return jsonify(accounts=[{k: row.get(k) for k in ("email", "password", "access_token", "totp_secret", "proxy", "pending")} for row in rows])

    return app


def main():
    parser = argparse.ArgumentParser(description="ChatGPT 2FA 独立管理工具")
    parser.add_argument("--host", default=os.environ.get("TWOFA_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("TWOFA_PORT", "18680")))
    args = parser.parse_args()
    app = create_app()
    print(f"WebUI: http://{args.host}:{args.port}")
    # Exactly one process owns the in-memory queue and startup recovery.
    try:
        app.run(host=args.host, port=args.port, debug=False, use_reloader=False, threaded=True)
    finally:
        app.extensions["twofa_service"].close()


if __name__ == "__main__":
    main()
