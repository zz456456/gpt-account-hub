"""Optional browser check: requires Playwright and local Chrome, not runtime dependencies."""
import json
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

# Run from the project root: python -m tests.browser_smoke
from app import create_app


def main():
    with tempfile.TemporaryDirectory() as temporary:
        app = create_app(temporary)
        server = make_server("127.0.0.1", 0, app, threaded=True)
        service = app.extensions["twofa_service"]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel="chrome", headless=True)
                context = browser.new_context(viewport={"width":1280,"height":1000}, permissions=["clipboard-read", "clipboard-write"])
                page = context.new_page()
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{server.server_port}")
                page.wait_for_selector("#connection.online")
                assert page.locator("#empty").is_visible()
                assert page.locator("#setup").count() == 0
                page.locator("#theme").click()
                page.reload()
                page.wait_for_selector("html.dark #connection.online")
                page.locator("#theme").click()
                page.locator("#help").click()
                assert page.locator("#guide").is_visible()
                page.locator("#close-guide").click()
                page.locator("#network").click()
                assert page.locator("#proxy").is_visible()
                page.locator("#network").click()
                assert page.locator("#auth").count() == 0
                assert page.locator('input[type=file]').count() == 0
                page.locator("#import-text").fill("demo@example.test----test-password----JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
                page.locator("#import").click()
                page.wait_for_selector("input[data-select]")
                assert page.locator(".account-table th").all_text_contents() == ["", "账号", "存活状态", "密码", "2FA", "套餐与额度", "操作"]
                password = page.locator(".account-password")
                assert password.inner_text() == "••••••••"
                for field, expected in (("email", "demo@example.test"), ("password", "test-password")):
                    button = page.locator(f"button[data-action=copy-{field}]")
                    button.click()
                    page.wait_for_selector(f"button[data-action=copy-{field}].copied")
                    assert page.evaluate("navigator.clipboard.readText()") == expected
                    assert expected not in page.locator("#notice").inner_text()
                assert password.inner_text() == "••••••••"
                page.locator("button[data-action=toggle-password]").click()
                assert password.inner_text() == "test-password"
                page.locator("button[data-action=toggle-password]").click()
                assert password.inner_text() == "••••••••"
                # Each account has a persistent proxy editor with inline errors.
                proxy_button = page.locator("button[data-action=proxy]")
                # An older backend can serve new JS while its new routes return HTML.
                proxy_url = f"http://127.0.0.1:{server.server_port}/api/accounts/1/proxy"
                page.route(proxy_url, lambda route: route.fulfill(status=404, content_type="text/html", body="<!doctype html><title>Not Found</title>"))
                proxy_button.click()
                page.wait_for_function("document.getElementById('notice').textContent.includes('接口尚未加载')")
                assert "重启" in page.locator("#notice").inner_text()
                assert "Unexpected token" not in page.locator("#notice").inner_text()
                assert not page.locator("#account-proxy-dialog").is_visible()
                page.unroute(proxy_url)
                proxy_button.click()
                page.wait_for_selector("#account-proxy-dialog[open]")
                assert page.locator("#account-proxy-email").inner_text() == "demo@example.test"
                test_url = proxy_url + "/test"
                pending_tests = []
                page.route(test_url, lambda route: pending_tests.append(route))
                draft = "http://proxy-user:proxy-password@127.0.0.1:7890"
                page.locator("#account-proxy").fill(draft)
                page.locator("#test-account-proxy").click()
                page.wait_for_function("document.getElementById('test-account-proxy').disabled")
                assert page.locator("#test-account-proxy").inner_text() == "测试中…"
                assert pending_tests[0].request.post_data_json == {"proxy":draft}
                pending_tests.pop().fulfill(json={"ok":True, "message":"代理连接成功", "ip":"203.0.113.10", "elapsed_ms":123})
                page.wait_for_function("document.getElementById('account-proxy-test-result').textContent.includes('203.0.113.10')")
                assert "123 ms" in page.locator("#account-proxy-test-result").inner_text()
                assert not page.locator("#test-account-proxy").is_disabled()
                assert app.extensions["twofa_store"].get(1)["proxy"] == ""
                page.locator("#test-account-proxy").click()
                page.wait_for_function("document.getElementById('test-account-proxy').disabled")
                pending_tests.pop().fulfill(json={"ok":False, "message":"连接超时（15 秒）", "elapsed_ms":15000})
                page.wait_for_selector('#account-proxy-test-result[data-state="error"]')
                assert "连接超时" in page.locator("#account-proxy-test-result").inner_text()
                # A result for an earlier address must not appear after editing.
                page.locator("#test-account-proxy").click()
                page.wait_for_function("document.getElementById('test-account-proxy').disabled")
                page.locator("#account-proxy").fill("http://127.0.0.1:7891")
                with page.expect_response(test_url):
                    pending_tests.pop().fulfill(json={"ok":True, "message":"旧结果", "ip":"203.0.113.11", "elapsed_ms":123})
                assert page.locator("#account-proxy-test-result").inner_text() == ""
                page.unroute(test_url)
                for width in (320, 390):
                    page.set_viewport_size({"width":width, "height":844})
                    assert page.locator("#test-account-proxy").is_visible()
                    assert page.locator("#account-proxy-dialog").evaluate("element => element.scrollWidth <= element.clientWidth")
                page.set_viewport_size({"width":1280, "height":1000})
                page.locator("#account-proxy").fill("invalid-proxy")
                page.locator("#save-account-proxy").click()
                page.wait_for_function("document.getElementById('account-proxy-error').textContent.includes('代理格式无效')")
                assert page.locator("#account-proxy-dialog").is_visible()
                saved_proxy = "socks5://proxy-user:proxy-password@127.0.0.1:1080"
                page.locator("#account-proxy").fill(saved_proxy)
                page.locator("#save-account-proxy").click()
                page.wait_for_selector("#account-proxy-dialog", state="hidden")
                page.wait_for_selector("button[data-action=proxy].configured")
                page.reload()
                page.wait_for_selector("#connection.online")
                proxy_button.click()
                page.wait_for_selector("#account-proxy-dialog[open]")
                assert page.locator("#account-proxy").input_value() == saved_proxy
                page.locator("#account-proxy").fill("http://127.0.0.1:7890")
                page.locator("#close-account-proxy").click()
                proxy_button.click()
                page.wait_for_selector("#account-proxy-dialog[open]")
                assert page.locator("#account-proxy").input_value() == saved_proxy
                page.locator("#clear-account-proxy").click()
                assert page.locator("#account-proxy").input_value() == ""
                page.locator("#save-account-proxy").click()
                page.wait_for_selector("#account-proxy-dialog", state="hidden")
                page.wait_for_function("!document.querySelector('button[data-action=proxy]').classList.contains('configured')")
                assert app.extensions["twofa_store"].get(1)["proxy"] == ""
                assert page.locator(".twofa-state").inner_text() == "已启用"
                page.locator("button[data-action=copy-secret]").click()
                page.wait_for_function("document.getElementById('notice').textContent === '2FA 密钥已复制'")
                assert page.evaluate("navigator.clipboard.readText()") == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
                page.locator("button[data-action=totp]").click()
                page.wait_for_selector("#totp-display:visible")
                assert len(page.locator("#totp-value").inner_text().replace(" ", "")) == 6
                assert "秒后刷新" in page.locator("#totp-countdown").inner_text()
                page.locator("#copy-totp").click()
                page.wait_for_function("document.getElementById('copy-totp').textContent === '已复制'")
                copied_code = page.evaluate("navigator.clipboard.readText()")
                assert copied_code == page.locator("#totp-value").inner_text().replace(" ", "")
                assert len(copied_code) == 6 and copied_code.isdigit()
                page.locator("#close-detail").click()
                preview = Path("dist/account-list-preview.png")
                preview.parent.mkdir(exist_ok=True)
                page.locator(".account-table-wrap").screenshot(path=str(preview))
                page.locator("#select-all").check()
                assert "1" in page.locator("#selected-count").inner_text()
                # Dismissing the destructive-operation confirmation submits no task.
                page.once("dialog",lambda dialog: dialog.dismiss())
                page.locator("#reset").click()
                assert app.extensions["twofa_store"].list()[0]["status"] == "idle"
                with patch.object(service, "enqueue", return_value={"accepted":True,"id":1}) as enqueue:
                    page.once("dialog",lambda dialog: dialog.accept())
                    page.locator("#reset").click()
                    page.wait_for_function("document.getElementById('notice').textContent.includes('已提交 1')")
                    enqueue.assert_called_once_with(1,"reset",None)
                page.locator("button[data-action=log]").click()
                page.wait_for_selector("#details[open]")
                assert "尚无日志" in page.locator("#detail-body").inner_text()
                page.locator("#close-detail").click()
                page.locator("#select-all").check()
                assert page.locator("#export").count() == 0
                store = app.extensions["twofa_store"]
                store.patch(1, None, status="success", logout_status="failed", logout_error="退出全部设备失败")
                page.locator("#refresh").click()
                page.wait_for_selector("button[data-action=logout]")
                assert "退出全部设备失败" in page.locator("#accounts").inner_text()
                with patch.object(service, "enqueue", return_value={"accepted":True,"id":1}) as retry:
                    page.once("dialog",lambda dialog: dialog.accept())
                    page.locator("button[data-action=logout]").click()
                    page.wait_for_function("document.getElementById('notice').textContent.includes('已提交 1')")
                    retry.assert_called_once_with(1,"logout",None)
                store.patch(1, None, logout_status="success", logout_error="")
                page.locator("#refresh").click()
                page.wait_for_selector("button[data-action=logout]", state="detached")
                assert page.locator(".logout-result").count() == 0
                assert page.locator("button[data-action=logout]").count() == 0
                for width in (320, 390, 640, 768, 921, 1024, 1280):
                    page.set_viewport_size({"width": width, "height": 844})
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    assert page.locator("button[data-action=copy-email]").is_visible()
                    assert page.locator("button[data-action=copy-password]").is_visible()
                    assert page.locator("button[data-action=delete]").is_visible()
                    assert page.locator("button[data-action=proxy]").is_visible()
                    # Additional row actions must stay on one line, including on phones.
                    assert page.locator(".row-tools").evaluate("""tools => {
                        const buttons = [...tools.querySelectorAll('button')];
                        const bounds = buttons.map(button => button.getBoundingClientRect());
                        return bounds.every(rect => Math.abs(rect.y - bounds[0].y) < 1)
                            && tools.scrollWidth <= tools.clientWidth;
                    }"""), f"Row actions overflow at {width}px"
                    if width >= 1200:
                        assert page.locator("#accounts tr").bounding_box()["height"] <= 82
                # Canceling either delete entry point leaves credentials intact.
                assert page.locator("#delete").is_disabled()
                page.once("dialog", lambda dialog: dialog.dismiss())
                page.locator("button[data-action=delete]").click()
                assert store.get(1) is not None
                page.locator("#select-all").check()
                page.once("dialog", lambda dialog: dialog.dismiss())
                page.locator("#delete").click()
                assert store.get(1) is not None
                # Busy accounts cannot be removed using either control.
                store.patch(1, None, status="running")
                page.locator("#refresh").click()
                page.wait_for_function("document.querySelector('button[data-action=delete]').disabled")
                assert page.locator("#delete").is_disabled()
                assert page.locator("button[data-action=proxy]").is_disabled()
                store.patch(1, None, status="success")
                page.locator("#refresh").click()
                page.wait_for_function("!document.querySelector('button[data-action=delete]').disabled")
                page.once("dialog", lambda dialog: dialog.accept())
                page.locator("button[data-action=delete]").click()
                page.wait_for_selector("#empty:visible")
                assert store.list() == []
                assert page.locator("#selected-count").inner_text() == "已选 0 个"
                assert page.locator("#delete").is_disabled()
                # Re-import and bulk-delete two accounts, including recovery data.
                page.locator("#import-text").fill("one@example.test----password----JBSWY3DPEHPK3PXP\ntwo@example.test----password----JBSWY3DPEHPK3PXP")
                page.locator("#import").click()
                page.wait_for_function("document.querySelectorAll('input[data-select]').length === 2")
                account_id = store.list()[0]["id"]
                # Saving one account's proxy leaves the other account direct.
                page.locator(f"button[data-action=proxy][data-id='{account_id}']").click()
                page.wait_for_selector("#account-proxy-dialog[open]")
                assert page.locator("#account-proxy").input_value() == ""
                page.locator("#account-proxy").fill("http://127.0.0.1:7890")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.locator("#save-account-proxy").click()
                page.wait_for_selector("#account-proxy-dialog", state="hidden")
                page.wait_for_selector(f"button[data-action=proxy][data-id='{account_id}'].configured")
                assert store.get(account_id)["proxy"] == "http://127.0.0.1:7890"
                assert store.list()[1]["proxy"] == ""
                store.patch(account_id, None, pending={"secret":"JBSWY3DPEHPK3PXP", "session_id":"pending"})
                service.log(account_id, "delete this log")
                page.locator("#refresh").click()
                page.wait_for_function("document.querySelector('#accounts').textContent.includes('待恢复')")
                page.locator("#select-all").check()
                confirmations = []
                def confirm_delete(dialog):
                    confirmations.append(dialog.message)
                    dialog.accept()
                page.once("dialog", confirm_delete)
                page.locator("#delete").click()
                page.wait_for_selector("#empty:visible")
                assert "2 个账号" in confirmations[0] and "恢复材料" in confirmations[0]
                assert store.list() == []
                assert not (service.log_dir / f"{account_id}.log").exists()
                page.reload()
                page.wait_for_selector("#connection.online")
                assert page.locator("#empty").is_visible()
                assert not errors, errors
                browser.close()
                print("Browser passed: layout, credentials, TOTP, reset, logs, mobile, deletion, independent proxy editing, validation, cancellation, clearing, persistence")
        finally:
            server.shutdown()
            server.server_close()
            service.close()
            thread.join(3)


if __name__ == "__main__":
    main()
