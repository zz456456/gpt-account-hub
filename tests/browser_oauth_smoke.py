"""Optional dashboard UI check; all OAuth HTTP exchanges use fake responses."""
import json
import tempfile
import threading
import zipfile
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from app import create_app
from tests.fakes import SECRET, Response
from tests.test_oauth import ProtocolSession, token_response


def main():
    with tempfile.TemporaryDirectory() as temporary:
        app = create_app(temporary, workers=1)
        service = app.extensions["twofa_service"]
        store = app.extensions["twofa_store"]
        server = make_server("127.0.0.1", 0, app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        sessions = []
        def create_session(**kwargs):
            email = kwargs["fingerprint_seed"].split(":", 1)[1]
            session = ProtocolSession(token_response(email))
            if email == "phone@example.test":
                session.need_phone = True
                session.phone_send_results = [Response({"error":{"code":"phone_max_usage_exceeded"}}, 403)]
                session.phone_validate_results = [Response({"error":{"code":"wrong_phone_otp_code"}}, 400)]
            sessions.append(session)
            return session
        try:
            with patch("service.BrowserSession", side_effect=create_session), patch("protocol.codex_oauth.request_sentinel_token", return_value={}), patch("protocol.codex_oauth.build_sentinel_header", return_value=("sentinel", None)), sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel="chrome", headless=True)
                page = browser.new_page(viewport={"width":1280, "height":1000})
                errors, popups = [], []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("popup", lambda popup: popups.append(popup))
                page.goto(f"http://127.0.0.1:{server.server_port}")
                page.wait_for_selector("#connection.online")
                page.locator("#import-text").fill(f"oauth@example.test----password----{SECRET}")
                page.locator("#import").click()
                page.wait_for_selector("button[data-action=oauth]")
                assert page.locator("#export-oauth").is_disabled()
                assert page.locator("#oauth-dialog").count() == 0
                assert page.locator("#oauth-callback").count() == 0
                with page.expect_response(lambda response: response.url.endswith('/api/tasks') and response.request.method == 'POST') as queued:
                    page.locator("button[data-action=oauth]").click()
                assert len(queued.value.json()["started"]) == 1
                service.executor.submit(lambda: None).result(timeout=5)
                page.locator("#refresh").click()
                page.wait_for_selector(".oauth-status.ready")
                assert len(sessions) == 1 and sessions[0].token_count == 1
                assert not popups
                assert page.url.startswith(f"http://127.0.0.1:{server.server_port}")
                account_id = store.list()[0]["id"]
                store.set_proxy(account_id, "http://proxy-user:proxy-password@proxy.example.test:8080")
                page.locator("#select-all").check()
                assert page.locator("#oauth-export-format").input_value() == "sub2api"
                assert page.locator("#oauth-include-proxy").is_checked()
                with page.expect_download() as download:
                    page.locator("#export-oauth").click()
                result = download.value
                assert result.suggested_filename == "sub2api-accounts.json"
                payload = json.loads(Path(result.path()).read_text(encoding="utf-8"))
                assert payload["accounts"][0]["credentials"]["refresh_token"] == "oauth-refresh-token-private"
                assert payload["proxies"][0]["host"] == "proxy.example.test"
                assert payload["proxies"][0]["username"] == "proxy-user"
                assert payload["proxies"][0]["password"] == "proxy-password"
                assert payload["accounts"][0]["proxy_key"] == payload["proxies"][0]["proxy_key"]
                page.locator('#oauth-include-proxy').uncheck()
                with page.expect_download() as download:
                    page.locator('#export-oauth').click()
                without_proxy = json.loads(Path(download.value.path()).read_text(encoding='utf-8'))
                assert without_proxy['proxies'] == []
                assert 'proxy_key' not in without_proxy['accounts'][0]
                assert 'proxy-password' not in json.dumps(without_proxy)
                page.locator("#oauth-export-format").select_option("cpa")
                assert not page.locator('#oauth-include-proxy').is_visible()
                with page.expect_download() as download:
                    page.locator("#export-oauth").click()
                assert download.value.suggested_filename.endswith(".json")
                assert json.loads(Path(download.value.path()).read_text())["type"] == "codex"
                page.reload()
                page.wait_for_selector(".oauth-status.ready")
                assert store.list()[0]["oauth"]["refresh_token"] == "oauth-refresh-token-private"
                page.locator("#import-text").fill(f"second@example.test----password----{SECRET}")
                page.locator("#import").click()
                page.wait_for_function("document.querySelectorAll('button[data-action=oauth]').length === 2")
                page.locator("#select-all").check()
                with page.expect_response(lambda response: response.url.endswith('/api/tasks') and response.request.method == 'POST') as queued:
                    page.locator("#oauth-selected").click()
                assert len(queued.value.json()["started"]) == 2
                service.executor.submit(lambda: None).result(timeout=5)
                page.locator("#refresh").click()
                page.wait_for_function("document.querySelectorAll('.oauth-status.ready').length === 2")
                assert len(sessions) == 3
                assert all(session.token_count == 1 and session.closed for session in sessions)
                assert not popups
                page.locator("#select-all").check()
                page.locator("#oauth-export-format").select_option("cpa")
                with page.expect_download() as download:
                    page.locator("#export-oauth").click()
                assert download.value.suggested_filename == "cpa-auth-files.zip"
                with zipfile.ZipFile(download.value.path()) as archive:
                    assert len(archive.namelist()) == 2
                    assert {json.loads(archive.read(name))["email"] for name in archive.namelist()} == {"oauth@example.test", "second@example.test"}
                for width in (320, 390, 768, 1024, 1280):
                    page.set_viewport_size({"width":width, "height":900})
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    assert page.locator("#export-oauth").is_visible()
                    assert page.locator("button[data-action=oauth]").first.is_visible()
                preview = Path("dist/oauth-protocol-preview.png")
                preview.parent.mkdir(exist_ok=True)
                page.locator(".list-panel").screenshot(path=str(preview))
                page.locator("#import-text").fill(f"phone@example.test|password|{SECRET}")
                page.locator("#import").click()
                page.wait_for_function("document.querySelectorAll('button[data-action=oauth]').length === 3")
                phone_id = next(row["id"] for row in store.list() if row["email"] == "phone@example.test")
                page.locator(f'button[data-action=oauth][data-id="{phone_id}"]').click()
                phone_button = page.locator(f'button[data-action=phone-input][data-id="{phone_id}"]')
                phone_button.wait_for()
                assert phone_button.inner_text() == '输入手机号'
                phone_button.click()
                page.locator('#phone-input').fill('+123')
                assert not page.locator('#phone-input').evaluate('(input) => input.checkValidity()')
                assert '填写手机号' in page.locator('#phone-steps [aria-current]').inner_text()
                page.locator('#submit-phone').click()
                assert page.locator('#phone-error').is_visible()
                for width in (320, 390, 768, 1280):
                    page.set_viewport_size({"width":width, "height":900})
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                    assert page.locator('#submit-phone').is_visible()
                page.set_viewport_size({"width":390, "height":900})
                page.locator('#phone-input').fill('14155552671')
                assert page.locator('#phone-input').input_value() == '+14155552671'
                page.locator('#submit-phone').click()
                page.wait_for_function('!document.querySelector("#phone-dialog").open')
                page.wait_for_function('Array.from(document.querySelectorAll("button[data-action=phone-input]")).some(b => b.textContent === "重新输入手机号")')
                phone_button.click()
                assert '使用上限' in page.locator('#phone-hint').inner_text()
                assert page.locator('#phone-input').input_value() == ''
                page.locator('#phone-input').fill('14155552672')
                assert page.locator('#phone-input').input_value() == '+14155552672'
                page.locator('#submit-phone').click()
                page.wait_for_function('!document.querySelector("#phone-dialog").open')
                page.wait_for_function('Array.from(document.querySelectorAll("button[data-action=phone-input]")).some(b => b.textContent === "输入短信验证码")')
                phone_button.click()
                assert '短信验证' in page.locator('#phone-steps [aria-current]').inner_text()
                assert page.locator('#phone-dialog').evaluate('el => el.scrollWidth <= el.clientWidth')
                page.locator('#phone-input').fill('654321')
                page.locator('#submit-phone').click()
                page.wait_for_function('!document.querySelector("#phone-dialog").open')
                page.wait_for_function('document.body.textContent.includes("短信验证码无效或已过期")')
                phone_button.click()
                page.locator('#phone-input').fill('123456')
                page.locator('#submit-phone').click()
                page.wait_for_function('!document.querySelector("#phone-dialog").open')
                service.executor.submit(lambda: None).result(timeout=5)
                page.locator('#refresh').click()
                page.wait_for_function("document.querySelectorAll('.oauth-status.ready').length === 3")
                assert store.get(phone_id)['oauth_status'] == 'authorized'
                assert sessions[-1].token_count == 1 and sessions[-1].closed
                assert not popups
                page.locator(f'button[data-action=oauth][data-id="{phone_id}"]').click()
                phone_button.wait_for()
                page.locator(f'button[data-action=cancel-phone][data-id="{phone_id}"]').click()
                service.executor.submit(lambda: None).result(timeout=5)
                assert '已取消' in store.get(phone_id)['oauth_error']
                assert store.get(phone_id)['oauth']
                page.locator('#refresh').click()
                page.locator(f'button[data-action=oauth][data-id="{phone_id}"]').click()
                stop_button = page.locator(f'button[data-action=stop][data-id="{phone_id}"]')
                stop_button.wait_for()
                for width in (320, 390, 1280):
                    page.set_viewport_size({"width":width, "height":900})
                    assert stop_button.is_visible()
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                stop_button.click()
                service.executor.submit(lambda: None).result(timeout=5)
                page.locator('#refresh').click()
                page.wait_for_function('document.body.textContent.includes("任务已停止")')
                assert store.get(phone_id)['status'] == 'stopped'
                assert store.get(phone_id)['oauth']
                assert not service.jobs and not service.codes and not service.stop_events
                assert page.locator('button[data-action=stop]').count() == 0
                assert page.locator(f'button[data-action=oauth][data-id="{phone_id}"]').is_enabled()
                assert not errors, errors
                browser.close()
                print("Protocol OAuth UI passed: single/batch, phone entry, SMS retry, cancel/stop, persistence, exports, mobile layout")
        finally:
            server.shutdown()
            server.server_close()
            service.close()
            thread.join(3)


if __name__ == "__main__":
    main()
