"""Exercise the real email task queue and OTP UI against a fake remote service."""
import json
import tempfile
import threading
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from app import create_app
from tests.fakes import Response, SECRET


class EmailServer:
    def __init__(self):
        self._chatgpt_auth_config = {"auth0ClientId":"web-client"}
        self.timeout = False
        self.calls = []

    def get_chatgpt_headers(self, **kwargs):
        return {}

    def get(self, url, **kwargs):
        return Response({"eligible":True,"eligibility_type":"password"})

    def post(self, url, **kwargs):
        body = json.loads(kwargs["data"])
        self.calls.append(url.rsplit("/", 1)[-1])
        if url.endswith("/verify"):
            if self.timeout:
                raise TimeoutError()
            if body["code"] != "123456":
                return Response({"detail":"invalid code"},422)
        return Response(None)


def main():
    with tempfile.TemporaryDirectory() as temporary:
        app = create_app(temporary, workers=1)
        store, service = app.extensions["twofa_store"], app.extensions["twofa_service"]
        store.import_accounts([{"email":"old@example.test", "password":"password", "totp_secret":SECRET}])
        remote = EmailServer()
        web = make_server("127.0.0.1",0,app,threaded=True)
        thread = threading.Thread(target=web.serve_forever,daemon=True)
        thread.start()
        def login(session, email, **kwargs):
            assert kwargs == {"reauthenticate":True}
            return {"accessToken":"fresh", "user":{"email":email,"id":"user-original"}}
        try:
            with patch("service.BrowserSession", return_value=remote), patch("service.close_browser_session"), patch("service.login_for_token", side_effect=login), sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel="chrome",headless=True)
                page = browser.new_page(viewport={"width":1280,"height":1000})
                errors = []
                page.on("pageerror",lambda error: errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{web.server_port}")
                page.wait_for_selector("#connection.online")
                page.locator('[data-action="email"]').click()
                page.wait_for_selector("#email-dialog[open]")
                for width in (320,390,768,1280):
                    page.set_viewport_size({"width":width,"height":1000})
                    assert page.locator("#email-dialog").evaluate("element => element.scrollWidth <= element.clientWidth")
                    assert page.locator("#submit-email").is_visible()
                page.locator("#new-email").fill("old@example.test")
                page.locator("#submit-email").click()
                page.wait_for_function("document.getElementById('email-error').textContent.includes('不能与当前邮箱相同')")
                assert store.get(1)["email"] == "old@example.test"
                page.locator("#new-email").fill("new@example.test")
                page.locator("#submit-email").click()
                page.wait_for_selector("#email-dialog",state="hidden")
                page.wait_for_selector('[data-action="otp"]')
                assert "new@example.test" in page.locator("#accounts").inner_text()
                assert page.locator('[data-action="email"]').is_disabled()
                assert store.get(1)["email"] == "old@example.test"
                def enter_code(code):
                    page.locator('[data-action="otp"]').click()
                    page.wait_for_selector('#phone-dialog[data-kind="email"][open]')
                    assert page.locator('#phone-steps').is_hidden()
                    assert page.locator('#phone-input').input_value() == ""
                    page.locator('#phone-input').fill(code)
                    page.locator('#submit-phone').click()
                    page.wait_for_selector('#phone-dialog', state='hidden')
                page.locator('[data-action="otp"]').click()
                assert "new@example.test" in page.locator('#phone-hint').inner_text()
                page.locator('#phone-input').fill('12')
                page.locator('#submit-phone').click()
                assert page.locator('#phone-error').is_visible()
                page.locator('#later-phone').click()
                enter_code('111111')
                page.wait_for_function("document.getElementById('accounts').textContent.includes('验证码无效')")
                enter_code('123456')
                page.wait_for_function("document.querySelector('.account-email').textContent === 'new@example.test'")
                assert store.get(1)["totp_secret"] == SECRET
                assert remote.calls == ["begin","verify","verify"]
                # Unknown verify results must be reconciled, never replayed.
                page.locator('[data-action="email"]').click()
                page.locator("#new-email").fill("second@example.test")
                remote.timeout = True
                page.locator("#submit-email").click()
                page.wait_for_selector('[data-action="otp"]')
                enter_code('123456')
                page.wait_for_function("document.querySelector('[data-action=email]').textContent.includes('核对换绑')")
                assert store.get(1)["email"] == "new@example.test"
                assert page.locator('[data-action="reset"]').is_disabled()
                before = list(remote.calls)
                page.locator('[data-action="email"]').click()
                assert page.locator("#new-email").input_value() == "second@example.test"
                assert page.locator("#new-email").get_attribute("readonly") is not None
                page.locator("#submit-email").click()
                page.wait_for_function("document.querySelector('.account-email').textContent === 'second@example.test'")
                assert remote.calls == before
                # Cancel only while waiting for OTP; target is not committed.
                remote.timeout = False
                page.locator('[data-action="email"]').click()
                page.locator("#new-email").fill("cancelled@example.test")
                page.locator("#submit-email").click()
                page.wait_for_selector('[data-action="cancel-email"]')
                page.locator('[data-action="cancel-email"]').click()
                page.wait_for_function("document.getElementById('accounts').textContent.includes('邮箱换绑已取消')")
                assert store.get(1)["email"] == "second@example.test"
                assert store.get(1)["email_change"] is None
                assert not errors, errors
                browser.close()
                print("Email browser passed: validation, OTP retry, identity update, uncertain result reconciliation, cancellation, mobile dialog")
        finally:
            service.close()
            web.shutdown()
            thread.join()
            web.server_close()


if __name__ == "__main__":
    main()
