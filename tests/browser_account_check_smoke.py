"""Optional Chrome check of single/bulk account checks using fake HTTP responses."""
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from app import create_app
from tests.fakes import Response, SECRET


class CheckSession:
    def __init__(self, email):
        self.email = email
        self.fail_plan = False
        self.fail_usage = False

    def get_chatgpt_headers(self, **kwargs):
        return {}

    def get(self, url, **kwargs):
        if url.endswith('/wham/usage'):
            if self.fail_usage:
                return Response({}, 503)
            return Response({'rate_limit': {
                'primary_window': {'used_percent': 25, 'limit_window_seconds': 18000,
                                   'reset_at': 1900000000},
                'secondary_window': {'used_percent': 100, 'limit_window_seconds': 604800,
                                     'reset_at': 1900604800},
            }})
        if url.endswith('/me'):
            if kwargs['headers']['authorization'] == 'Bearer expired-token':
                return Response({}, 401)
            return Response({'id': 'user-' + self.email, 'email': self.email})
        if url.endswith('/accounts/check/v4-2023-04-27'):
            if self.fail_plan:
                return Response({}, 503)
            return Response({'accounts': {'default': {
                'account': {'plan_type': 'plus', 'account_id': self.email},
                'entitlement': {'has_active_subscription': True, 'expires_at': '2027-01-01T00:00:00Z',
                                'renews_at': '2027-01-01T00:00:00Z'},
            }, 'team': {
                'account': {'plan_type': 'team', 'name': 'Example Team'},
                'entitlement': {'has_active_subscription': True},
            }, 'another-team': {
                'account': {'plan_type': 'team', 'name': 'Other Team'},
                'entitlement': {'has_active_subscription': True},
            }, 'later': {
                'account': {'plan_type': 'plus'},
                'entitlement': {'has_active_subscription': True, 'expires_at': '2028-01-01T00:00:00Z'},
            }}})
        raise AssertionError(url)


def main():
    with tempfile.TemporaryDirectory() as temporary:
        app = create_app(temporary, workers=1)
        service, store = app.extensions['twofa_service'], app.extensions['twofa_store']
        store.import_accounts([dict(email=f'check{i}@example.test', password='password-private',
                                    totp_secret=SECRET, access_token='expired-token' if i == 1 else 'saved-token')
                               for i in (1, 2)])
        sessions = []
        fail_plan = False
        fail_usage = False

        def factory(**kwargs):
            session = CheckSession(kwargs['fingerprint_seed'].split(':', 1)[1])
            session.fail_plan = fail_plan
            session.fail_usage = fail_usage
            sessions.append(session)
            return session

        server = make_server('127.0.0.1', 0, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with patch('service.BrowserSession', side_effect=factory), patch('service.close_browser_session'), patch(
                'service.login_for_token', side_effect=lambda session, email: {'accessToken': 'fresh-token', 'user': {'email': email}}
            ) as login, sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel='chrome', headless=True)
                page = browser.new_page(viewport={'width': 1280, 'height': 1000})
                errors = []
                page.on('pageerror', lambda error: errors.append(str(error)))
                page.goto(f'http://127.0.0.1:{server.server_port}')
                page.wait_for_selector('#connection.online')
                assert page.locator('#total-count').inner_text() == '2'
                assert page.locator('#unknown-count').inner_text() == '2'
                assert page.locator('#liveness-selected').is_disabled()
                assert page.locator('#subscription-selected').is_disabled()
                assert page.locator('.liveness-col button[data-action=liveness]').count() == 2
                assert page.locator('.subscription-col button[data-action=subscription]').count() == 2
                assert page.locator('.operations-col button[data-action=liveness], .operations-col button[data-action=subscription]').count() == 0

                def submit(selector, mode, count):
                    with page.expect_response(lambda response: response.url.endswith('/api/tasks') and response.request.method == 'POST') as queued:
                        page.locator(selector).click()
                    assert queued.value.request.post_data_json['mode'] == mode
                    assert len(queued.value.json()['started']) == count
                    service.executor.submit(lambda: None).result(timeout=5)
                    page.locator('#refresh').click()

                submit('button[data-action=liveness][data-id="1"]', 'liveness', 1)
                page.wait_for_function("document.querySelector('[data-id=\"1\"][data-action=liveness]').closest('.account-checks').textContent.includes('存活')")
                assert page.locator('#valid-count').inner_text() == '1'
                login.assert_called_once()
                assert store.get(1)['access_token'] == 'fresh-token'
                page.locator('#select-all').check()
                submit('#liveness-selected', 'liveness', 2)
                page.wait_for_function("document.querySelectorAll('.check-status.valid').length === 2")
                assert page.locator('#valid-count').inner_text() == '2'
                login.assert_called_once()

                page.locator('#select-all').check()
                submit('#subscription-selected', 'subscription', 2)
                page.wait_for_function("document.querySelectorAll('.subscription-result').length === 2")
                details = page.locator('.subscription-result').first
                assert 'Plus' in details.inner_text() and 'Team' in details.inner_text()
                assert '订阅：' not in details.inner_text()
                assert '续费：' not in details.inner_text()
                assert '查询时间：' not in details.inner_text()
                assert 'Example Team' not in details.inner_text()
                assert '2027' in details.inner_text()
                assert '2028' in details.inner_text()
                assert details.locator('.subscription-plan').count() == 3
                assert sorted(details.locator('.plan-name').all_text_contents()) == ['Plus', 'Plus', 'Team']
                assert '未提供' in details.inner_text()
                details.locator('.quota-heading').first.click()
                assert '5 小时剩余：75%' in details.inner_text()
                assert '每周剩余：0%' in details.inner_text()
                assert details.locator('.quota-reset').count() == 6
                assert details.locator('.quota-window.low').count() == 3
                assert 'fresh-token' not in page.locator('body').inner_text()
                assert 'password-private' not in page.locator('body').inner_text()

                preview = Path('cache/account-check-desktop.png')
                preview.parent.mkdir(exist_ok=True)
                page.screenshot(path=str(preview), full_page=True)
                for width in (1440, 1280, 1200, 1024, 921, 768, 640, 390, 320):
                    page.set_viewport_size({'width': width, 'height': 844})
                    assert page.locator('button[data-action=liveness]').first.is_visible()
                    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
                page.screenshot(path='cache/account-check-mobile.png', full_page=True)
                fail_usage = True
                submit('button[data-action=subscription][data-id="1"]', 'subscription', 1)
                page.wait_for_function("document.body.textContent.includes('额度查询失败，请刷新重试')")
                failed_details = page.locator('.subscription-result').last
                assert '上次 Codex 额度' in failed_details.inner_text()
                failed_details.locator('.quota-heading').first.click()
                assert '5 小时剩余：75%' in failed_details.inner_text()
                assert store.get(1)['subscription_status'] == 'success'
                fail_usage = False
                fail_plan = True
                submit('button[data-action=subscription][data-id="1"]', 'subscription', 1)
                page.wait_for_function("document.body.textContent.includes('上次套餐：')")
                assert '套餐查询失败' in page.locator('.account-checks').last.inner_text()
                assert store.get(1)['liveness_status'] == 'valid'
                assert store.get(1)['subscription_status'] == 'failed'
                page.locator('#token-monitor-enabled').check()
                page.locator('#token-monitor-interval').fill('7')
                page.locator('#save-token-monitor').click()
                page.wait_for_function('document.querySelector("#token-monitor-status").textContent.includes("每 7 分钟")')
                page.wait_for_function('document.querySelectorAll(".monitor-check-time").length === 2')
                assert store.get(1)['liveness_check_source'] == 'scheduled'
                assert store.get(2)['liveness_check_source'] == 'scheduled'
                login.assert_called_once()
                page.locator('#token-monitor-interval').fill('13')
                page.locator('#refresh').click()
                assert page.locator('#token-monitor-interval').input_value() == '13'
                page.reload()
                page.wait_for_selector('#connection.online')
                assert page.locator('#account-settings').is_hidden()
                page.locator('#overview-toggle').click()
                assert page.locator('#account-settings').is_visible()
                assert page.locator('#token-monitor-enabled').is_checked()
                assert page.locator('#token-monitor-interval').input_value() == '7'
                for width in (320, 390, 768, 1280):
                    page.set_viewport_size({'width':width, 'height':900})
                    assert page.locator('#save-token-monitor').is_visible()
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                page.locator('#token-monitor-enabled').uncheck()
                page.locator('#token-monitor-interval').fill('17')
                page.locator('#save-token-monitor').click()
                page.wait_for_function('document.querySelector("#token-monitor-status").textContent.includes("已关闭")')
                assert store.get_setting('token_monitor')['interval_minutes'] == 17
                assert store.get_setting('token_monitor')['enabled'] is False
                def recover(session, email):
                    if email == 'check2@example.test':
                        raise RuntimeError('simulated login failure')
                    return {'accessToken':'recovered-token', 'user':{'email':email}}
                login.side_effect = recover
                with patch('service.task_sleep'):
                    current = store.get(1)
                    store.patch(1, current['run_id'], access_token='expired-token')
                    service.enqueue(1, 'token_check')
                    service.executor.submit(lambda: None).result(timeout=5)
                    assert store.get(1)['access_token'] == 'recovered-token'
                    assert store.get(1)['liveness_status'] == 'valid'
                    current = store.get(2)
                    store.patch(2, current['run_id'], access_token='expired-token')
                    service.enqueue(2, 'token_check')
                    service.executor.submit(lambda: None).result(timeout=5)
                    assert store.get(2)['liveness_status'] == 'invalid'
                page.locator('#refresh').click()
                page.wait_for_function('document.querySelector("#invalid-count").textContent === "1"')
                assert page.locator('#valid-count').inner_text() == '1'
                assert page.locator('.check-status.invalid').count() == 1
                assert '自动查活失败' in page.locator('body').inner_text()
                assert not errors, errors
                browser.close()
                print('Account check browser passed: manual/bulk, custom schedule, automatic recovery, invalid classification, mobile.')
        finally:
            server.shutdown()
            server.server_close()
            service.close()


if __name__ == '__main__':
    main()
