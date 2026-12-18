import json
from types import SimpleNamespace
from curl_cffi.requests import Cookies
SECRET="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
EMAIL="reset@example.test"
class Response:
    def __init__(self, data=None, status=200):
        self.data, self.status_code = data, status
        self.text, self.headers = json.dumps(data), {}
        self.url = "https://chatgpt.com/"

    def json(self):
        return self.data

    def raise_for_status(self):
        if self.status_code >= 400:
            error = RuntimeError(f"HTTP {self.status_code}")
            error.response = self
            raise error

class Server:
    device_id, proxy = "test-device", ""

    def __init__(self):
        self.enabled, self.factor = True, "old-factor"
        self.cookie_authenticated = False
        self.session = SimpleNamespace(cookies=Cookies())
        self.calls = []
        self.fail_activate = self.disable_timeout = self.reject_disable = False
        self.logout_timeout = False
        self.logout_status = 204

    def fingerprint_summary_text(self):
        return "test"

    def navigator_language(self):
        return "zh-CN"

    def get_chatgpt_headers(self, **kwargs):
        return {}

    get_auth_navigate_headers = get_chatgpt_headers

    def get(self, url, **kwargs):
        if "/authorize/continue" in url:
            self.cookie_authenticated = True
            self.session.cookies.set("__Secure-next-auth.session-token","cookie-login",domain=".chatgpt.com",path="/",secure=True)
        if url.endswith("/mfa_info"):
            assert self.cookie_authenticated
            assert kwargs["headers"]["authorization"] == "Bearer fresh-token"
            return Response({"mfa_enabled": self.enabled, "mfa_enabled_v2": self.enabled,
                             "native_default_factor_id": self.factor if self.enabled else None,
                             "factors": {"totp": [{"id": self.factor, "factor_type": "totp",
                                                   "is_recovery": False}] if self.enabled else []}})
        return Response({})

    def post(self, url, **kwargs):
        name = url.rsplit("/", 1)[-1]
        self.calls.append(name)
        body = json.loads(kwargs["data"])
        assert self.cookie_authenticated
        assert kwargs["headers"]["authorization"] == "Bearer fresh-token"
        if name == "logout_all":
            assert self.enabled and self.factor == "new-factor"
            assert body == {}
            assert kwargs["allow_redirects"] is False
            if self.logout_timeout:
                raise TimeoutError("response lost")
            return Response({"success":self.logout_status == 200},self.logout_status)
        if name == "disable_in_house":
            assert body == {"factor_id": "old-factor"}
            if self.reject_disable:
                return Response({"error": "denied"}, 403)
            self.enabled = False
            if self.disable_timeout:
                raise TimeoutError("response lost")
            return Response(status=204)
        if name == "enroll":
            assert not self.enabled
            assert body == {"factor_type": "totp"}
            return Response({"secret": SECRET, "session_id": "enrollment",
                             "factor": {"id": "new-factor"}})
        if name == "activate_enrollment":
            assert body["session_id"] == "enrollment"
            assert body["factor_type"] == "totp" and len(body["code"]) == 6
            if self.fail_activate:
                return Response({"success": False}, 500)
            self.enabled, self.factor = True, "new-factor"
            return Response({"success": True})
        raise AssertionError(url)
