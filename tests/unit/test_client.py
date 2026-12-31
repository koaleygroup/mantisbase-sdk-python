from dataclasses import dataclass, field
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
import base64
import inspect
import json
import socket
import time
import unittest

from mantisbase_sdk import AuthStore, ClientResponseError, FileAuthStore, MantisBase, decode_jwt, decode_ws, encode_ws, token_expires_soon


def jwt_with_exp(exp: int) -> str:
    def b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{b64({'alg': 'none'})}.{b64({'exp': exp})}.sig"


def envelope(data, status=200, error=""):
    return {"status": status, "data": data, "error": error}


@dataclass
class Reply:
    """A response sent as is. Any other reply value is wrapped in the API envelope."""

    body: Any
    status: int = 200
    ctype: str = "application/json"


@dataclass
class Seen:
    method: str
    path: str
    query: dict
    body: Any
    headers: dict


def _parse_request_body(raw, ctype):
    if not raw:
        return None
    if ctype.startswith("multipart/form-data"):
        head = f"Content-Type: {ctype}\r\n\r\n".encode()
        parts = {}
        for part in BytesParser(policy=HTTP).parsebytes(head + raw).iter_parts():
            content = part.get_payload(decode=True)
            name = part.get_param("name", header="content-disposition")
            filename = part.get_filename()
            parts[name] = (filename, content, part.get_content_type()) if filename else content.decode()
        return parts
    if ctype == "application/json":
        return json.loads(raw)
    return raw


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def _handle(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        query = {k: v[0] if len(v) == 1 else v for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        body = _parse_request_body(raw, self.headers.get("Content-Type", ""))
        self.server.seen.append(Seen(self.command, url.path, query, body, dict(self.headers)))

        route = f"{self.command} {url.path}"
        if route in self.server.routes:
            reply = self.server.routes[route]
        else:
            self.server.unknown.append(route)
            reply = Reply(envelope({}, 404, f"unknown route {route}"), 404)
        if not isinstance(reply, Reply):
            reply = Reply(envelope(reply))
        payload = reply.body
        if not isinstance(payload, bytes):
            payload = (payload if isinstance(payload, str) else json.dumps(payload)).encode()
        self.send_response(reply.status)
        self.send_header("Content-Type", reply.ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _handle


def failure(status, message="nope"):
    return Reply(envelope({}, status, message), status)


class ServerTestCase(unittest.TestCase):
    """Runs a fake server that knows only the routes a test registers."""

    @classmethod
    def setUpClass(cls):
        cls.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        Thread(target=cls.httpd.serve_forever, args=(0.02,), daemon=True).start()
        host, port = cls.httpd.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        self.reset_server()
        self.addCleanup(lambda: self.assertEqual(self.httpd.unknown, [], "requests to unknown routes"))

    def reset_server(self):
        self.httpd.routes = {}
        self.httpd.seen = []
        self.httpd.unknown = []

    @property
    def seen(self):
        return self.httpd.seen

    def route(self, route, reply=None):
        method, path = route.split(" ")
        self.httpd.routes[f"{method} /api/v1{path}"] = {} if reply is None else reply

    def client(self, token=""):
        store = AuthStore()
        if token:
            store.save(token, {"id": "1"})
        return MantisBase(self.base, auth_store=store, timeout=5)


def services(mb):
    return {
        "client": mb,
        "auth": mb.auth("users"),
        "admins": mb.admins,
        "entity": mb.entity("posts"),
        "schemas": mb.schemas,
        "files": mb.files,
        "realtime": mb.realtime,
        "settings": mb.settings,
        "sys": mb.sys,
    }


@dataclass
class Case:
    call: str
    route: str
    args: tuple = ()
    kwargs: dict = field(default_factory=dict)
    query: dict = field(default_factory=dict)
    body: Any = None
    reply: Any = None
    result: Any = None


CREDS = ("a@example.com", "secret-pw")
LOGIN = {"identity": "a@example.com", "password": "secret-pw"}
EMAIL = {"email": "a@example.com"}
SESSION = {"token": "new-tok", "user": {"id": "2"}}
RECORD = {"id": "r1", "title": "t"}
PAGE = {"items": [RECORD], "items_count": 1, "limit": 5, "has_more": False, "cursor": None}
BATCH = {"items": [RECORD], "ok": 1, "failed": 0}
UPLOAD = ("a.png", b"\x89PNG\x00", "image/png")
IMAGE = Reply(b"\x89PNG\x00", ctype="image/png")
RULES = {"get": {"mode": "auth", "expr": ""}}
KEY = {"label": "cli"}
SCHEMA = {"name": "posts", "type": "base", "fields": [{"name": "title", "type": "string"}]}
CHANNEL = {"name": "room", "publish": "auth", "subscribe": "public"}
SETTINGS = {"orgName": "Acme"}
PROVIDER = {"name": "google", "client_id": "cid", "client_secret": "csecret"}
LINK = {"entity_name": "users", "provider_id": "p1"}
A = "/auth/users"

CASES = [
    Case("client.health", "GET /health", reply=Reply({"status": "OK"})),
    Case("client.metrics", "GET /metrics", reply=Reply("ok 1", ctype="text/plain")),

    Case("auth.verify", "GET /auth/verify"),
    Case("auth.methods", f"GET {A}/methods"),
    Case("auth.login", f"POST {A}/login", CREDS, body=LOGIN, reply=SESSION),
    Case("auth.auth_with_password", f"POST {A}/login", CREDS, body=LOGIN, reply=SESSION),
    Case("auth.request_otp", f"POST {A}/otp/request", ("a@example.com",), body=EMAIL),
    Case("auth.login_with_otp", f"POST {A}/otp/login", ("a@example.com", "123456"),
         body={**EMAIL, "otp": "123456"}, reply=SESSION),
    Case("auth.request_verification", f"POST {A}/verify-email/request", ("a@example.com",), body=EMAIL),
    Case("auth.confirm_verification", f"POST {A}/verify-email", ("v1",), body={"token": "v1"}),
    Case("auth.confirm_verification_from_link", f"GET {A}/verify-email", ("v1",),
         query={"token": "v1"}, reply=Reply("<html>ok</html>", ctype="text/html")),
    Case("auth.request_password_reset", f"POST {A}/password-reset/request", ("a@example.com",), body=EMAIL),
    Case("auth.confirm_password_reset", f"POST {A}/password-reset", ("t1", "secret-pw"),
         body={"token": "t1", "password": "secret-pw"}),
    Case("auth.refresh", f"POST {A}/refresh", reply=SESSION),
    Case("auth.logout", f"POST {A}/logout"),
    Case("auth.list_api_keys", f"GET {A}/api-keys"),
    Case("auth.list_api_keys", f"GET {A}/api-keys", kwargs={"user_id": "u 1"}, query={"user_id": "u 1"}),
    Case("auth.create_api_key", f"POST {A}/api-keys", (KEY,), body=KEY),
    Case("auth.delete_api_key", f"DELETE {A}/api-keys/k1", ("k1",)),
    Case("auth.oauth_providers", f"GET {A}/oauth/providers"),
    Case("auth.oauth_accounts", f"GET {A}/oauth/accounts"),
    Case("auth.oauth_link", f"POST {A}/oauth/link/google", ("google",)),
    Case("auth.oauth_unlink", f"DELETE {A}/oauth/link/google", ("google",)),

    Case("admins.login", "POST /sys/admins/login", CREDS, body=LOGIN, reply=SESSION),
    Case("admins.auth_with_password", "POST /sys/admins/login", CREDS, body=LOGIN, reply=SESSION),
    Case("admins.refresh", "POST /sys/admins/refresh", reply=SESSION),
    Case("admins.logout", "POST /sys/admins/logout"),
    Case("admins.setup", "POST /sys/admins/setup", (EMAIL,), body=EMAIL),
    Case("admins.list", "GET /sys/admins"),
    Case("admins.create", "POST /sys/admins", (EMAIL,), body=EMAIL),
    Case("admins.get", "GET /sys/admins/a1", ("a1",)),
    Case("admins.update", "PATCH /sys/admins/a1", ("a1", EMAIL), body=EMAIL),
    Case("admins.delete", "DELETE /sys/admins/a1", ("a1",)),

    Case("entity.get_list", "GET /entities/posts", reply=PAGE),
    Case("entity.get_list", "GET /entities/posts", reply=PAGE,
         kwargs={"limit": 5, "after": "c1", "filter": {"status": "live"}, "sort": "-created",
                 "fields": "id,title", "expand": "author"},
         query={"limit": "5", "after": "c1", "filter": '{"status": "live"}', "sort": "-created",
                "fields": "id,title", "expand": "author"}),
    Case("entity.get_list", "GET /entities/posts", kwargs={"filter": '{"a":1}'},
         query={"filter": '{"a":1}'}, reply=PAGE),
    Case("entity.list", "GET /entities/posts", kwargs={"limit": 5}, query={"limit": "5"}, reply=PAGE),
    Case("entity.get_full_list", "GET /entities/posts", kwargs={"sort": "title"},
         query={"limit": "100", "sort": "title"}, reply=PAGE, result=[RECORD]),
    Case("entity.get_one", "GET /entities/posts/a%20b%2Fc%3Fd%23e%25", ("a b/c?d#e%",),
         kwargs={"fields": "id,title"}, query={"fields": "id,title"}, reply=RECORD),
    Case("entity.get_one", "GET /entities/posts/r1", ("r1",), reply=RECORD),
    Case("entity.get_one", "GET /entities/posts/r1", ("r1",),
         kwargs={"fields": "title", "expand": "author"},
         query={"fields": "title", "expand": "author"}, reply=RECORD),
    Case("entity.create", "POST /entities/posts", ({"title": "t"},), body={"title": "t"}, reply=RECORD),
    Case("entity.create", "POST /entities/posts", ({"title": "t"},),
         kwargs={"files": {"image": UPLOAD}}, body={"title": "t", "image": UPLOAD}, reply=RECORD),
    Case("entity.update", "PATCH /entities/posts/r1", ("r1", {"title": "t"}), body={"title": "t"}, reply=RECORD),
    Case("entity.update", "PATCH /entities/posts/r1", ("r1", {"title": "t"}),
         kwargs={"files": {"image": UPLOAD}}, body={"title": "t", "image": UPLOAD}, reply=RECORD),
    Case("entity.delete", "DELETE /entities/posts/r1", ("r1",)),
    Case("entity.batch_create", "POST /batch/entities/posts", ([{"title": "t"}],),
         body=[{"title": "t"}], reply=BATCH),
    Case("entity.batch_update", "PATCH /batch/entities/posts", ([RECORD],), body=[RECORD], reply=BATCH),
    Case("entity.batch_delete", "DELETE /batch/entities/posts", (["r1"],), body=["r1"], reply=BATCH),

    Case("schemas.list", "GET /schemas"),
    Case("schemas.get", "GET /schemas/posts", ("posts",)),
    Case("schemas.create", "POST /schemas", (SCHEMA,), body=SCHEMA),
    Case("schemas.update", "PATCH /schemas/posts", ("posts", {"rules": RULES}), body={"rules": RULES}),
    Case("schemas.delete", "DELETE /schemas/posts", ("posts",)),
    Case("schemas.check_rule", "POST /rules/check", ("@auth.id != null",),
         body={"expr": "@auth.id != null", "record": False}),
    Case("schemas.check_rule", "POST /rules/check", ("@record.owner == @auth.id",),
         kwargs={"record": True, "fields": [{"name": "owner"}], "user_fields": [{"name": "email"}]},
         body={"expr": "@record.owner == @auth.id", "record": True,
               "fields": [{"name": "owner"}], "userFields": [{"name": "email"}]}),

    Case("files.get", "GET /files/my%20docs/na%C3%AFve%20%231.txt", ("my docs", "naïve #1.txt"), reply=IMAGE),
    Case("files.get_custom", "GET /files/@scripts/a%2Fb%2520", ("a/b%20",), reply=IMAGE),
    Case("admins.get", "GET /sys/admins/a%2Fb", ("a/b",)),
    Case("schemas.get", "GET /schemas/a%23b", ("a#b",)),
    Case("realtime.delete_channel", "DELETE /realtime/channels/a%3Fb", ("a?b",)),
    Case("sys.backup", "GET /sys/backups/a%2Bb", ("a+b",)),
    Case("files.get", "GET /files/posts/a.png", ("posts", "a.png"), reply=IMAGE),
    Case("files.patch_rules", "PATCH /files/posts/a.png", ("posts", "a.png", RULES), body=RULES),
    Case("files.list_custom", "GET /files", reply=[{"filename": "a.png"}]),
    Case("files.upload_custom", "POST /files", UPLOAD, body={"file": UPLOAD}, reply={"filename": "a.png"}),
    Case("files.get_custom", "GET /files/@scripts/a.png", ("a.png",), reply=IMAGE),
    Case("files.patch_custom", "PATCH /files/@scripts/a.png", ("a.png", RULES), body=RULES),
    Case("files.delete_custom", "DELETE /files/@scripts/a.png", ("a.png",)),

    Case("realtime.list_channels", "GET /realtime/channels"),
    Case("realtime.create_channel", "POST /realtime/channels", (CHANNEL,), body=CHANNEL),
    Case("realtime.publish", "POST /realtime/channels/room", ("room", {"text": "hi"}),
         body={"data": {"text": "hi"}}),
    Case("realtime.delete_channel", "DELETE /realtime/channels/room", ("room",)),

    Case("settings.get", "GET /sys/settings/config", reply=SETTINGS),
    Case("settings.update", "PATCH /sys/settings/config", (SETTINGS,), body=SETTINGS, reply=SETTINGS),
    Case("settings.get_value", "GET /sys/settings/config", ("orgName",), reply=SETTINGS, result="Acme"),
    Case("settings.set_value", "PATCH /sys/settings/config", ("orgName", "Acme"), body=SETTINGS, reply=SETTINGS),
    Case("settings.smtp_test", "POST /sys/settings/smtp/test", ("a@example.com",), body=EMAIL),

    Case("sys.backups", "GET /sys/backups"),
    Case("sys.create_backup", "POST /sys/backups", body={}),
    Case("sys.create_backup", "POST /sys/backups", ({"include_logs": True},), body={"include_logs": True}),
    Case("sys.backup", "GET /sys/backups/b1", ("b1",)),
    Case("sys.logs", "GET /sys/logs"),
    Case("sys.logs", "GET /sys/logs", kwargs={"limit": 10, "level": "error"},
         query={"limit": "10", "level": "error"}),
    Case("sys.settings", "GET /sys/settings/config", reply=SETTINGS),
    Case("sys.patch_settings", "PATCH /sys/settings/config", (SETTINGS,), body=SETTINGS, reply=SETTINGS),
    Case("sys.smtp_test", "POST /sys/settings/smtp/test", (EMAIL,), body=EMAIL),
    Case("sys.check_update", "GET /sys/update"),
    Case("sys.apply_update", "POST /sys/update"),
    Case("sys.api_keys", "GET /sys/api-keys"),
    Case("sys.create_api_key", "POST /sys/api-keys", (KEY,), body=KEY),
    Case("sys.delete_api_key", "DELETE /sys/api-keys/k1", ("k1",)),
    Case("sys.oauth_providers", "GET /sys/oauth/providers"),
    Case("sys.create_oauth_provider", "POST /sys/oauth/providers", (PROVIDER,), body=PROVIDER),
    Case("sys.patch_oauth_provider", "PATCH /sys/oauth/providers/p1", ("p1", {"client_id": "c2"}),
         body={"client_id": "c2"}),
    Case("sys.delete_oauth_provider", "DELETE /sys/oauth/providers/p1", ("p1",)),
    Case("sys.enable_entity_oauth", "POST /sys/oauth/entity-config", (LINK,), body=LINK),
    Case("sys.disable_entity_oauth", "DELETE /sys/oauth/entity-config", (LINK,), body=LINK),
]

# Public methods that are helpers, streams, or WebSocket commands. Those have their own tests.
NOT_IN_TABLE = {
    "client": {"api_url", "auth", "entity", "send", "file_url", "remember_auth", "close_realtime",
               "ws_auth", "ws_create_channel", "ws_publish", "ws_delete_channel"},
    "auth": {"password_reset_url", "oauth_authorize_url"},
    "files": {"url"},
    "realtime": {"subscribe_sse", "auth_ws", "create_channel_ws", "publish_ws", "delete_channel_ws"},
}
STREAM_METHODS = {"subscribe", "unsubscribe", "subscribe_ws", "unsubscribe_ws"}


class ContractTests(ServerTestCase):
    def test_request_and_result(self):
        for case in CASES:
            with self.subTest(case.call, route=case.route, args=case.args, kwargs=case.kwargs):
                self.reset_server()
                reply = {"from": case.call} if case.reply is None else case.reply
                self.route(case.route, reply)
                service, method = case.call.split(".")
                target = getattr(services(self.client("tok"))[service], method)

                result = target(*case.args, **case.kwargs)

                self.assertEqual(len(self.seen), 1)
                seen = self.seen[0]
                self.assertEqual(f"{seen.method} {seen.path}", case.route.replace(" /", " /api/v1/"))
                self.assertEqual(seen.query, case.query)
                self.assertEqual(seen.body, case.body)
                self.assertEqual(seen.headers.get("Authorization"), "Bearer tok")
                expected = reply.body if isinstance(reply, Reply) else reply
                self.assertEqual(result, expected if case.result is None else case.result)

    def test_every_public_method_is_covered(self):
        public = set()
        for service, obj in services(self.client()).items():
            skip = NOT_IN_TABLE.get(service, set()) | STREAM_METHODS
            for name, _ in inspect.getmembers(type(obj), inspect.isfunction):
                if not name.startswith("_") and name not in skip:
                    public.add(f"{service}.{name}")
        self.assertEqual(public, {case.call for case in CASES})

    def test_entity_names_are_encoded_once(self):
        mb = self.client()
        self.route("GET /entities/a%2Fb/1", RECORD)
        self.assertEqual(mb.entity("a/b").get_one("1"), RECORD)
        self.route("POST /auth/a%2Fb/login", SESSION)
        mb.auth("a/b").login(*CREDS)
        self.assertEqual(mb.refresh_path, "/auth/a%2Fb/refresh")

    def test_fake_server_rejects_unknown_routes(self):
        self.route("GET /schemas")
        with self.assertRaises(ClientResponseError) as ctx:
            self.client().send("POST", "/schemas")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(self.httpd.unknown, ["POST /api/v1/schemas"])
        self.httpd.unknown.clear()


class SendTests(ServerTestCase):
    def test_anonymous_request_has_no_authorization(self):
        self.route("GET /entities/posts", PAGE)
        self.assertEqual(self.client().entity("posts").get_list(), PAGE)
        self.assertNotIn("Authorization", self.seen[0].headers)

    def test_raw_keeps_the_envelope(self):
        body = envelope({"source": "script"})
        self.route("GET /custom/health", Reply(body))
        mb = self.client()
        self.assertEqual(mb.send("GET", "/api/v1/custom/health", raw=True), body)
        self.assertEqual(mb.send("GET", "/custom/health"), {"source": "script"})

    def test_http_error_details(self):
        for status in (401, 403, 404, 503):
            with self.subTest(status=status):
                reply = failure(status, f"failed {status}")
                self.route("PATCH /sys/settings/config", reply)
                with self.assertRaises(ClientResponseError) as ctx:
                    self.client("tok").settings.update(SETTINGS)
                err = ctx.exception
                self.assertEqual(str(err), f"failed {status}")
                self.assertEqual(err.status, status)
                self.assertEqual(err.url, f"{self.base}/api/v1/sys/settings/config")
                self.assertEqual(err.response, reply.body)
                self.assertIsInstance(err.original_error, HTTPError)

    def test_http_error_without_message(self):
        self.route("GET /schemas", failure(500, ""))
        with self.assertRaises(ClientResponseError) as ctx:
            self.client().schemas.list()
        self.assertEqual(str(ctx.exception), "Request failed with status 500")

    def test_http_error_in_raw_mode(self):
        self.route("GET /files/posts/a.png", failure(404, "missing"))
        with self.assertRaises(ClientResponseError) as ctx:
            self.client().files.get("posts", "a.png")
        self.assertEqual((ctx.exception.status, str(ctx.exception)), (404, "missing"))

    def test_connection_error(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            base = f"http://127.0.0.1:{sock.getsockname()[1]}"
        with self.assertRaises(ClientResponseError) as ctx:
            MantisBase(base, timeout=5).health()
        err = ctx.exception
        self.assertEqual(err.status, 0)
        self.assertEqual(err.url, f"{base}/api/v1/health")
        self.assertIsInstance(err.original_error, URLError)


class AuthStateTests(ServerTestCase):
    # (service, route prefix, login methods)
    KINDS = [
        ("auth", A, [("login", CREDS), ("auth_with_password", CREDS),
                     ("login_with_otp", ("a@example.com", "123456"))]),
        ("admins", "/sys/admins", [("login", CREDS), ("auth_with_password", CREDS)]),
    ]

    def for_each_kind(self, check):
        for service, prefix, logins in self.KINDS:
            with self.subTest(service=service):
                self.reset_server()
                mb = self.client()
                check(mb, services(mb)[service], prefix, logins)

    def assert_state(self, mb, token, record, refresh_path):
        self.assertEqual((mb.auth_store.token, mb.auth_store.record, mb.refresh_path),
                         (token, record, refresh_path))

    def test_login_stores_session(self):
        def check(mb, svc, prefix, logins):
            self.route(f"POST {prefix}/login", SESSION)
            self.route(f"POST {prefix}/otp/login", SESSION)
            for name, args in logins:
                with self.subTest(method=name):
                    mb.auth_store.clear()
                    mb.refresh_path = None
                    getattr(svc, name)(*args)
                    self.assert_state(mb, "new-tok", {"id": "2"}, f"{prefix}/refresh")

        self.for_each_kind(check)

    def test_failed_login_keeps_state(self):
        def check(mb, svc, prefix, logins):
            self.route(f"POST {prefix}/login", failure(401))
            self.route(f"POST {prefix}/otp/login", failure(401))
            for name, args in logins:
                with self.subTest(method=name), self.assertRaises(ClientResponseError):
                    getattr(svc, name)(*args)
                self.assert_state(mb, "", None, None)

        self.for_each_kind(check)

    def test_refresh_replaces_session(self):
        def check(mb, svc, prefix, _):
            mb.auth_store.save("old", {"id": "1"})
            self.route(f"POST {prefix}/refresh", SESSION)
            svc.refresh()
            self.assert_state(mb, "new-tok", {"id": "2"}, f"{prefix}/refresh")

            self.route(f"POST {prefix}/refresh", {"token": "newer"})
            svc.refresh()
            self.assert_state(mb, "newer", {"id": "2"}, f"{prefix}/refresh")

        self.for_each_kind(check)

    def test_failed_refresh_keeps_state(self):
        def check(mb, svc, prefix, _):
            mb.auth_store.save("old", {"id": "1"})
            self.route(f"POST {prefix}/refresh", failure(401))
            with self.assertRaises(ClientResponseError):
                svc.refresh()
            self.assert_state(mb, "old", {"id": "1"}, None)

        self.for_each_kind(check)

    def test_logout_clears_session(self):
        def check(mb, svc, prefix, _):
            self.route(f"POST {prefix}/login", SESSION)
            self.route(f"POST {prefix}/logout")
            svc.login(*CREDS)
            svc.logout()
            self.assertEqual(self.seen[-1].headers.get("Authorization"), "Bearer new-tok")
            self.assert_state(mb, "", None, None)

        self.for_each_kind(check)

    def test_failed_logout_still_clears_session(self):
        def check(mb, svc, prefix, _):
            self.route(f"POST {prefix}/login", SESSION)
            self.route(f"POST {prefix}/logout", failure(401))
            svc.login(*CREDS)
            with self.assertRaises(ClientResponseError) as ctx:
                svc.logout()
            self.assertEqual(ctx.exception.status, 401)
            self.assert_state(mb, "", None, None)

        self.for_each_kind(check)

    def test_auto_refresh_expiring_token(self):
        expiring = jwt_with_exp(int(time.time()) + 5)
        self.assertTrue(token_expires_soon(expiring))
        self.route(f"POST {A}/login", {"token": expiring, "user": {"id": "2"}})
        self.route(f"POST {A}/refresh", SESSION)
        self.route("GET /entities/posts", PAGE)
        mb = self.client()
        mb.auth("users").login(*CREDS)
        mb.entity("posts").get_list()
        self.assertEqual([r.path for r in self.seen],
                         [f"/api/v1{A}/login", f"/api/v1{A}/refresh", "/api/v1/entities/posts"])
        self.assertEqual(self.seen[-1].headers.get("Authorization"), "Bearer new-tok")
        self.assert_state(mb, "new-tok", {"id": "2"}, f"{A}/refresh")


class HelperTests(unittest.TestCase):
    def test_unsubscribe_removes_handlers(self):
        mb = MantisBase("http://mb.test")
        for topic in ("posts", "users", "other"):
            mb._sse_handlers[topic] = [print]
        mb.entity("posts").unsubscribe()
        mb.realtime.unsubscribe("users")
        self.assertEqual(list(mb._sse_handlers), ["other"])
        mb.unsubscribe()
        self.assertEqual(mb._sse_handlers, {})

    def test_urls(self):
        mb = MantisBase("http://mb.test/")
        api = "http://mb.test/api/v1"
        users = mb.auth("users")
        self.assertEqual(mb.api_url("/health"), f"{api}/health")
        self.assertEqual(mb.api_url("/api/v1/health"), f"{api}/health")
        self.assertEqual(mb.file_url("posts", "a.png"), f"{api}/files/posts/a.png")
        self.assertEqual(mb.files.url("posts", "a.png"), f"{api}/files/posts/a.png")
        self.assertEqual(mb.files.url("a/b", "naïve ?.txt"), f"{api}/files/a%2Fb/na%C3%AFve%20%3F.txt")
        self.assertEqual(mb.auth("a/b").oauth_authorize_url("p#1"), f"{api}/auth/a%2Fb/oauth/authorize/p%231")
        self.assertEqual(users.password_reset_url("t 1"), f"{api}{A}/password-reset?token=t+1")
        self.assertEqual(users.oauth_authorize_url("google"), f"{api}{A}/oauth/authorize/google")
        self.assertEqual(users.oauth_authorize_url("google", "https://app.example/cb"),
                         f"{api}{A}/oauth/authorize/google?redirect_uri=https%3A%2F%2Fapp.example%2Fcb")

    def test_auth_store_and_jwt_helpers(self):
        store = AuthStore()
        seen = []
        store.on_change(lambda token, record: seen.append(token))
        store.save("tok", {"id": "1"})
        self.assertTrue(store.is_valid)
        store.clear()
        self.assertFalse(store.is_valid)
        self.assertEqual(seen, ["tok", ""])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.json"
            file_store = FileAuthStore(path)
            file_store.save("file-tok", {"id": "2"})
            loaded = FileAuthStore(path)
            self.assertEqual(loaded.token, "file-tok")
            loaded.clear()
            self.assertFalse(path.exists())
        payload = decode_jwt(jwt_with_exp(123))
        self.assertEqual(payload["exp"], 123)
        self.assertIsNone(decode_jwt("bad"))
        self.assertFalse(token_expires_soon("bad"))
        self.assertEqual(decode_ws(encode_ws({"type": "subscribe"})), {"type": "subscribe"})
        self.assertEqual(decode_ws("not-json"), "not-json")


if __name__ == "__main__":
    unittest.main()
