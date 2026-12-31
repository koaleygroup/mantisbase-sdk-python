from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest import mock
import os
import time
import unittest

from mantisbase_sdk import AuthStore, ClientResponseError, MantisBase
from mantisbase_sdk.ws import RealtimeWs, ws_url

from .harness import start_harness


def _live_enabled() -> bool:
    return bool(os.environ.get("MB_TEST_BIN") or os.environ.get("MB_INTEGRATION") == "1")


PUBLIC_RULES = {
    "list": {"mode": "public", "expr": ""},
    "get": {"mode": "public", "expr": ""},
    "add": {"mode": "auth", "expr": ""},
    "update": {"mode": "auth", "expr": ""},
    "delete": {"mode": "auth", "expr": ""},
}


@unittest.skipUnless(_live_enabled(), "set MB_TEST_BIN or MB_INTEGRATION=1")
class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.harness = start_harness()
        cls.base = cls.harness.base_url
        cls.mb = MantisBase(cls.base, auth_store=AuthStore())
        cls.mb.admins.auth_with_password(cls.harness.admin_email, cls.harness.admin_password)

    @classmethod
    def tearDownClass(cls):
        cls.mb.close_realtime()
        cls.harness.stop()

    def _ensure_posts(self):
        try:
            self.mb.schemas.get("posts")
        except ClientResponseError:
            self.mb.schemas.create({
                "name": "posts",
                "type": "base",
                "fields": [
                    {"name": "title", "type": "string", "required": True},
                    {"name": "status", "type": "string"},
                ],
                "rules": PUBLIC_RULES,
            })

    def test_health(self):
        self.assertEqual(self.mb.health()["status"], "OK")

    def test_admin_login_schema_crud_query(self):
        self._ensure_posts()
        created = self.mb.entity("posts").create({"title": "Hello", "status": "published"})
        self.assertTrue(created.get("id"))
        got = self.mb.entity("posts").get_one(str(created["id"]))
        self.assertEqual(got["title"], "Hello")
        page = self.mb.entity("posts").get_list(limit=10, filter={"status": "published"}, sort="title")
        self.assertGreaterEqual(len(page.get("items") or []), 1)
        self.mb.entity("posts").update(str(created["id"]), {"title": "Updated"})
        listed = self.mb.entity("posts").get_full_list(limit=50)
        self.assertTrue(any(item.get("id") == created["id"] for item in listed))

    def test_auth_entity_lifecycle(self):
        try:
            self.mb.schemas.get("users")
        except ClientResponseError:
            users_schema = {
                "name": "users",
                "type": "auth",
                "fields": [
                    {"name": "email", "type": "string", "required": True, "unique": True},
                    {"name": "password", "type": "password", "required": True},
                    {"name": "name", "type": "string"},
                ],
                "rules": {
                    "list": {"mode": "auth", "expr": ""},
                    "get": {"mode": "auth", "expr": ""},
                    "add": {"mode": "public", "expr": ""},
                    "update": {"mode": "auth", "expr": ""},
                    "delete": {"mode": "", "expr": ""},
                },
            }
            self.mb.schemas.create(users_schema)
            self.mb.entity("users").create({"email": "user@example.com", "password": "user-pass-1", "name": "User"})
        guest = MantisBase(self.base, auth_store=AuthStore())
        guest.auth("users").login("user@example.com", "user-pass-1")
        guest.auth("users").refresh()
        guest.auth("users").logout()
        self.assertEqual(guest.auth_store.token, "")
        anon = MantisBase(self.base, auth_store=AuthStore())
        with self.assertRaises(ClientResponseError):
            anon.schemas.list()

    def test_concurrent_requests_share_one_refresh(self):
        mb = MantisBase(self.base, auth_store=AuthStore())
        mb.admins.auth_with_password(self.harness.admin_email, self.harness.admin_password)
        expiring = mb.auth_store.token
        barrier = Barrier(5, timeout=5)

        def call(_i):
            barrier.wait()
            return mb.schemas.list()

        # Treat only the first token as expiring, so the refreshed one counts as fresh.
        with mock.patch("mantisbase_sdk.client.token_expires_soon", lambda t: t == expiring):
            with mock.patch.object(mb, "_refresh", wraps=mb._refresh) as refresh:
                with ThreadPoolExecutor(5) as pool:
                    list(pool.map(call, range(5)))
        self.assertEqual(refresh.call_count, 1)
        self.assertNotEqual(mb.auth_store.token, expiring)

    def test_scripting_routes_middleware_hooks(self):
        self._ensure_posts()
        health = self.mb.send("GET", "/api/v1/custom/health", raw=True)
        self.assertEqual(health["source"], "script")
        ping = self.mb.send("GET", "/api/v1/custom/ping", raw=True)
        self.assertEqual(ping["method"], "get")
        echo = self.mb.send("POST", "/api/v1/custom/echo", body={"hello": "world"}, raw=True)
        self.assertEqual(echo["method"], "POST")
        guest = MantisBase(self.base, auth_store=AuthStore())
        with self.assertRaises(ClientResponseError):
            guest.send("GET", "/api/v1/custom/protected", raw=True)
        prot = self.mb.send("GET", "/api/v1/custom/protected", raw=True)
        self.assertTrue(prot["protected"])
        self.mb.entity("posts").create({"title": "hooked", "status": "draft"})
        hook = self.mb.send("GET", "/api/v1/custom/last-hook", raw=True)
        self.assertEqual(hook["hook"]["action"], "create")

    def test_batch_and_sse_connected(self):
        self._ensure_posts()
        batch = self.mb.entity("posts").batch_create([
            {"title": "b1", "status": "published"},
            {"title": "b2", "status": "published"},
        ])
        self.assertTrue(batch)
        seen = []
        self.mb.entity("posts").subscribe("*", lambda e: seen.append(e))
        deadline = time.time() + 5
        while time.time() < deadline and not seen:
            time.sleep(0.05)
        self.assertTrue(seen)
        self.mb.close_realtime()

    def test_file_upload_and_download(self):
        try:
            self.mb.schemas.get("docs")
        except ClientResponseError:
            self.mb.schemas.create({
                "name": "docs",
                "type": "base",
                "fields": [
                    {"name": "title", "type": "string", "required": True},
                    {"name": "attachment", "type": "file"},
                ],
                "rules": PUBLIC_RULES,
            })
        for name in ("note.txt", "naïve.txt"):
            with self.subTest(name=name):
                created = self.mb.entity("docs").create(
                    {"title": "Spec"},
                    files={"attachment": (name, b"hello-file", "text/plain")},
                )
                filename = str(created.get("attachment") or "")
                self.assertTrue(filename)
                if not name.isascii():
                    self.assertFalse(filename.isascii())
                body = self.mb.files.get("docs", filename)
                if isinstance(body, bytes):
                    self.assertIn(b"hello-file", body)
                else:
                    self.assertIn("hello-file", str(body))

    def test_multipart_field_types(self):
        types = {"title": "string", "count": "int", "ratio": "double", "active": "bool",
                 "due": "date", "meta": "json", "tags": "json"}
        fields = [{"name": name, "type": kind} for name, kind in types.items()]
        fields += [{"name": "attachment", "type": "file"}, {"name": "extra", "type": "file"}]
        self.mb.schemas.create({"name": "typed", "type": "base", "fields": fields, "rules": PUBLIC_RULES})
        typed = self.mb.entity("typed")
        upload = ("a.txt", b"hello", "text/plain")
        files = {"attachment": upload}

        def stored(record, expected):
            got = typed.get_one(str(record["id"]))
            self.assertTrue(got["attachment"])
            return {key: got[key] for key in expected}

        first = {"title": "one", "count": 3, "ratio": 1.5, "active": True,
                 "due": "2026-01-02T03:04:05Z", "meta": {"a": [1, None]}, "tags": ["x", "y"]}
        second = {"title": "two", "count": 0, "ratio": 0.25, "active": False,
                  "due": "2027-02-03T04:05:06Z", "meta": {"b": False}, "tags": []}
        empty = dict.fromkeys(types)

        created = typed.create(first, files={**files, "extra": upload})
        self.assertEqual(stored(created, first), {**first, "due": "2026-01-02 03:04:05"})
        rid = str(created["id"])

        updated = typed.update(rid, second, files=files)
        self.assertEqual(stored(updated, second), {**second, "due": "2027-02-03 04:05:06"})
        self.assertEqual(updated["extra"], created["extra"])

        cleared = {**empty, "extra": None}
        self.assertEqual(stored(typed.update(rid, cleared, files=files), cleared), cleared)
        self.assertEqual(stored(typed.create(empty, files=files), empty), empty)

    def test_sse_insert_and_update(self):
        self._ensure_posts()
        events = []
        self.mb.entity("posts").subscribe("*", lambda e: events.append(e))
        time.sleep(0.3)
        created = self.mb.entity("posts").create({"title": "sse-live", "status": "draft"})
        self.mb.entity("posts").update(str(created["id"]), {"title": "sse-live-2"})
        deadline = time.time() + 5
        while time.time() < deadline and not any(isinstance(e, dict) and e.get("action") in {"insert", "update"} for e in events):
            time.sleep(0.1)
        self.assertTrue(any(isinstance(e, dict) and e.get("action") in {"insert", "update"} for e in events))
        reader = self.mb._sse_thread
        start = time.monotonic()
        self.mb.close_realtime()
        self.assertLess(time.monotonic() - start, 2)
        self.assertFalse(reader.is_alive())

    def test_websocket_subscribe_and_change(self):
        self._ensure_posts()
        events = []
        self.mb.entity("posts").subscribe_ws("*", lambda e: events.append(e))
        deadline = time.time() + 5
        while time.time() < deadline and not any(isinstance(e, dict) and e.get("type") in {"connected", "subscribed"} for e in events):
            time.sleep(0.05)
        self.assertTrue(any(isinstance(e, dict) and e.get("type") in {"connected", "subscribed"} for e in events), events)
        self.mb.entity("posts").create({"title": "ws-live", "status": "draft"})
        deadline = time.time() + 5
        while time.time() < deadline and not any(isinstance(e, dict) and (e.get("action") == "insert" or e.get("type") == "change") for e in events):
            time.sleep(0.1)
        self.assertTrue(any(isinstance(e, dict) and (e.get("action") == "insert" or e.get("type") == "change") for e in events))
        self.mb.close_realtime()

    def test_websocket_survives_idle_with_pings(self):
        self._ensure_posts()
        rt = RealtimeWs(ws_url(self.base), timeout=0.5, ping_interval=0.2, ping_timeout=2)
        self.addCleanup(rt.close)
        events = []
        rt.subscribe("posts", events.append)
        time.sleep(1.5)
        self.assertTrue(rt._thread.is_alive())
        created = self.mb.entity("posts").create({"title": "ws-idle", "status": "draft"})
        deadline = time.time() + 5

        def received():
            return any(isinstance(e, dict) and e.get("row_id") == created["id"] for e in events)

        while time.time() < deadline and not received():
            time.sleep(0.05)
        self.assertTrue(received(), events)

    def _assert_exact_delivery(self, transport):
        self._ensure_posts()
        try:
            self.mb.schemas.get("others")
        except ClientResponseError:
            self.mb.schemas.create({
                "name": "others",
                "type": "base",
                "fields": [{"name": "title", "type": "string"}],
                "rules": PUBLIC_RULES,
            })
        room = f"dispatch-{transport}"
        self.mb.realtime.create_channel({"name": room, "publish": "auth", "subscribe": "public"})
        self.addCleanup(self.mb.close_realtime)
        # The server drops the channel once its owner's last session closes.
        cleanup = [room]
        self.addCleanup(lambda: cleanup and self.mb.realtime.delete_channel(room))
        row = str(self.mb.entity("posts").create({"title": "seed", "status": "draft"})["id"])
        row_topic, channel = f"posts:{row}", f"ch:{room}"
        topics = ["*", "posts", row_topic, "others", channel]
        seen = {topic: [] for topic in topics}
        subscribe = self.mb.subscribe if transport == "sse" else self.mb.subscribe_ws
        for topic in topics:
            subscribe(topic, seen[topic].append)

        def wait_for(predicate):
            deadline = time.time() + 5
            while time.time() < deadline and not predicate():
                time.sleep(0.05)
            self.assertTrue(predicate(), seen)

        def count(sub, /, **match):
            return sum(all(e.get(k) == v for k, v in match.items()) for e in seen[sub])

        if transport == "ws":
            wait_for(lambda: any(
                e.get("type") == "subscribed" and set(topics[1:]) <= set(e.get("topics") or [])
                for e in seen["*"]
            ))

        created = str(self.mb.entity("posts").create({"title": "once", "status": "draft"})["id"])
        self.mb.entity("posts").update(row, {"title": "once-row"})
        self.mb.realtime.publish(room, {"text": "once"})
        insert = {"action": "insert", "row_id": created}
        update = {"action": "update", "row_id": row}
        message = {"topic": channel}
        wait_for(lambda: all(count("*", **m) for m in (insert, update, message)))
        # Leave time for any duplicate to arrive before counting.
        time.sleep(0.5)

        expected = {
            "*": (1, 1, 1),
            "posts": (1, 1, 0),
            row_topic: (0, 1, 0),
            "others": (0, 0, 0),
            channel: (0, 0, 1),
        }
        actual = {t: (count(t, **insert), count(t, **update), count(t, **message)) for t in topics}
        self.assertEqual(actual, expected)
        # Only the first subscriber is sure to be registered when the connected event arrives.
        self.assertEqual(count("*", type="connected"), 1)
        self.assertEqual(count("*", type="change", **insert), 1)
        self.assertEqual(count(channel, type="channel.message"), 1)

        self.mb.realtime.delete_channel(room)
        cleanup.clear()
        wait_for(lambda: count(channel, type="channel.closed", reason="deleted") == 1)

    def test_sse_delivers_each_event_once(self):
        self._assert_exact_delivery("sse")

    def test_websocket_delivers_each_event_once(self):
        self._assert_exact_delivery("ws")

    def test_custom_channel_publish(self):
        self.mb.realtime.create_channel({"name": "room", "publish": "auth", "subscribe": "public"})
        messages = []
        self.mb.realtime.subscribe("ch:room", lambda e: messages.append(e))
        time.sleep(0.3)
        self.mb.realtime.publish("room", {"text": "hello-channel"})
        deadline = time.time() + 5
        while time.time() < deadline and "hello-channel" not in str(messages):
            time.sleep(0.1)
        self.assertIn("hello-channel", str(messages))
        self.mb.close_realtime()

    def test_list_channels(self):
        self.mb.realtime.create_channel({"name": "listed", "publish": "owner", "subscribe": "public"})
        self.addCleanup(self.mb.realtime.delete_channel, "listed")
        channels = self.mb.realtime.list_channels()
        listed = next(c for c in channels if c["name"] == "listed")
        self.assertEqual(listed["topic"], "ch:listed")
        self.assertEqual(listed["publish"], "owner")
        self.assertEqual(listed["subscribers"], 0)

    def test_check_rule(self):
        good = self.mb.schemas.check_rule("@auth.id == @req.body.owner", fields=[{"name": "owner", "type": "string"}])
        self.assertTrue(good["valid"])
        self.assertTrue(good["catalog"])
        bad = self.mb.schemas.check_rule("@auth.id ==")
        self.assertFalse(bad["valid"])
        self.assertTrue(any(d["severity"] == "error" for d in bad["diagnostics"]))

    def test_api_keys_filtered_by_user(self):
        self.mb.schemas.create({
            "name": "members",
            "type": "auth",
            "fields": [
                {"name": "email", "type": "string", "required": True, "unique": True},
                {"name": "password", "type": "string", "required": True},
                {"name": "name", "type": "string"},
            ],
            "rules": PUBLIC_RULES,
        })
        first = self.mb.entity("members").create({"email": "keys-1@example.com", "password": "user-pass-1", "name": "K1"})
        second = self.mb.entity("members").create({"email": "keys-2@example.com", "password": "user-pass-1", "name": "K2"})
        members = self.mb.auth("members")
        created = members.create_api_key({"user_id": first["id"], "label": "sdk"})
        self.assertEqual(created.get("user_id"), first["id"])
        members.create_api_key({"user_id": second["id"], "label": "sdk"})
        self.assertEqual([k["user_id"] for k in members.list_api_keys(user_id=first["id"])], [first["id"]])
        self.assertEqual({k["user_id"] for k in members.list_api_keys()}, {first["id"], second["id"]})

    def test_admin_crud(self):
        created = self.mb.admins.create({"email": "second-admin@example.com", "password": "sdk-test-password-2"})
        self.assertTrue(created.get("id"))
        listed = self.mb.admins.list()
        self.assertTrue(listed)
        self.mb.admins.update(str(created["id"]), {"email": "second-admin-updated@example.com"})
        got = self.mb.admins.get(str(created["id"]))
        self.assertEqual(got["email"], "second-admin-updated@example.com")
        self.mb.admins.delete(str(created["id"]))

    def test_settings_get_and_update(self):
        before = self.mb.settings.get()
        original = str(before.get("orgName") or "")
        updated = self.mb.settings.set_value("orgName", "SDK Test Org")
        self.assertEqual(updated.get("orgName"), "SDK Test Org")
        self.assertEqual(self.mb.settings.get_value("orgName"), "SDK Test Org")
        self.mb.settings.set_value("orgName", original)
        guest = MantisBase(self.base, auth_store=AuthStore())
        with self.assertRaises(ClientResponseError):
            guest.settings.get()

    def test_migration_notes_entity(self):
        schema = self.mb.schemas.get("notes")
        self.assertTrue(schema)


@unittest.skipUnless(_live_enabled(), "set MB_TEST_BIN or MB_INTEGRATION=1")
class ScriptingDisabledTests(unittest.TestCase):
    def test_custom_routes_404_when_scripting_off(self):
        harness = start_harness(disable_scripting=True)
        try:
            mb = MantisBase(harness.base_url, auth_store=AuthStore())
            self.assertEqual(mb.health()["status"], "OK")
            with self.assertRaises(ClientResponseError):
                mb.send("GET", "/api/v1/custom/health", raw=True)
        finally:
            harness.stop()
