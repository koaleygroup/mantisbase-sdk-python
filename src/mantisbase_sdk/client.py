from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from ._dispatch import dispatch_event
from .auth_store import AuthStore, token_expires_soon
from .errors import ClientResponseError
from .sse import take_sse_frames
from .ws import RECONNECT_DELAY, RECONNECT_MAX_DELAY, RealtimeWs, ws_url


def _segment(value: str) -> str:
    """Encode one path parameter, including any slashes in its value."""
    return quote(str(value), safe="")


def _form_value(value: Any) -> str:
    # The server reads an empty form value as null for every field type.
    if value is None:
        return ""
    if isinstance(value, (bool, dict, list, tuple)):
        return json.dumps(value)
    return str(value)


def _encode_multipart(fields: dict[str, Any], files: dict[str, tuple[str, bytes, str]]) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        chunks.append(_form_value(value).encode())
        chunks.append(b"\r\n")
    for name, (filename, content, content_type) in files.items():
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(
            f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode()
        )
        chunks.append(f"Content-Type: {content_type}\r\n\r\n".encode())
        chunks.append(content)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


class MantisBase:
    def __init__(self, base_url: str = "http://localhost:7070", auth_store: AuthStore | None = None, timeout: float = 30):
        self.base_url = base_url.rstrip("/")
        self.auth_store = auth_store or AuthStore()
        self.timeout = timeout
        self.refresh_path: str | None = None
        # Refreshing revokes the old token, so only one refresh may run at a time.
        # Reentrant because auth store listeners run while it is held.
        self._refresh_lock = threading.RLock()
        self._sse_handlers: dict[str, list[Callable[[Any], None]]] = {}
        self._sse_thread: threading.Thread | None = None
        self._sse_stop = threading.Event()
        self._sse_connected = threading.Event()
        self._sse_client_id = ""
        self._sse_resp = None
        self._sse_reconnect_delay = RECONNECT_DELAY
        self._sse_reconnect_max_delay = RECONNECT_MAX_DELAY
        self._sse_wake = threading.Event()
        self._ws: RealtimeWs | None = None
        self.admins = AdminService(self)
        self.schemas = SchemaService(self)
        self.files = FileService(self)
        self.sys = SysService(self)
        self.settings = SettingsService(self)
        self.realtime = RealtimeService(self)

    def api_url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        p = path if path.startswith("/") else f"/{path}"
        if p.startswith("/api/v1"):
            return f"{self.base_url}{p}"
        return f"{self.base_url}/api/v1{p}"

    def health(self) -> dict[str, Any]:
        return self.send("GET", "/health", raw=True)

    def metrics(self) -> str:
        return self.send("GET", "/metrics", raw=True)

    def auth(self, entity: str | None = None) -> "AuthService":
        return AuthService(self, entity)

    def entity(self, name: str) -> "EntityService":
        return EntityService(self, name)

    def send(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: Any = None,
        headers: dict[str, str] | None = None,
        raw: bool = False,
        files: dict[str, tuple[str, bytes, str]] | None = None,
        form: dict[str, Any] | None = None,
        skip_refresh: bool = False,
    ) -> Any:
        if not skip_refresh:
            self._maybe_refresh(path)
        url = self.api_url(path)
        if query:
            q = {k: v for k, v in query.items() if v is not None}
            if q:
                url = f"{url}?{urlencode(q, doseq=True)}"
        hdrs = dict(headers or {})
        if self.auth_store.token and "Authorization" not in hdrs:
            hdrs["Authorization"] = f"Bearer {self.auth_store.token}"
        data = None
        if files or form:
            payload, ctype = _encode_multipart(form or {}, files or {})
            data = payload
            hdrs["Content-Type"] = ctype
        elif body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        req = Request(url, data=data, method=method.upper(), headers=hdrs)
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                raw_body = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                status = resp.status
        except HTTPError as err:
            raw_body = err.read()
            parsed = _parse_body(raw_body, err.headers.get("Content-Type", "") if err.headers else "")
            raise ClientResponseError(
                _error_message(parsed, err.code),
                url=url,
                status=err.code,
                response=parsed,
                original_error=err,
            ) from err
        except URLError as err:
            raise ClientResponseError(str(err.reason), url=url, status=0, original_error=err) from err

        if raw and not _is_text_body(raw_body, ctype):
            return raw_body
        parsed = _parse_body(raw_body, ctype)
        if raw:
            return parsed
        if isinstance(parsed, dict) and "data" in parsed and "status" in parsed:
            return parsed["data"]
        return parsed

    def file_url(self, entity: str, filename: str) -> str:
        return self.api_url(f"/files/{_segment(entity)}/{_segment(filename)}")

    def subscribe(self, topic: str, cb: Callable[[Any], None]) -> Callable[[], None]:
        """Subscribe to ``topic`` over SSE and return a function that unsubscribes.

        ``cb`` is called once for each event on ``topic``. An entity topic also receives changes
        tagged with one of its row topics, and ``*`` receives every event on the connection.
        Connection events such as ``connected``, ``ping``, ``error``, and ``disconnect``
        go to every subscriber.

        Each event is a dict whose ``type`` matches the WebSocket name: ``connected``,
        ``change``, ``channel.message``, ``channel.closed``, ``error``, ``disconnect``, or
        ``ping``, which only SSE sends.
        """
        self._sse_handlers.setdefault(topic, []).append(cb)
        self._ensure_sse()
        self._sync_sse_topics()
        return lambda: self.unsubscribe(topic, cb)

    def unsubscribe(self, topic: str | None = None, cb: Callable[[Any], None] | None = None) -> None:
        if not topic:
            self._sse_handlers.clear()
        elif cb and topic in self._sse_handlers:
            self._sse_handlers[topic] = [h for h in self._sse_handlers[topic] if h is not cb]
        else:
            self._sse_handlers.pop(topic, None)
        self._sync_sse_topics()

    def _ensure_sse(self) -> None:
        if self._sse_thread and self._sse_thread.is_alive():
            if self._sse_resp is None:
                self._sse_wake.set()
            return
        self._sse_stop.clear()
        self._sse_wake.clear()
        self._sse_connected.clear()
        self._sse_client_id = ""
        self._sse_thread = threading.Thread(target=self._sse_loop, daemon=True)
        self._sse_thread.start()
        self._sse_connected.wait(timeout=self.timeout)

    def _sse_loop(self) -> None:
        delay = self._sse_reconnect_delay
        opened = False
        while not self._sse_stop.is_set():
            reason = "sse connection closed"
            try:
                resp = self._open_sse()
            except Exception as err:
                reason = str(err) or reason
                if not opened:
                    self._on_sse("error", {"message": reason})
                    self._sse_connected.set()
                else:
                    self._notify_sse_disconnect(reason)
                if self._wait_sse_reconnect(delay):
                    return
                delay = min(delay * 2, self._sse_reconnect_max_delay)
                continue
            opened = True
            delay = self._sse_reconnect_delay
            self._sse_resp = resp
            buf = ""
            try:
                while not self._sse_stop.is_set():
                    line = resp.readline()
                    if not line:
                        break
                    buf += line.decode("utf-8", errors="replace")
                    frames, buf = take_sse_frames(buf)
                    for event, data in frames:
                        self._on_sse(event, data)
            except Exception as err:
                reason = str(err) or reason
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
                self._sse_resp = None
                self._sse_client_id = ""
            if self._sse_stop.is_set():
                return
            self._notify_sse_disconnect(reason)
            if self._wait_sse_reconnect(delay):
                return

    def _wait_sse_reconnect(self, delay: float) -> bool:
        deadline = time.monotonic() + delay
        while True:
            if self._sse_stop.is_set():
                return True
            if self._sse_wake.is_set():
                self._sse_wake.clear()
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._sse_stop.wait(min(0.05, remaining))

    def _open_sse(self):
        topics = [t for t in self._sse_handlers if t != "*"]
        query: dict[str, str] = {}
        if topics:
            query["topics"] = ",".join(topics)
        if self.auth_store.token:
            query["token"] = self.auth_store.token
        url = self.api_url("/realtime")
        if query:
            url = f"{url}?{urlencode(query)}"
        headers = {}
        if self.auth_store.token:
            headers["Authorization"] = f"Bearer {self.auth_store.token}"
        return urlopen(Request(url, headers=headers), timeout=None)

    def _notify_sse_disconnect(self, reason: str) -> None:
        self._on_sse("disconnect", {"type": "disconnect", "reason": reason})

    def _on_sse(self, event: str, data: Any) -> None:
        payload = _typed_sse_event(event, data)
        if event == "connected":
            self._sse_client_id = str(payload.get("client_id") or "")
            self._sse_connected.set()
            self._sync_sse_topics()
        dispatch_event(self._sse_handlers, payload)

    def _sync_sse_topics(self) -> None:
        if not self._sse_client_id:
            return
        topics = [t for t in self._sse_handlers if t != "*"]
        body: dict[str, Any] = {"client_id": self._sse_client_id, "topics": topics}
        try:
            # The server prefers the token in the body, so refresh before copying it there.
            self._maybe_refresh("/realtime")
            if self.auth_store.token:
                body["token"] = self.auth_store.token
            self.send("POST", "/realtime", body=body)
        except ClientResponseError:
            pass

    def subscribe_ws(self, topic: str, cb: Callable[[Any], None]) -> Callable[[], None]:
        """Subscribe to ``topic`` over WebSocket and return a function that unsubscribes.

        ``cb`` is called once for each event on ``topic``. An entity topic also receives changes
        tagged with one of its row topics, and ``*`` receives every event on the connection.
        Connection events such as ``connected``, ``subscribed``, ``error``, and ``disconnect``
        go to every subscriber.
        """
        return self._ensure_ws().subscribe(topic, cb)

    def unsubscribe_ws(self, topic: str | None = None, cb: Callable[[Any], None] | None = None) -> None:
        if self._ws:
            self._ws.unsubscribe(topic, cb)

    def ws_auth(self, token: str) -> None:
        self._ensure_ws().auth(token)

    def ws_create_channel(self, body: dict[str, Any]) -> None:
        self._ensure_ws().create_channel(body)

    def ws_publish(self, name: str, data: Any) -> None:
        self._ensure_ws().publish(name, data)

    def ws_delete_channel(self, name: str) -> None:
        self._ensure_ws().delete_channel(name)

    def close_realtime(self) -> None:
        self._sse_stop.set()
        self._sse_wake.set()
        resp = self._sse_resp
        if resp is not None:
            _interrupt_response(resp)
        if self._sse_thread:
            self._sse_thread.join(timeout=1)
        self._sse_thread = None
        self._sse_client_id = ""
        self._sse_handlers.clear()
        if self._ws:
            self._ws.close()
            self._ws = None
        time.sleep(0.2)

    def _ensure_ws(self) -> RealtimeWs:
        if self._ws:
            return self._ws
        self._ws = RealtimeWs(ws_url(self.base_url, self.auth_store.token or None), self.auth_store.token or None, self.timeout)
        return self._ws

    def remember_auth(self, kind: str, entity: str | None = None) -> None:
        if kind == "admin":
            self.refresh_path = "/sys/admins/refresh"
        elif entity:
            self.refresh_path = f"/auth/{_segment(entity)}/refresh"
        else:
            self.refresh_path = None

    def _needs_refresh(self) -> bool:
        token = self.auth_store.token
        return bool(token and self.refresh_path and token_expires_soon(token))

    def _maybe_refresh(self, path: str) -> None:
        if "/refresh" in path or "/login" in path or "/logout" in path:
            return
        if not self._needs_refresh():
            return
        with self._refresh_lock:
            # Another thread may have refreshed while this one waited.
            if self._needs_refresh() and self.refresh_path:
                self._refresh(self.refresh_path)

    def _refresh(self, path: str):
        with self._refresh_lock:
            data = self.send("POST", path, skip_refresh=True)
            self.auth_store.save(data["token"], data.get("user") or self.auth_store.record)
            return data


def _typed_sse_event(event: str, data: Any) -> dict[str, Any]:
    """Copy an SSE payload and give it the ``type`` used for the same event over WebSocket."""
    payload = dict(data) if isinstance(data, dict) else {"data": data}
    if event in ("message", "closed") and str(payload.get("topic") or "").startswith("ch:"):
        event = f"channel.{event}"
    payload["type"] = event
    if event == "error" and "reason" in payload:
        payload.setdefault("message", payload["reason"])
    return payload


def _interrupt_response(resp: Any) -> None:
    # resp.close() would wait for the lock held by the reader blocked in readline().
    # Shutting down the socket ends that read, and the reader then closes the response.
    sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
    if sock is None:
        return
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


def _is_text_body(raw_body: bytes, ctype: str) -> bool:
    c = (ctype or "").lower()
    if "json" in c or c.startswith("text/") or "javascript" in c or "xml" in c or "html" in c:
        return True
    if "octet-stream" in c or c.startswith("image/") or c.startswith("audio/") or c.startswith("video/"):
        return False
    if not raw_body:
        return True
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return "\x00" not in text


def _parse_body(raw_body: bytes, ctype: str) -> Any:
    if not raw_body:
        return None
    text = raw_body.decode("utf-8", errors="replace")
    if "json" in (ctype or "") or text[:1] in "{[":
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    return text


def _error_message(parsed: Any, status: int) -> str:
    if isinstance(parsed, dict) and parsed.get("error"):
        return str(parsed["error"])
    return f"Request failed with status {status}"


class AuthService:
    def __init__(self, client: MantisBase, entity: str | None):
        self.client = client
        self.entity_name = entity

    def _entity(self) -> str:
        if not self.entity_name:
            raise ClientResponseError("auth entity name is required")
        return self.entity_name

    def verify(self):
        return self.client.send("GET", "/auth/verify")

    def methods(self):
        return self.client.send("GET", f"/auth/{_segment(self._entity())}/methods")

    def login(self, identity: str, password: str):
        data = self.client.send("POST", f"/auth/{_segment(self._entity())}/login", body={"identity": identity, "password": password})
        self.client.auth_store.save(data["token"], data.get("user"))
        self.client.remember_auth("user", self._entity())
        return data

    def auth_with_password(self, identity: str, password: str):
        return self.login(identity, password)

    def request_otp(self, email: str):
        return self.client.send("POST", f"/auth/{_segment(self._entity())}/otp/request", body={"email": email})

    def login_with_otp(self, email: str, otp: str):
        data = self.client.send("POST", f"/auth/{_segment(self._entity())}/otp/login", body={"email": email, "otp": otp})
        self.client.auth_store.save(data["token"], data.get("user"))
        self.client.remember_auth("user", self._entity())
        return data

    def request_verification(self, email: str):
        return self.client.send("POST", f"/auth/{_segment(self._entity())}/verify-email/request", body={"email": email})

    def confirm_verification(self, token: str):
        return self.client.send("POST", f"/auth/{_segment(self._entity())}/verify-email", body={"token": token})

    def confirm_verification_from_link(self, token: str):
        return self.client.send(
            "GET", f"/auth/{_segment(self._entity())}/verify-email", query={"token": token}, raw=True
        )

    def request_password_reset(self, email: str):
        return self.client.send("POST", f"/auth/{_segment(self._entity())}/password-reset/request", body={"email": email})

    def confirm_password_reset(self, token: str, password: str):
        return self.client.send(
            "POST", f"/auth/{_segment(self._entity())}/password-reset", body={"token": token, "password": password}
        )

    def password_reset_url(self, token: str) -> str:
        url = self.client.api_url(f"/auth/{_segment(self._entity())}/password-reset")
        return f"{url}?{urlencode({'token': token})}"

    def refresh(self):
        data = self.client._refresh(f"/auth/{_segment(self._entity())}/refresh")
        self.client.remember_auth("user", self._entity())
        return data

    def logout(self):
        try:
            return self.client.send("POST", f"/auth/{_segment(self._entity())}/logout", skip_refresh=True)
        finally:
            self.client.auth_store.clear()
            self.client.remember_auth("user")

    def list_api_keys(self, user_id: str | None = None):
        """List keys. Admins see every key for the entity, or one user's with ``user_id``. Others see only their own."""
        return self.client.send("GET", f"/auth/{_segment(self._entity())}/api-keys", query={"user_id": user_id})

    def create_api_key(self, body: dict[str, Any]):
        """Create a key. Admins must pass ``user_id`` in ``body``. Others create keys only for themselves."""
        return self.client.send("POST", f"/auth/{_segment(self._entity())}/api-keys", body=body)

    def delete_api_key(self, id: str):
        return self.client.send("DELETE", f"/auth/{_segment(self._entity())}/api-keys/{_segment(id)}")

    def oauth_authorize_url(self, provider: str, redirect_uri: str | None = None) -> str:
        url = self.client.api_url(f"/auth/{_segment(self._entity())}/oauth/authorize/{_segment(provider)}")
        if redirect_uri:
            return f"{url}?{urlencode({'redirect_uri': redirect_uri})}"
        return url

    def oauth_providers(self):
        return self.client.send("GET", f"/auth/{_segment(self._entity())}/oauth/providers")

    def oauth_accounts(self):
        return self.client.send("GET", f"/auth/{_segment(self._entity())}/oauth/accounts")

    def oauth_link(self, provider: str):
        return self.client.send("POST", f"/auth/{_segment(self._entity())}/oauth/link/{_segment(provider)}")

    def oauth_unlink(self, provider: str):
        return self.client.send("DELETE", f"/auth/{_segment(self._entity())}/oauth/link/{_segment(provider)}")


class AdminService:
    def __init__(self, client: MantisBase):
        self.client = client

    def login(self, identity: str, password: str):
        data = self.client.send("POST", "/sys/admins/login", body={"identity": identity, "password": password})
        self.client.auth_store.save(data["token"], data.get("user"))
        self.client.remember_auth("admin")
        return data

    def auth_with_password(self, identity: str, password: str):
        return self.login(identity, password)

    def refresh(self):
        data = self.client._refresh("/sys/admins/refresh")
        self.client.remember_auth("admin")
        return data

    def logout(self):
        try:
            return self.client.send("POST", "/sys/admins/logout", skip_refresh=True)
        finally:
            self.client.auth_store.clear()
            self.client.remember_auth("")

    def setup(self, body: dict[str, Any]):
        return self.client.send("POST", "/sys/admins/setup", body=body)

    def list(self):
        return self.client.send("GET", "/sys/admins")

    def create(self, body: dict[str, Any]):
        return self.client.send("POST", "/sys/admins", body=body)

    def get(self, id: str):
        return self.client.send("GET", f"/sys/admins/{_segment(id)}")

    def update(self, id: str, body: dict[str, Any]):
        return self.client.send("PATCH", f"/sys/admins/{_segment(id)}", body=body)

    def delete(self, id: str):
        return self.client.send("DELETE", f"/sys/admins/{_segment(id)}")


class EntityService:
    def __init__(self, client: MantisBase, name: str):
        self.client = client
        self.name = name

    def get_list(self, limit: int | None = None, after: str | None = None, filter: Any = None, sort: str | None = None, fields: str | None = None, expand: str | None = None):
        query: dict[str, Any] = {"limit": limit, "after": after, "sort": sort, "fields": fields, "expand": expand}
        if filter is not None:
            query["filter"] = filter if isinstance(filter, str) else json.dumps(filter)
        return self.client.send("GET", f"/entities/{_segment(self.name)}", query=query)

    def list(self, **kwargs):
        return self.get_list(**kwargs)

    def get_full_list(self, **kwargs):
        items = []
        after = kwargs.get("after")
        while True:
            page = self.get_list(**{**kwargs, "after": after, "limit": kwargs.get("limit") or 100})
            items.extend(page.get("items") or [])
            if not page.get("has_more") or not page.get("cursor"):
                break
            after = page["cursor"]
        return items

    def get_one(self, id: str, fields: str | None = None, expand: str | None = None):
        return self.client.send("GET", f"/entities/{_segment(self.name)}/{_segment(id)}", query={"fields": fields, "expand": expand})

    def create(self, body: dict[str, Any], files: dict[str, tuple[str, bytes, str]] | None = None):
        """Create a record. Passing ``files`` sends the request as multipart form data.

        In that case booleans, dicts, and lists in ``body`` are JSON-encoded, and ``None`` is
        sent as an empty value, which the server stores as null. Strings are sent unchanged,
        so a string meant for a ``json`` field must already be JSON-encoded.
        """
        if files:
            return self.client.send("POST", f"/entities/{_segment(self.name)}", form=body, files=files)
        return self.client.send("POST", f"/entities/{_segment(self.name)}", body=body)

    def update(self, id: str, body: dict[str, Any], files: dict[str, tuple[str, bytes, str]] | None = None):
        """Update a record. With ``files``, ``body`` is encoded as in ``create``.

        ``None`` clears the field on the server. Leave a field out to keep its current value.
        """
        if files:
            return self.client.send("PATCH", f"/entities/{_segment(self.name)}/{_segment(id)}", form=body, files=files)
        return self.client.send("PATCH", f"/entities/{_segment(self.name)}/{_segment(id)}", body=body)

    def delete(self, id: str):
        return self.client.send("DELETE", f"/entities/{_segment(self.name)}/{_segment(id)}")

    def batch_create(self, records: list[dict[str, Any]]):
        return self.client.send("POST", f"/batch/entities/{_segment(self.name)}", body=records)

    def batch_update(self, records: list[dict[str, Any]]):
        return self.client.send("PATCH", f"/batch/entities/{_segment(self.name)}", body=records)

    def batch_delete(self, ids: list[Any]):
        return self.client.send("DELETE", f"/batch/entities/{_segment(self.name)}", body=ids)

    def subscribe(self, topic: str, cb: Callable[[Any], None]):
        t = self.name if topic == "*" else (topic if ":" in topic or topic.startswith("ch:") else f"{self.name}:{topic}")
        return self.client.subscribe(self.name if topic == "*" else t, cb)

    def unsubscribe(self):
        self.client.unsubscribe(self.name)

    def subscribe_ws(self, topic: str, cb: Callable[[Any], None]):
        t = self.name if topic == "*" else (topic if ":" in topic or topic.startswith("ch:") else f"{self.name}:{topic}")
        return self.client.subscribe_ws(self.name if topic == "*" else t, cb)

    def unsubscribe_ws(self):
        self.client.unsubscribe_ws(self.name)


class SchemaService:
    def __init__(self, client: MantisBase):
        self.client = client

    def list(self):
        return self.client.send("GET", "/schemas")

    def get(self, name_or_id: str):
        return self.client.send("GET", f"/schemas/{_segment(name_or_id)}")

    def create(self, body: dict[str, Any]):
        return self.client.send("POST", "/schemas", body=body)

    def update(self, name_or_id: str, body: dict[str, Any]):
        return self.client.send("PATCH", f"/schemas/{_segment(name_or_id)}", body=body)

    def delete(self, name_or_id: str):
        return self.client.send("DELETE", f"/schemas/{_segment(name_or_id)}")

    def check_rule(
        self,
        expr: str,
        record: bool = False,
        fields: list[dict[str, Any]] | None = None,
        user_fields: list[dict[str, Any]] | None = None,
    ):
        """Check a custom access rule expression. Admin only.

        Invalid expressions return ``valid: False`` with diagnostics instead of raising. Set ``record`` to allow
        ``@record``. ``fields`` and ``user_fields`` are ``{"name", "type"}`` items for the entity and auth entity.
        """
        body: dict[str, Any] = {"expr": expr, "record": record}
        if fields is not None:
            body["fields"] = fields
        if user_fields is not None:
            body["userFields"] = user_fields
        return self.client.send("POST", "/rules/check", body=body)


class FileService:
    def __init__(self, client: MantisBase):
        self.client = client

    def url(self, entity: str, filename: str) -> str:
        return self.client.file_url(entity, filename)

    def get(self, entity: str, filename: str):
        return self.client.send("GET", f"/files/{_segment(entity)}/{_segment(filename)}", raw=True)

    def patch_rules(self, entity: str, filename: str, body: dict[str, Any]):
        return self.client.send("PATCH", f"/files/{_segment(entity)}/{_segment(filename)}", body=body)

    def list_custom(self):
        return self.client.send("GET", "/files")

    def upload_custom(self, filename: str, content: bytes, content_type: str = "application/octet-stream"):
        return self.client.send("POST", "/files", files={"file": (filename, content, content_type)})

    def get_custom(self, file: str):
        return self.client.send("GET", f"/files/@scripts/{_segment(file)}", raw=True)

    def patch_custom(self, file: str, body: dict[str, Any]):
        return self.client.send("PATCH", f"/files/@scripts/{_segment(file)}", body=body)

    def delete_custom(self, file: str):
        return self.client.send("DELETE", f"/files/@scripts/{_segment(file)}")


class RealtimeService:
    def __init__(self, client: MantisBase):
        self.client = client

    def subscribe_sse(self, topics: str, on_event: Callable[[str, Any], None], timeout: float = 5) -> None:
        url = self.client.api_url("/realtime")
        query: dict[str, str] = {}
        if topics:
            query["topics"] = topics
        if self.client.auth_store.token:
            query["token"] = self.client.auth_store.token
        if query:
            url = f"{url}?{urlencode(query)}"
        headers = {}
        if self.client.auth_store.token:
            headers["Authorization"] = f"Bearer {self.client.auth_store.token}"
        req = Request(url, headers=headers)
        deadline = time.time() + timeout
        with urlopen(req, timeout=timeout) as resp:
            buf = ""
            while time.time() < deadline:
                remaining = max(0.1, deadline - time.time())
                try:
                    resp.fp.raw._sock.settimeout(remaining)  # type: ignore[attr-defined]
                except Exception:
                    pass
                try:
                    line = resp.readline()
                except Exception:
                    break
                if not line:
                    break
                buf += line.decode("utf-8", errors="replace")
                frames, buf = take_sse_frames(buf)
                for event, parsed in frames:
                    on_event(event, parsed)

    def subscribe(self, topic: str, cb: Callable[[Any], None]):
        return self.client.subscribe(topic, cb)

    def unsubscribe(self, topic: str | None = None):
        self.client.unsubscribe(topic)

    def subscribe_ws(self, topic: str, cb: Callable[[Any], None]):
        return self.client.subscribe_ws(topic, cb)

    def unsubscribe_ws(self, topic: str | None = None):
        self.client.unsubscribe_ws(topic)

    def auth_ws(self, token: str):
        self.client.ws_auth(token)

    def create_channel_ws(self, body: dict[str, Any]):
        self.client.ws_create_channel(body)

    def publish_ws(self, name: str, data: Any):
        self.client.ws_publish(name, data)

    def delete_channel_ws(self, name: str):
        self.client.ws_delete_channel(name)

    def list_channels(self):
        """List every in-memory channel with its owner, modes, and subscriber count. Admin only."""
        return self.client.send("GET", "/realtime/channels")

    def create_channel(self, body: dict[str, Any]):
        return self.client.send("POST", "/realtime/channels", body=body)

    def publish(self, name: str, data: Any):
        return self.client.send("POST", f"/realtime/channels/{_segment(name)}", body={"data": data})

    def delete_channel(self, name: str):
        return self.client.send("DELETE", f"/realtime/channels/{_segment(name)}")


class SettingsService:
    def __init__(self, client: MantisBase):
        self.client = client

    def get(self):
        return self.client.send("GET", "/sys/settings/config")

    def update(self, patch: dict[str, Any]):
        return self.client.send("PATCH", "/sys/settings/config", body=patch)

    def get_value(self, key: str):
        cfg = self.get()
        return cfg.get(key) if isinstance(cfg, dict) else None

    def set_value(self, key: str, value: Any):
        return self.update({key: value})

    def smtp_test(self, email: str):
        return self.client.send("POST", "/sys/settings/smtp/test", body={"email": email})


class SysService:
    def __init__(self, client: MantisBase):
        self.client = client

    def backups(self):
        return self.client.send("GET", "/sys/backups")

    def create_backup(self, body: dict[str, Any] | None = None):
        return self.client.send("POST", "/sys/backups", body=body or {})

    def backup(self, id: str):
        return self.client.send("GET", f"/sys/backups/{_segment(id)}")

    def logs(self, **query):
        return self.client.send("GET", "/sys/logs", query=query)

    def settings(self):
        return self.client.settings.get()

    def patch_settings(self, body: dict[str, Any]):
        return self.client.settings.update(body)

    def smtp_test(self, body: dict[str, Any] | None = None):
        email = (body or {}).get("email") if isinstance(body, dict) else None
        if email:
            return self.client.settings.smtp_test(str(email))
        return self.client.send("POST", "/sys/settings/smtp/test", body=body or {})

    def check_update(self):
        return self.client.send("GET", "/sys/update")

    def apply_update(self):
        return self.client.send("POST", "/sys/update")

    def api_keys(self):
        return self.client.send("GET", "/sys/api-keys")

    def create_api_key(self, body: dict[str, Any]):
        return self.client.send("POST", "/sys/api-keys", body=body)

    def delete_api_key(self, id: str):
        return self.client.send("DELETE", f"/sys/api-keys/{_segment(id)}")

    def oauth_providers(self):
        return self.client.send("GET", "/sys/oauth/providers")

    def create_oauth_provider(self, body: dict[str, Any]):
        return self.client.send("POST", "/sys/oauth/providers", body=body)

    def patch_oauth_provider(self, id: str, body: dict[str, Any]):
        return self.client.send("PATCH", f"/sys/oauth/providers/{_segment(id)}", body=body)

    def delete_oauth_provider(self, id: str):
        return self.client.send("DELETE", f"/sys/oauth/providers/{_segment(id)}")

    def enable_entity_oauth(self, body: dict[str, Any]):
        return self.client.send("POST", "/sys/oauth/entity-config", body=body)

    def disable_entity_oauth(self, body: dict[str, Any]):
        return self.client.send("DELETE", "/sys/oauth/entity-config", body=body)
