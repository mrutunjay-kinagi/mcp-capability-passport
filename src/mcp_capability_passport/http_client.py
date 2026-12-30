"""Minimal streamable-HTTP MCP client: initialize, then tools/list.

Stdlib only (urllib). Handles JSON and text/event-stream responses,
Mcp-Session-Id session headers, and pagination. Never calls a tool.

Auth values come from environment variables named by the operator; the
values themselves are never recorded in a passport.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .stdio_client import PROTOCOL_VERSION, ScanError

_USER_AGENT = "mcp-capability-passport/0.2.0"


def redact_url(url: str) -> str:
    """Strip credentials and secret-looking query values from a URL."""
    parts = urllib.parse.urlsplit(url)
    netloc = parts.hostname or ""
    if parts.port:
        netloc += f":{parts.port}"
    query = []
    for key, value in urllib.parse.parse_qsl(parts.query):
        if any(word in key.lower() for word in ("key", "token", "secret", "auth", "password")):
            value = "<redacted>"
        query.append((key, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path, urllib.parse.urlencode(query), "")
    )


def parse_sse(body: str) -> list[dict]:
    """Extract JSON messages from a text/event-stream body."""
    messages = []
    data_lines: list[str] = []

    def flush():
        if data_lines:
            payload = "\n".join(data_lines)
            try:
                messages.append(json.loads(payload))
            except json.JSONDecodeError:
                pass
            data_lines.clear()

    for line in body.splitlines():
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif not line.strip():
            flush()
    flush()
    return messages


class HttpMcpClient:
    def __init__(
        self,
        url: str,
        timeout: float = 30.0,
        auth_env: str | None = None,
        header_env: dict[str, str] | None = None,
    ):
        self.url = url
        self.timeout = timeout
        self.auth_env = auth_env
        self.header_env = header_env or {}
        self.session_id: str | None = None
        self._id = 0
        self.phase = "connect"
        self.started_at: float | None = None
        self.initialize_done_at: float | None = None
        self.list_done_at: float | None = None

    def _headers(self) -> dict:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "User-Agent": _USER_AGENT,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.auth_env:
            value = os.environ.get(self.auth_env)
            if not value:
                raise ScanError(
                    f"auth environment variable {self.auth_env} is not set"
                )
            headers["Authorization"] = f"Bearer {value}"
        for header, env_name in self.header_env.items():
            value = os.environ.get(env_name)
            if not value:
                raise ScanError(f"header environment variable {env_name} is not set")
            headers[header] = value
        return headers

    def _post(self, payload: dict, timeout: float | None = None) -> tuple[int, dict, str]:
        """POST and read only until a complete reply is available.

        Streamable HTTP servers may keep an SSE response open after the
        JSON-RPC reply; reading to EOF would hang until timeout. We read
        incrementally and stop once a message with our request id (or a
        full Content-Length body) has arrived. urllib is used so standard
        proxy environment variables keep working.
        """
        timeout = self.timeout if timeout is None else timeout
        request = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        try:
            response = urllib.request.urlopen(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            body = exc.read(500).decode("utf-8", "replace") if exc.fp else ""
            if exc.code in (401, 403):
                raise ScanError(
                    f"server returned HTTP {exc.code} during {self.phase}: "
                    "authentication required or refused. Supply a token with "
                    "--auth-env ENV_VAR_NAME (the value stays in your "
                    f"environment). Response: {body.strip()[:200]}"
                ) from exc
            raise ScanError(
                f"server returned HTTP {exc.code} during {self.phase}: {body.strip()[:300]}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ScanError(
                f"could not reach {redact_url(self.url)} during {self.phase}: {exc}"
            ) from exc
        with response:
            status = response.status
            headers = {k.lower(): v for k, v in response.headers.items()}
            chunks: list[bytes] = []
            deadline = time.monotonic() + timeout
            want_id = payload.get("id")
            while time.monotonic() < deadline:
                try:
                    chunk = response.read1(65536)
                except (TimeoutError, OSError):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                text = b"".join(chunks).decode("utf-8", "replace")
                if want_id is None:
                    break
                if self._reply_present(text, headers, want_id):
                    break
                length = headers.get("content-length")
                if length and sum(len(c) for c in chunks) >= int(length):
                    break
            return status, headers, b"".join(chunks).decode("utf-8", "replace")

    @staticmethod
    def _reply_present(text: str, headers: dict, want_id) -> bool:
        content_type = headers.get("content-type", "")
        messages: list = []
        if "text/event-stream" in content_type or text.lstrip().startswith(("event:", "data:")):
            messages = parse_sse(text)
        elif text.strip():
            try:
                parsed = json.loads(text)
                messages = parsed if isinstance(parsed, list) else [parsed]
            except json.JSONDecodeError:
                return False
        return any(isinstance(m, dict) and m.get("id") == want_id for m in messages)

    def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        req_id = self._id
        status, headers, body = self._post(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        )
        session = headers.get("mcp-session-id")
        if session:
            self.session_id = session
        content_type = headers.get("content-type", "")
        messages: list[dict] = []
        if "text/event-stream" in content_type or body.lstrip().startswith(("event:", "data:")):
            messages = parse_sse(body)
        elif body.strip():
            try:
                parsed = json.loads(body)
                messages = parsed if isinstance(parsed, list) else [parsed]
            except json.JSONDecodeError as exc:
                raise ScanError(
                    f"unparseable response during {self.phase} "
                    f"(HTTP {status}, {content_type}): {body[:200]}"
                ) from exc
        for msg in messages:
            if isinstance(msg, dict) and msg.get("id") == req_id:
                if "error" in msg:
                    raise ScanError(f"{method} failed: {msg['error']}")
                return msg.get("result") or {}
        raise ScanError(
            f"no JSON-RPC reply to {method} in HTTP {status} response "
            f"({content_type or 'no content type'})"
        )

    def notify(self, method: str) -> None:
        # Notifications may return 202 with no body. A failure here is not
        # fatal for tools/list on most servers, so only auth errors raise.
        try:
            self._post({"jsonrpc": "2.0", "method": method}, timeout=min(3.0, self.timeout))
        except ScanError as exc:
            if "401" in str(exc) or "403" in str(exc):
                raise

    def initialize_and_list_tools(self) -> tuple[dict, list[dict]]:
        self.started_at = time.monotonic()
        self.phase = "initialize"
        result = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-capability-passport", "version": "0.2.0"},
        })
        self.initialize_done_at = time.monotonic()
        self.notify("notifications/initialized")
        server_info = result.get("serverInfo") or {}
        self.phase = "tools/list"
        tools: list[dict] = []
        cursor = None
        while True:
            params = {"cursor": cursor} if cursor else {}
            page = self.request("tools/list", params)
            tools.extend(page.get("tools") or [])
            cursor = page.get("nextCursor")
            if not cursor:
                break
        self.list_done_at = time.monotonic()
        self.phase = "done"
        return server_info, tools

    def timings(self) -> dict:
        def ms(start, end):
            if start is None or end is None:
                return None
            return round((end - start) * 1000)

        return {
            "transport": "streamable-http",
            "runner": None,
            "download_time_separated": True,
            "timings_ms": {
                "initialize": ms(self.started_at, self.initialize_done_at),
                "tools_list": ms(self.initialize_done_at, self.list_done_at),
                "total": ms(self.started_at, self.list_done_at),
            },
            "timing_note": "remote server; no package download involved",
        }


def scan_http(
    url: str,
    timeout: float = 30.0,
    auth_env: str | None = None,
    header_env: dict[str, str] | None = None,
) -> tuple[dict, list[dict], dict]:
    client = HttpMcpClient(url, timeout=timeout, auth_env=auth_env, header_env=header_env)
    server_info, tools = client.initialize_and_list_tools()
    return server_info, tools, client.timings()
