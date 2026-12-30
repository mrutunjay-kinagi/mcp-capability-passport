"""Minimal MCP stdio client: initialize, then tools/list. Nothing else.

The scanner never calls a tool. It spawns the server with a cleaned
environment (no credentials or API keys inherited), a temporary HOME and
working directory, and a hard timeout per request.
"""

from __future__ import annotations

import json
import os
import selectors
import subprocess
import tempfile
import threading
import time

PROTOCOL_VERSION = "2025-06-18"
# Proxy and CA settings pass through so package runners (uvx, npx) can
# download in proxied environments. Credentials and API keys never do.
_ENV_WHITELIST = (
    "PATH", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "PATHEXT",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO",
    "NODE_USE_ENV_PROXY",
)


class ScanError(RuntimeError):
    pass


def clean_env(temp_dir: str, extra_env: dict | None = None) -> dict:
    env = {k: os.environ[k] for k in _ENV_WHITELIST if k in os.environ}
    env.update({
        "HOME": temp_dir,
        "TMPDIR": temp_dir,
        "XDG_CACHE_HOME": os.path.join(temp_dir, "cache"),
        "XDG_CONFIG_HOME": os.path.join(temp_dir, "config"),
        # Package caches default to the temp dir. An operator may point
        # them at a shared cache explicitly to avoid re-downloading.
        "UV_CACHE_DIR": os.environ.get("UV_CACHE_DIR") or os.path.join(temp_dir, "uv-cache"),
        "npm_config_cache": os.environ.get("npm_config_cache") or os.path.join(temp_dir, "npm-cache"),
        "NO_COLOR": "1",
    })
    if extra_env:
        # Explicit operator-supplied variables only. Nothing is inherited
        # beyond the whitelist above, so credentials cannot leak in by
        # accident; the caller decides exactly what the server sees.
        env.update({str(k): str(v) for k, v in extra_env.items()})
    return env


class StdioMcpClient:
    def __init__(self, command: list[str], timeout: float = 60.0, extra_env: dict | None = None):
        self.command = command
        self.timeout = timeout
        self.extra_env = extra_env or {}
        self._id = 0
        self._proc: subprocess.Popen | None = None
        self._temp: tempfile.TemporaryDirectory | None = None
        self._buffer = b""
        self.stderr_tail = ""
        self._stderr_chunks: list[bytes] = []
        # Phase timings, so a timeout says where time went. For package
        # runners (uvx, npx) download time lands in the startup phase;
        # we label it rather than pretending it is server startup.
        self.spawned_at: float | None = None
        self.first_response_at: float | None = None
        self.initialize_done_at: float | None = None
        self.list_done_at: float | None = None
        self.phase = "startup"

    def __enter__(self):
        self._temp = tempfile.TemporaryDirectory(prefix="mcp-passport-")
        try:
            self.spawned_at = time.monotonic()
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=clean_env(self._temp.name, self.extra_env),
                cwd=self._temp.name,
            )
        except OSError as exc:
            self._temp.cleanup()
            raise ScanError(f"could not start server command: {exc}") from exc
        threading.Thread(target=self._drain_stderr, daemon=True).start()
        return self

    def _drain_stderr(self) -> None:
        assert self._proc and self._proc.stderr
        while True:
            chunk = self._proc.stderr.read(8192)
            if not chunk:
                return
            self._stderr_chunks.append(chunk)
            del self._stderr_chunks[:-8]

    def stderr_text(self) -> str:
        return b"".join(self._stderr_chunks).decode("utf-8", "replace")[-2000:]

    def __exit__(self, *exc):
        proc = self._proc
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
            self.stderr_tail = self.stderr_text()
        if self._temp is not None:
            self._temp.cleanup()
        return False

    def _send(self, payload: dict) -> None:
        assert self._proc and self._proc.stdin
        line = json.dumps(payload) + "\n"
        try:
            self._proc.stdin.write(line.encode("utf-8"))
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise ScanError(f"server closed its input: {exc}") from exc

    def _read_message(self, deadline: float) -> dict:
        assert self._proc and self._proc.stdout
        sel = selectors.DefaultSelector()
        sel.register(self._proc.stdout, selectors.EVENT_READ)
        try:
            while True:
                if b"\n" in self._buffer:
                    line, self._buffer = self._buffer.split(b"\n", 1)
                    if line.strip():
                        try:
                            return json.loads(line.decode("utf-8", "replace"))
                        except json.JSONDecodeError:
                            continue  # tolerate non-JSON noise on stdout
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    runner = detect_runner(self.command)
                    hint = ""
                    if self.phase == "initialize" and runner:
                        hint = f" (startup phase includes {runner} package download time)"
                    raise ScanError(
                        f"timed out after {self.timeout:.0f}s during {self.phase}{hint}"
                    )
                if self._proc.poll() is not None and not self._buffer:
                    raise ScanError(f"server exited early with code {self._proc.returncode}: {self.stderr_text().strip()[-500:]}")
                events = sel.select(timeout=min(remaining, 1.0))
                if events:
                    chunk = os.read(self._proc.stdout.fileno(), 65536)
                    if not chunk:
                        raise ScanError(f"server closed its output before replying: {self.stderr_text().strip()[-500:]}")
                    self._buffer += chunk
        finally:
            sel.close()

    def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        req_id = self._id
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        deadline = time.monotonic() + self.timeout
        while True:
            msg = self._read_message(deadline)
            if self.first_response_at is None:
                self.first_response_at = time.monotonic()
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise ScanError(f"{method} failed: {msg['error']}")
                return msg.get("result") or {}
            if "method" in msg and "id" in msg:
                # Server-initiated request. Answer ping, refuse the rest.
                if msg["method"] == "ping":
                    self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
                else:
                    self._send({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "error": {"code": -32601, "message": "scanner does not support server requests"},
                    })
            # Notifications and unrelated messages are ignored.

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def initialize_and_list_tools(self) -> tuple[dict, list[dict]]:
        self.phase = "initialize"
        result = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-capability-passport", "version": "0.2.0"},
        })
        self.initialize_done_at = time.monotonic()
        self.notify("notifications/initialized")
        self.phase = "tools/list"
        server_info = result.get("serverInfo") or {}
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
        runner = detect_runner(self.command)
        return {
            "transport": "stdio",
            "runner": runner,
            "download_time_separated": False,
            "timings_ms": {
                "startup_to_first_response": ms(self.spawned_at, self.first_response_at),
                "initialize": ms(self.spawned_at, self.initialize_done_at),
                "tools_list": ms(self.initialize_done_at, self.list_done_at),
                "total": ms(self.spawned_at, self.list_done_at),
            },
            "timing_note": (
                "startup_to_first_response includes package download time "
                f"for {runner}; it is not pure server startup"
                if runner else
                "startup_to_first_response is spawn to first JSON-RPC reply"
            ),
        }


def detect_runner(command: list[str]) -> str | None:
    if not command:
        return None
    base = os.path.basename(str(command[0]))
    return base if base in ("uvx", "npx", "bunx", "pipx", "pnpm", "yarn") else None


def scan_stdio_timed(
    command: list[str], timeout: float = 60.0, extra_env: dict | None = None
) -> tuple[dict, list[dict], dict]:
    with StdioMcpClient(command, timeout=timeout, extra_env=extra_env) as client:
        server_info, tools = client.initialize_and_list_tools()
        return server_info, tools, client.timings()


def scan_stdio(command: list[str], timeout: float = 60.0, extra_env: dict | None = None) -> tuple[dict, list[dict]]:
    server_info, tools, _ = scan_stdio_timed(command, timeout=timeout, extra_env=extra_env)
    return server_info, tools
