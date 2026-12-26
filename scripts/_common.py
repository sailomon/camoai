#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Common helpers shared across CamoAI benchmark and comparison scripts."""

from __future__ import annotations

import http.client
import json
import os
import select
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARY = ROOT / "build" / "camoai"

CHAT_ENDPOINT = "/v1/chat/completions"
DEFAULT_JSON_HEADERS = {"Content-Type": "application/json"}


LISTEN_PREFIX = "CamoAI listening on http://127.0.0.1:"


def _drain_output(pipe) -> None:
    try:
        while pipe.read(4096):
            pass
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def read_listening_port(process: subprocess.Popen,
                        prefix: str = LISTEN_PREFIX,
                        timeout: float = 60.0) -> int:
    """Read the port a proxy printed after binding an ephemeral socket."""
    if process.stdout is None:
        raise RuntimeError("Proxy stdout is not piped")
    fd = process.stdout.fileno()
    deadline = time.monotonic() + timeout
    line = bytearray()
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"CamoAI exited during startup with code {process.returncode}"
            )
        ready, _, _ = select.select([fd], [], [], 0.2)
        if not ready:
            continue
        chunk = os.read(fd, 1)
        if not chunk:
            raise RuntimeError("CamoAI exited before reporting a listening port")
        if chunk == b"\n":
            text = line.decode("utf-8", errors="replace").rstrip("\r")
            if text.startswith(prefix):
                port = int(text[len(prefix):])
                threading.Thread(target=_drain_output, args=(process.stdout,),
                                 daemon=True).start()
                return port
            line.clear()
        else:
            line.extend(chunk)
    raise RuntimeError("CamoAI did not report a listening port")


def _stop_process(process: subprocess.Popen) -> None:
    process.terminate()
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=30)


def launch_proxy(config_dict: dict, binary: Path | None = None) -> subprocess.Popen:
    """Start a CamoAI proxy on a kernel-assigned ephemeral port.

    Writes the config to a temporary file, sets CAMOAI_CONFIG and CAMOAI_PORT=0,
    starts the subprocess, reads the actual port from stdout and waits for the
    health check to pass. The returned Popen handle exposes the assigned port as
    ``process.port``.
    """
    if binary is None:
        binary = DEFAULT_BINARY
    config_path = Path(tempfile.mkdtemp(prefix="camoai-")) / "config.json"
    config_path.write_text(json.dumps(config_dict))
    env = os.environ.copy()
    env["CAMOAI_CONFIG"] = str(config_path)
    env["CAMOAI_PORT"] = "0"
    process = subprocess.Popen(
        [str(binary)], env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    try:
        port = read_listening_port(process)
        process.port = port
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    f"CamoAI exited during startup with code {process.returncode}"
                )
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                conn.request("GET", "/healthz")
                response = conn.getresponse()
                response.read()
                conn.close()
                if response.status == 200:
                    return process
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError("CamoAI health check timed out")
    except Exception:
        _stop_process(process)
        raise


class ChatConnection:
    """Reusable client connection for sequential keep-alive requests."""

    def __init__(self, port: int, timeout: float = 120):
        self.port = port
        self.timeout = timeout
        self.connection: http.client.HTTPConnection | None = None
        self.connections_opened = 0
        self.requests_completed = 0

    def _connect(self) -> http.client.HTTPConnection:
        if self.connection is None:
            self.connection = http.client.HTTPConnection(
                "127.0.0.1", self.port, timeout=self.timeout)
            self.connections_opened += 1
        return self.connection

    def close(self) -> None:
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def post(self, body) -> tuple[int, float, dict | None]:
        if isinstance(body, dict):
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers = DEFAULT_JSON_HEADERS
        else:
            payload = body
            headers = {"Content-Type": "application/json"} if body else {}
        started = time.perf_counter()
        connection = self._connect()
        try:
            connection.request(
                "POST", CHAT_ENDPOINT, body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            elapsed = (time.perf_counter() - started) * 1000
            status = response.status
            if response.will_close:
                self.close()
            self.requests_completed += 1
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            return status, elapsed, parsed if isinstance(parsed, dict) else None
        except (http.client.HTTPException, OSError):
            self.close()
            raise


def post_chat_completion(port: int, body) -> tuple[int, float, dict | None]:
    """POST a body to /v1/chat/completions on the given port.

    Accepts either a dict (will be JSON-serialized) or pre-serialized bytes.
    Returns (status_code, latency_ms, parsed_response_dict_or_None).
    """
    connection = ChatConnection(port)
    try:
        return connection.post(body)
    finally:
        connection.close()


def read_fixture(fixture_name: str) -> dict:
    """Read a JSON fixture from tests/fixtures/ relative to the project root."""
    fixture_path = ROOT / "tests" / "fixtures" / fixture_name
    if not fixture_path.exists():
        raise FileNotFoundError(f"Fixture not found: {fixture_path}")
    return json.loads(fixture_path.read_text())


def write_json(path: Path, data: dict) -> None:
    """Write data as pretty-printed JSON to the given path, creating parents as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def parse_metrics_output(text: str) -> dict:
    """Parse a metrics output string into a dict.

    Attempts JSON parsing first; if that fails, returns an empty dict.
    """
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except (json.JSONDecodeError, TypeError):
        pass
    return {}