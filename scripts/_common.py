#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Common helpers shared across CamoAI benchmark and comparison scripts."""

from __future__ import annotations

import http.client
import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARY = ROOT / "build" / "camoai"

CHAT_ENDPOINT = "/v1/chat/completions"
DEFAULT_JSON_HEADERS = {"Content-Type": "application/json"}


def _free_port() -> int:
    """Return a free port on localhost (127.0.0.1)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def launch_proxy(config_dict: dict, port: int, binary: Path | None = None) -> subprocess.Popen:
    """Start a CamoAI proxy with the given config dict on the given port.

    Writes the config to a temporary file, sets CAMOAI_CONFIG and CAMOAI_PORT,
    starts the subprocess, and waits for the health check to pass.

    Returns the subprocess.Popen handle.
    """
    if binary is None:
        binary = DEFAULT_BINARY
    config_path = Path(tempfile.mkdtemp(prefix="camoai-")) / "config.json"
    config_path.write_text(json.dumps(config_dict))
    env = {}
    for key in ["CAMOAI_CONFIG", "CAMOAI_PORT"]:
        env[key] = ""
    env["CAMOAI_CONFIG"] = str(config_path)
    env["CAMOAI_PORT"] = str(port)
    process = subprocess.Popen(
        [str(binary)], env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"CamoAI exited during startup with code {process.returncode}"
            )
        try:
            import http.client as _hc
            conn = _hc.HTTPConnection("127.0.0.1", port, timeout=1)
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            response.read()
            conn.close()
            if response.status == 200:
                return process
        except OSError:
            pass
        time.sleep(0.05)
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
    raise RuntimeError("CamoAI health check timed out")


def post_chat_completion(port: int, body) -> tuple[int, float, dict | None]:
    """POST a body to /v1/chat/completions on the given port.

    Accepts either a dict (will be JSON-serialized) or pre-serialized bytes.
    Returns (status_code, latency_ms, parsed_response_dict_or_None).
    """
    import time

    started = time.perf_counter()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=45)
    try:
        if isinstance(body, dict):
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers = DEFAULT_JSON_HEADERS
        else:
            payload = body
            headers = {"Content-Type": "application/json"} if body else {}
        connection.request("POST", CHAT_ENDPOINT, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        elapsed = (time.perf_counter() - started) * 1000
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        return response.status, elapsed, parsed if isinstance(parsed, dict) else None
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