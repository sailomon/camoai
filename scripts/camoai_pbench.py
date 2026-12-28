#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Pinned privaite-bench adapter for CamoAI.

The adapter starts the real local CamoAI HTTP proxy in front of an in-process
fake provider that records the forwarded request body. It exposes the four
methods required by privaite-bench's System protocol (`setup`, `detect`,
`payload`, `teardown`) and requires only the Python standard library, so it can
be copied into `pbench/systems/camoai.py` of a pinned privaite-bench checkout.

No benchmark text or raw PII is written by this module; the caller receives the
forwarded messages or spans only in memory.
"""
from __future__ import annotations

import difflib
import http.client
import http.server
import json
import os
import re
import select
import subprocess
import tempfile
import threading
import time
from pathlib import Path

PRIVAITE_BENCH_COMMIT = "4d43921be09fc5870e6ad6276d6411d31ef122bb"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARY = REPO_ROOT / "build" / "camoai"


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


def _read_listening_port(process: subprocess.Popen, timeout: float = 60.0) -> int:
    """Read the port a proxy printed after binding an ephemeral socket."""
    if process.stdout is None:
        raise RuntimeError("CamoAI stdout is not piped")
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
            if text.startswith(LISTEN_PREFIX):
                port = int(text[len(LISTEN_PREFIX):])
                threading.Thread(target=_drain_output, args=(process.stdout,),
                                 daemon=True).start()
                return port
            line.clear()
        else:
            line.extend(chunk)
    raise RuntimeError("CamoAI did not report a listening port")


class _Provider(http.server.BaseHTTPRequestHandler):
    server_version = "CamoBenchProvider/1.0"

    def log_message(self, *_args) -> None:  # keep worker stderr clean
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = None
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.recorded.append(  # type: ignore[attr-defined]
                {"path": self.path, "body": body, "headers": dict(self.headers)}
            )
            self.server.event.set()  # type: ignore[attr-defined]
        response = {
            "id": "chatcmpl-camo-bench",
            "object": "chat.completion",
            "created": 0,
            "model": "benchmark-model",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": ""},
                "finish_reason": "stop",
            }],
        }
        payload = json.dumps(response, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


_TOKEN_PATTERN = re.compile(
    r"CAMO_[0-9a-f]{12}_[0-9a-f]{3}_|CAMO_[0-9a-f]{24}_|CAMO_[A-Za-z0-9]+_|\[REDACTED\]"
)


def _align_masked_spans_detailed(text: str, masked: str) -> tuple[list[tuple[int, int, str]], dict]:
    """Map advisory tokens/redaction markers in `masked` back to original spans.

    Tokens are atomic replacements; surrounding untouched literal chunks are
    matched in order against original text, with the final literal anchored to
    the end so repeated punctuation inside replacement spans cannot confuse it.
    The returned report flags ambiguous mappings (more than one valid literal
    alignment) and fallback diff alignments so benchmark scoring can quantify
    them separately.
    """
    tokens = [match for match in _TOKEN_PATTERN.finditer(masked)]
    report = {
        "tokens": len(tokens),
        "groups": 0,
        "merged": 0,
        "ambiguous": False,
        "solutions": 1,
        "fallback": False,
    }
    if not tokens or not masked:
        return [], report
    groups: list[tuple[int, int]] = []
    for match in tokens:
        if groups and groups[-1][1] == match.start():
            groups[-1] = (groups[-1][0], match.end())
        else:
            groups.append((match.start(), match.end()))
    report["groups"] = len(groups)
    report["merged"] = len(tokens) - len(groups)
    chunks: list[str] = []
    previous = 0
    for start, end in groups:
        chunks.append(masked[previous:start])
        previous = end
    chunks.append(masked[previous:])

    from functools import lru_cache

    def candidates_for(index: int, minimum: int) -> list[int]:
        chunk = chunks[index]
        if index == 0:
            return [0] if (not chunk or text.startswith(chunk)) else []
        if index == len(chunks) - 1:
            if not chunk:
                return [len(text)] if len(text) >= minimum else []
            position = len(text) - len(chunk)
            return [position] if position >= minimum and text.endswith(chunk) else []
        found = []
        position = text.find(chunk, minimum)
        while position >= 0:
            found.append(position)
            position = text.find(chunk, position + 1)
        return found

    @lru_cache(maxsize=None)
    def solve(index: int, minimum: int) -> tuple[int, ...] | None:
        if index >= len(chunks):
            return ()
        for position in candidates_for(index, minimum):
            if index < len(chunks) - 1:
                # A replacement token consumes at least one original character.
                rest = solve(index + 1, position + len(chunks[index]) + 1)
            else:
                rest = solve(index + 1, position + len(chunks[index]))
            if rest is not None:
                return (position,) + rest
        return None

    @lru_cache(maxsize=None)
    def solution_count(index: int, minimum: int, cap: int = 2) -> int:
        if index >= len(chunks):
            return 1
        total = 0
        for position in candidates_for(index, minimum):
            if index < len(chunks) - 1:
                total += solution_count(index + 1, position + len(chunks[index]) + 1, cap)
            else:
                total += solution_count(index + 1, position + len(chunks[index]), cap)
            if total >= cap:
                return cap
        return total

    count = solution_count(0, 0)
    report["solutions"] = count
    report["ambiguous"] = count > 1
    positions = solve(0, 0)
    if positions is not None:
        spans = []
        for index in range(len(groups)):
            span_start = positions[index] + len(chunks[index])
            span_end = positions[index + 1]
            if span_end > span_start:
                spans.append((span_start, span_end, "direct"))
        if spans:
            return spans, report
    # Safe fallback for unexpected literal remapping: character-level diff.
    report["fallback"] = True
    spans = []
    matcher = difflib.SequenceMatcher(None, text, masked, autojunk=False)
    for tag, i1, i2, _j1, _j2 in matcher.get_opcodes():
        if tag in ("replace", "delete") and i2 > i1:
            spans.append((i1, i2, "direct"))
    return spans, report


def _align_masked_spans(text: str, masked: str) -> list[tuple[int, int, str]]:
    """Compatibility wrapper returning only the aligned direct spans."""
    spans, _report = _align_masked_spans_detailed(text, masked)
    return spans


class _ProviderServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, _Provider)
        self.lock = threading.Lock()
        self.recorded: list[dict] = []
        self.event = threading.Event()


def _exact_scores(text: str, masked: str, trace: Path):
    # One single-message detect request must yield one masking pass. Never guess
    # which pass belonged to the message or infer boundaries from punctuation.
    raw = text.encode()
    records = trace.read_text().splitlines()
    if len(records) != 1:
        raise RuntimeError('Expected exactly one proxy masking pass')
    size, forwarded, decisions = json.loads(records[0])
    if size != len(raw) or forwarded != len(masked.encode()):
        raise RuntimeError('Proxy span length mismatch')
    cursor = position = offset = 0
    scores = []
    for start, end, redact in decisions:
        if not cursor <= start < end <= size:
            raise RuntimeError('Invalid proxy decision range')
        gap = raw[cursor:start].decode()
        begin = position + len(gap)
        position = begin + len(raw[start:end].decode())
        token = _TOKEN_PATTERN.match(masked, offset + len(gap))
        if (not masked.startswith(gap, offset) or not token
                or (token.group() == '[REDACTED]') != redact):
            raise RuntimeError('Proxy decision differs from forwarded replacement')
        scores.append((begin, position, 'direct'))
        offset = token.end()
        cursor = end
    if masked[offset:] != raw[cursor:].decode():
        raise RuntimeError('Proxy decision differs from forwarded suffix')
    return scores


class System:
    """privaite-bench System implementation backed by the real CamoAI proxy."""

    supports_text = True
    supports_payload = True

    def __init__(self, binary: str | Path | None = None, config: dict | None = None):
        self.exact_proxy = os.environ.get('CAMOAI_BENCH_EXACT_PROXY')
        self.trace: Path | None = None
        self.binary = Path(self.exact_proxy or binary or os.environ.get("CAMOAI_BENCH_BINARY") or DEFAULT_BINARY)
        self.config_override = config
        self.process: subprocess.Popen | None = None
        self.provider: _ProviderServer | None = None
        self.tempdir: tempfile.TemporaryDirectory | None = None
        self.port = 0
        self.config_path: Path | None = None

    def _proxy_config(self, mock_port: int, port: int) -> dict:
        config: dict = {}
        configured_path = os.environ.get("CAMOAI_BENCH_CONFIG")
        if self.exact_proxy and self.config_override is None:
            profile = os.environ.get("CAMOAI_CONFIG")
            if profile and configured_path and Path(profile).resolve() != Path(configured_path).resolve():
                raise RuntimeError('Conflicting proxy and benchmark profiles')
            configured_path = configured_path or profile
        if self.config_override is not None:
            config = json.loads(json.dumps(self.config_override))
        elif configured_path:
            config = json.loads(Path(configured_path).read_text())
        config.setdefault("server", {})
        config["server"]["port"] = port
        config["server"].setdefault("workers", 4)
        config["server"].setdefault("max_concurrent_requests", 2)
        config["providers"] = {"mock": {"base_url": f"http://127.0.0.1:{mock_port}/v1"}}
        config["default_provider"] = "mock"
        config["fallback_provider"] = "mock"
        config["responses"] = "mock"
        config["messages"] = "mock"
        return config

    def setup(self) -> None:
        if not self.binary.exists():
            raise RuntimeError(f"CamoAI binary not found: {self.binary}")
        self.provider = _ProviderServer(("127.0.0.1", 0))
        mock_port = self.provider.server_address[1]
        thread = threading.Thread(target=self.provider.serve_forever, daemon=True)
        thread.start()
        self.port = 0
        self.tempdir = tempfile.TemporaryDirectory(prefix="camoai-pbench-")
        self.config_path = Path(self.tempdir.name) / "config.json"
        self.config_path.write_text(json.dumps(self._proxy_config(mock_port, 0)))
        env = os.environ.copy()
        env["CAMOAI_CONFIG"] = str(self.config_path)
        env["CAMOAI_PORT"] = "0"
        if self.exact_proxy:
            self.trace = Path(self.tempdir.name) / 'decisions.jsonl'
            env['CAMOAI_TEST_SPAN_FILE'] = str(self.trace)
        self.process = subprocess.Popen(
            [str(self.binary)], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            self.port = _read_listening_port(self.process)
        except Exception:
            self.teardown()
            raise
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"CamoAI exited during startup with code {self.process.returncode}")
            try:
                status, _, _ = self._request("GET", "/healthz")
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        self.teardown()
        raise RuntimeError("CamoAI health check timed out")

    def _request(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        try:
            payload = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers = {"Content-Type": "application/json"} if payload is not None else {}
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            data = response.read()
            try:
                parsed = json.loads(data.decode("utf-8")) if data else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = {}
            return response.status, parsed if isinstance(parsed, dict) else {}, data
        finally:
            connection.close()

    def _classify_error(self, status: int, parsed: dict) -> dict:
        error = parsed.get("error") if isinstance(parsed, dict) else None
        code = error.get("code") if isinstance(error, dict) else None
        if status == 403:
            return {"blocked": {"status": status, "code": code}}
        if status in (400, 404, 405, 413, 415, 422):
            return {"failed_closed": {"kind": "unsupported", "status": status, "code": code}}
        return {"failed_closed": {"kind": "error", "status": status, "code": code}}

    def payload(self, messages, lang: str):
        del lang
        if self.provider is None or self.process is None:
            self.setup()
        with self.provider.lock:
            self.provider.recorded.clear()
        self.provider.event.clear()
        request = {"model": "benchmark-model", "messages": messages}
        status, parsed, _ = self._request("POST", "/v1/chat/completions", request)
        if status != 200:
            return self._classify_error(status, parsed)
        if not self.provider.event.wait(timeout=30):
            return {"failed_closed": {"kind": "no_upstream", "status": status}}
        with self.provider.lock:
            recorded = list(self.provider.recorded)
        for event in recorded:
            body = event.get("body")
            if isinstance(body, dict) and isinstance(body.get("messages"), list):
                return body["messages"]
        return {"failed_closed": {"kind": "no_upstream", "status": status}}

    def detect(self, text: str, lang: str):
        del lang
        if self.provider is None or self.process is None:
            self.setup()
        with self.provider.lock:
            self.provider.recorded.clear()
        self.provider.event.clear()
        if self.trace:
            self.trace.write_text('')
        request = {
            "model": "benchmark-model",
            "messages": [{"role": "user", "content": text}],
        }
        status, parsed, _ = self._request("POST", "/v1/chat/completions", request)
        if status != 200:
            error = self._classify_error(status, parsed)
            raise RuntimeError(f"CamoAI detection request failed: {error}")
        if not self.provider.event.wait(timeout=30):
            raise RuntimeError("CamoAI did not forward the detection request")
        with self.provider.lock:
            recorded = list(self.provider.recorded)
        masked = text
        for event in recorded:
            body = event.get("body")
            if isinstance(body, dict) and body.get("messages"):
                content = body["messages"][0].get("content")
                if isinstance(content, str):
                    masked = content
                    break
        else:
            raise RuntimeError('Missing forwarded detection content')
        if self.trace:
            spans = _exact_scores(text, masked, self.trace)
            report = dict(tokens=len(spans), ambiguous=False, solutions=1, fallback=False, source='proxy')
        else:
            spans, report = _align_masked_spans_detailed(text, masked)
        self.last_span_report = report
        return spans

    def info(self) -> dict:
        return {
            "system": "camoai",
            "span_source": "proxy" if self.exact_proxy else "reconstructed",
            "pinned_privaite_bench": PRIVAITE_BENCH_COMMIT,
            "binary": str(self.binary),
            "config": str(self.config_path) if self.config_path else None,
            "transport": "local HTTP proxy over fake provider",
        }

    def teardown(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=30)
            self.process = None
        if self.provider is not None:
            self.provider.shutdown()
            self.provider.server_close()
            self.provider = None
        if self.tempdir is not None:
            self.tempdir.cleanup()
            self.tempdir = None
            self.config_path = None


# Registry entry that scripts/privaite_bench.py installs into a pinned checkout.
REGISTRY_ENTRY = (
    '    System("camoai", "CamoAI local HTTP proxy", "harness", "integration", '
    'True, True, "local", '
    '"local HTTP adapter; pinned in the CamoAI repository"),'
)
