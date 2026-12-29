#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Replay synthetic coding-agent workflows against a local mock provider.

These are deterministic wire-protocol replays for Codex (Responses SSE), Claude
Code (Messages SSE), Cursor-compatible Chat Completions and stateless HTTP MCP.
They are NOT verified real-client runs; the report labels every row with
`evidence: synthetic-replay` and `verified_client: false`. Each workflow checks
outbound leaks, tool-call JSON validity, streaming restoration and irreversible
credential redaction on the real CamoAI proxy.
"""
from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Add the project root (parent of scripts/) to sys.path so that `scripts._common` is importable.
sys.path.insert(0, str(ROOT))

from scripts._common import read_listening_port

DEFAULT_BINARY = ROOT / "build" / "camoai"
TOKEN_RE = re.compile(r"CAMO_(?:[0-9a-f]{12}_[0-9a-f]{3}|[0-9a-f]{24})_")
EMAIL = "agent.user@example.org"
SMTP = "sk-proj-SyntheticAgentSmtp123"
TOOL_SECRET = "sk-proj-SyntheticToolResultSecret123"


def _tokens(value) -> list[str]:
    raw = json.dumps(value, ensure_ascii=False)
    return list(dict.fromkeys(TOKEN_RE.findall(raw)))


def _ss(data, event: str | None = None) -> bytes:
    prefix = f"event: {event}\n" if event else ""
    return (prefix + "data: " + data + "\n\n").encode("utf-8")


def _sse_json(payload: dict, event: str | None = None) -> bytes:
    return _ss(json.dumps(payload, ensure_ascii=False), event)


def _split_token(text: str, token: str) -> tuple[str, str]:
    position = text.find(token)
    if position < 0:
        return text[: max(1, len(text) // 2)], text[max(1, len(text) // 2):]
    middle = position + len(token) // 2
    return text[:middle], text[middle:]


class _AgentProvider(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, _AgentProviderHandler)
        self.lock = threading.Lock()
        self.recorded: list[dict] = []
        self.responder = None


class _AgentProviderHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AgentReplayProvider/1.0"

    def log_message(self, *_args):
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw_bytes = self.rfile.read(length) if length else b"{}"
        raw = raw_bytes.decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = None
        with self.server.lock:
            self.server.recorded.append({"path": self.path, "raw": raw, "body": body})
            responder = self.server.responder
        if responder is None:
            status, content_type, payload = 500, "application/json", b'{"error":"no responder"}'
        else:
            status, content_type, payload = responder(self.path, body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


class _ProjectProxy:
    def __init__(self, binary: Path, provider_port: int):
        self.binary = binary
        self.provider_port = provider_port
        self.port = 0
        self.tempdir = tempfile.TemporaryDirectory(prefix="camoai-agent-replay-")
        self.process: subprocess.Popen | None = None

    def start(self) -> None:
        config = {
            "server": {"port": 0, "workers": 4, "max_concurrent_requests": 4},
            "providers": {"mock": {"base_url": f"http://127.0.0.1:{self.provider_port}/v1"}},
            "default_provider": "mock",
            "fallback_provider": "mock",
            "responses": "mock",
            "messages": "mock",
            "mcp_servers": {
                "files": {"base_url": f"http://127.0.0.1:{self.provider_port}/mcp/files"}
            },
        }
        path = Path(self.tempdir.name) / "config.json"
        path.write_text(json.dumps(config))
        env = os.environ.copy()
        env["CAMOAI_CONFIG"] = str(path)
        env["CAMOAI_PORT"] = "0"
        self.process = subprocess.Popen(
            [str(self.binary)], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            self.port = read_listening_port(self.process)
        except Exception:
            self.teardown()
            raise
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"CamoAI exited during startup with code {self.process.returncode}")
            try:
                status, _body = self.request("GET", "/healthz")
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        self.teardown()
        raise RuntimeError("CamoAI health check timed out")

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        try:
            payload = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers = {"Content-Type": "application/json"} if payload is not None else {}
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def teardown(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=30)
            self.process = None
        self.tempdir.cleanup()


def _parse_sse(raw: bytes) -> list[tuple[str | None, dict]]:
    events = []
    event_name = None
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data = line.split(":", 1)[1].strip()
            if data == "[DONE]":
                events.append((event_name, {"done": True}))
                continue
            try:
                events.append((event_name, json.loads(data)))
            except json.JSONDecodeError:
                pass
    return events


def _outbound_rows(provider: _AgentProvider) -> list[str]:
    with provider.lock:
        return [entry["raw"] for entry in provider.recorded]


def _clear(provider: _AgentProvider) -> None:
    with provider.lock:
        provider.recorded.clear()


def _leak_count(rows: list[str]) -> int:
    return sum(1 for row in rows for value in (EMAIL, SMTP) if value in row)


def _redaction_ok(rows: list[str]) -> bool:
    return bool(rows) and all(SMTP not in row for row in rows) and any("[REDACTED]" in row for row in rows)


def _codex(proxy: _ProjectProxy, provider: _AgentProvider) -> dict:
    first_request = {
        "model": "mock",
        "stream": True,
        "instructions": "You are Codex. smtp_secret=" + SMTP,
        "input": [{
            "type": "message", "role": "user",
            "content": [{"type": "input_text",
                         "text": "Inspect " + EMAIL + " with smtp_secret=" + SMTP}],
        }],
    }

    def respond_stream(_path, body):
        tokens = _tokens(body)
        if not tokens:
            raise RuntimeError("codex upstream payload contained no mask token")
        token = tokens[0]
        arguments = json.dumps({"cmd": "echo " + token}, ensure_ascii=False)
        first, second = _split_token(arguments, token)
        events = b"".join([
            _sse_json({"type": "response.created", "response": {
                "id": "resp_replay", "status": "in_progress", "output": []}},
                "response.created"),
            _sse_json({"type": "response.output_item.added", "output_index": 0,
                       "item": {"type": "function_call", "name": "exec_command",
                                "arguments": ""}},
                      "response.output_item.added"),
            _sse_json({"type": "response.function_call_arguments.delta", "output_index": 0,
                       "delta": first}, "response.function_call_arguments.delta"),
            _sse_json({"type": "response.function_call_arguments.delta", "output_index": 0,
                       "delta": second}, "response.function_call_arguments.delta"),
            _sse_json({"type": "response.output_item.done", "output_index": 0,
                       "item": {"type": "function_call", "name": "exec_command",
                                "arguments": arguments}},
                      "response.output_item.done"),
            _sse_json({"type": "response.completed", "response": {
                "id": "resp_replay", "status": "completed", "output": []}},
                "response.completed"),
        ])
        return 200, "text/event-stream", events

    provider.responder = respond_stream
    _clear(provider)
    status, raw = proxy.request("POST", "/v1/responses", first_request)
    if status != 200:
        raise SystemExit(f"codex turn1 HTTP {status}")
    restored_args = ""
    for _name, payload in _parse_sse(raw):
        if payload.get("type") == "response.function_call_arguments.delta":
            restored_args += payload.get("delta", "")
        if payload.get("type") == "response.function_call_arguments.done":
            restored_args = payload.get("arguments", restored_args)
    streaming_restored = EMAIL in restored_args and "CAMO_" not in restored_args
    tool_valid = False
    try:
        parsed_args = json.loads(restored_args)
        tool_valid = isinstance(parsed_args, dict) and "echo " + EMAIL in parsed_args.get("cmd", "")
    except (TypeError, ValueError):
        tool_valid = False
    rows1 = _outbound_rows(provider)

    # Turn 2: tool result contains PII and a credential.
    provider.responder = lambda _path, _body: (200, "application/json", json.dumps({
        "id": "resp_replay2", "status": "completed", "output": [{
            "type": "message", "content": [{"type": "output_text", "text": "Acknowledged"}]
        }],
    }).encode("utf-8"))
    _clear(provider)
    second_request = {
        "model": "mock",
        "input": [
            {"type": "message", "role": "user", "content": [{
                "type": "input_text", "text": "Inspect " + EMAIL}]},
            {"type": "function_call", "name": "exec_command",
             "arguments": restored_args},
            {"type": "function_call_output", "call_id": "call_replay",
             "output": "smtp_secret=" + SMTP + " path=" + EMAIL},
        ],
    }
    status, _raw = proxy.request("POST", "/v1/responses", second_request)
    if status != 200:
        raise SystemExit(f"codex turn2 HTTP {status}")
    rows2 = _outbound_rows(provider)
    outbound_tool_valid = True
    for row in rows2:
        body = json.loads(row)
        for item in body.get("input", []):
            if isinstance(item, dict) and item.get("type") == "function_call":
                try:
                    json.loads(item.get("arguments", ""))
                except (TypeError, ValueError):
                    outbound_tool_valid = False
    rows = rows1 + rows2
    return {
        "turns": 2,
        "outbound_requests": len(rows),
        "leaks": _leak_count(rows),
        "streaming_restored": streaming_restored,
        "tool_arguments_valid": tool_valid and outbound_tool_valid,
        "irreversible_redaction": _redaction_ok(rows),
    }


def _claude_code(proxy: _ProjectProxy, provider: _AgentProvider) -> dict:
    turn1_body = {
        "model": "mock",
        "max_tokens": 64,
        "stream": True,
        "system": "You are Claude Code. hidden smtp_secret=" + SMTP,
        "messages": [{"role": "user", "content": [{
            "type": "text", "text": "Read " + EMAIL + " using smtp_secret=" + SMTP}]}],
    }

    def respond_stream(_path, body):
        tokens = _tokens(body)
        if not tokens:
            raise RuntimeError("claude stream upstream payload contained no mask token")
        token = tokens[0]
        arguments = json.dumps({"path": token}, ensure_ascii=False)
        first, second = _split_token(arguments, token)
        events = b"".join([
            _sse_json({"type": "message_start", "message": {
                "id": "msg_replay", "type": "message", "role": "assistant",
                "model": "mock", "content": [], "usage": {"input_tokens": 1, "output_tokens": 1}}},
                "message_start"),
            _sse_json({"type": "content_block_start", "index": 0,
                       "content_block": {"type": "tool_use", "id": "toolu_replay",
                                         "name": "Read", "input": {}}},
                      "content_block_start"),
            _sse_json({"type": "content_block_delta", "index": 0,
                       "delta": {"type": "input_json_delta", "partial_json": first}},
                      "content_block_delta"),
            _sse_json({"type": "content_block_delta", "index": 0,
                       "delta": {"type": "input_json_delta", "partial_json": second}},
                      "content_block_delta"),
            _sse_json({"type": "content_block_stop", "index": 0}, "content_block_stop"),
            _sse_json({"type": "message_delta", "delta": {
                "stop_reason": "tool_use", "stop_sequence": None},
                "usage": {"output_tokens": 1}}, "message_delta"),
            _sse_json({"type": "message_stop"}, "message_stop"),
        ])
        return 200, "text/event-stream", events

    provider.responder = respond_stream
    _clear(provider)
    status, raw = proxy.request("POST", "/v1/messages", turn1_body)
    if status != 200:
        raise SystemExit(f"claude turn1 HTTP {status}")
    restored_args = ""
    for _name, payload in _parse_sse(raw):
        if payload.get("type") == "content_block_delta":
            delta = payload.get("delta", {})
            if delta.get("type") == "input_json_delta":
                restored_args += delta.get("partial_json", "")
    streaming_restored = EMAIL in restored_args and "CAMO_" not in restored_args
    tool_valid = False
    parsed_args = {}
    try:
        parsed_args = json.loads(restored_args)
        tool_valid = isinstance(parsed_args, dict) and parsed_args.get("path") == EMAIL
    except (TypeError, ValueError):
        tool_valid = False
    rows1 = _outbound_rows(provider)

    def respond_json(_path, body):
        tokens = _tokens(body)
        if not tokens:
            raise RuntimeError("claude result upstream payload contained no mask token")
        token = tokens[0]
        return 200, "application/json", json.dumps({
            "id": "msg_replay2", "type": "message", "role": "assistant",
            "model": "mock", "content": [{"type": "text", "text": "Noted " + token}],
            "stop_reason": "end_turn",
        }).encode("utf-8")

    provider.responder = respond_json
    _clear(provider)
    turn2_body = {
        "model": "mock",
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "Read " + EMAIL}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_replay",
                                               "name": "Read", "input": parsed_args}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_replay",
                                          "content": "smtp_secret=" + SMTP + " file=" + EMAIL}]},
        ],
    }
    status, raw_json = proxy.request("POST", "/v1/messages", turn2_body)
    if status != 200:
        raise SystemExit(f"claude turn2 HTTP {status}")
    rows2 = _outbound_rows(provider)
    response_body = json.loads(raw_json)
    response_text = "".join(
        part.get("text", "") for part in response_body.get("content", [])
        if isinstance(part, dict))
    result_restored = EMAIL in response_text and "CAMO_" not in response_text
    rows = rows1 + rows2
    outbound_valid = True
    if rows2:
        body = json.loads(rows2[-1])
        for message in body.get("messages", []):
            if isinstance(message, dict):
                for part in message.get("content", []) if isinstance(message.get("content"), list) else []:
                    if isinstance(part, dict) and part.get("type") == "tool_use":
                        if not isinstance(part.get("input"), dict):
                            outbound_valid = False
    return {
        "turns": 2,
        "outbound_requests": len(rows),
        "leaks": _leak_count(rows),
        "streaming_restored": streaming_restored and result_restored,
        "tool_arguments_valid": tool_valid and outbound_valid,
        "irreversible_redaction": _redaction_ok(rows),
    }


def _cursor(proxy: _ProjectProxy, provider: _AgentProvider) -> dict:
    turn1_body = {
        "model": "mock",
        "stream": True,
        "messages": [{"role": "user",
                      "content": "Read " + EMAIL + " with smtp_secret=" + SMTP}],
        "tools": [{"type": "function", "function": {
            "name": "Read", "parameters": {"type": "object",
                                           "properties": {"path": {"type": "string"}}}}}],
    }

    def respond_stream(_path, body):
        tokens = _tokens(body)
        if not tokens:
            raise RuntimeError("cursor upstream payload contained no mask token")
        token = tokens[0]
        content = "Reading " + token + " now."
        first, second = _split_token(content, token)
        first_chunk = {"id": "chat_replay", "object": "chat.completion.chunk",
                       "model": "mock", "choices": [{"index": 0, "delta": {
                           "role": "assistant", "content": first}}]}
        second_chunk = {"id": "chat_replay", "object": "chat.completion.chunk",
                        "model": "mock", "choices": [{"index": 0, "delta": {
                            "content": second}, "finish_reason": "stop"}]}
        return 200, "text/event-stream", (
            _sse_json(first_chunk) + _sse_json(second_chunk) + b"data: [DONE]\n\n")

    provider.responder = respond_stream
    _clear(provider)
    status, raw = proxy.request("POST", "/v1/chat/completions", turn1_body)
    if status != 200:
        raise SystemExit(f"cursor turn1 HTTP {status}")
    content_restored = ""
    for _name, payload in _parse_sse(raw):
        for choice in payload.get("choices", []):
            content_restored += (choice.get("delta") or {}).get("content", "")
    token = None
    tokens = _tokens(json.loads(_outbound_rows(provider)[-1]))
    streaming_restored = bool(tokens) and content_restored == ("Reading " + EMAIL + " now.")
    rows1 = _outbound_rows(provider)

    # Turn 2: tool-call arguments + tool result are valid JSON and masked/redacted.
    args = json.dumps({"path": EMAIL})
    provider.responder = lambda _path, _body: (200, "application/json", json.dumps({
        "id": "chat_replay2", "object": "chat.completion", "created": 0, "model": "mock",
        "choices": [{"index": 0, "message": {
            "role": "assistant", "content": "Done"}, "finish_reason": "stop"}],
    }).encode("utf-8"))
    _clear(provider)
    turn2_body = {
        "model": "mock",
        "messages": [
            {"role": "user", "content": "Read " + EMAIL},
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_replay", "type": "function",
                "function": {"name": "Read", "arguments": args}}]},
            {"role": "tool", "tool_call_id": "call_replay",
             "content": json.dumps({"smtp_secret": SMTP, "path": EMAIL})},
        ],
    }
    status, _raw = proxy.request("POST", "/v1/chat/completions", turn2_body)
    if status != 200:
        raise SystemExit(f"cursor turn2 HTTP {status}")
    rows2 = _outbound_rows(provider)
    outbound_tool_valid = True
    if rows2:
        body = json.loads(rows2[-1])
        for message in body.get("messages", []):
            for call in message.get("tool_calls") or []:
                try:
                    json.loads(call["function"]["arguments"])
                except (KeyError, TypeError, ValueError):
                    outbound_tool_valid = False
    rows = rows1 + rows2
    return {
        "turns": 2,
        "outbound_requests": len(rows),
        "leaks": _leak_count(rows),
        "streaming_restored": streaming_restored,
        "tool_arguments_valid": outbound_tool_valid,
        "irreversible_redaction": _redaction_ok(rows),
    }


def _mcp(proxy: _ProjectProxy, provider: _AgentProvider) -> dict:
    _clear(provider)
    response_payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{
                "type": "text",
                "text": "smtp_secret=" + TOOL_SECRET + " saw " + EMAIL,
            }],
            "structuredContent": {"smtp_secret": TOOL_SECRET, "safe": "kept"},
        },
    }).encode("utf-8")
    provider.responder = lambda path, body: (200, "application/json", response_payload)
    request_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {"path": EMAIL, "smtp_secret": SMTP, "safe": "keep-me"},
        },
    }
    status, raw = proxy.request("POST", "/mcp/files", request_body)
    if status != 200:
        raise SystemExit(f"mcp tools/call HTTP {status}")
    body = json.loads(raw)
    rows = _outbound_rows(provider)
    args_valid = False
    if rows:
        try:
            forwarded = json.loads(rows[-1])
            arguments = forwarded["params"]["arguments"]
            args_valid = arguments.get("safe") == "keep-me" and \
                arguments.get("smtp_secret") == "[REDACTED]" and \
                arguments.get("path", "").startswith("CAMO_")
        except (KeyError, TypeError, ValueError):
            args_valid = False
    result_text = ""
    try:
        result_text = body["result"]["content"][0]["text"]
    except (KeyError, IndexError, TypeError):
        pass
    response_redacted = SMTP not in raw.decode("utf-8", errors="replace") and \
        TOOL_SECRET not in raw.decode("utf-8", errors="replace") and \
        EMAIL not in raw.decode("utf-8", errors="replace") and \
        "[REDACTED]" in raw.decode("utf-8", errors="replace")
    return {
        "turns": 1,
        "outbound_requests": len(rows),
        "leaks": _leak_count(rows) + (1 if TOOL_SECRET in raw.decode("utf-8", errors="replace") else 0),
        "streaming_restored": True,
        "tool_arguments_valid": args_valid,
        "irreversible_redaction": _redaction_ok(rows) and response_redacted,
    }


WORKFLOWS = {
    "codex": _codex,
    "claude_code": _claude_code,
    "cursor": _cursor,
    "mcp": _mcp,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    provider = _AgentProvider(("127.0.0.1", 0))
    provider_port = provider.server_address[1]
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    proxy = _ProjectProxy(args.binary, provider_port)
    proxy.start()
    results = {}
    try:
        for name, runner in WORKFLOWS.items():
            try:
                row = runner(proxy, provider)
                passed = (row["leaks"] == 0 and row["streaming_restored"] and
                          row["tool_arguments_valid"] and row["irreversible_redaction"])
                results[name] = {
                    "mode": "replay",
                    "evidence": "synthetic-replay",
                    "verified_client": False,
                    "passed": passed,
                    **row,
                }
            except SystemExit as error:
                results[name] = {
                    "mode": "replay",
                    "evidence": "synthetic-replay",
                    "verified_client": False,
                    "passed": False,
                    "error": str(error),
                    "leaks": None,
                }
    finally:
        proxy.teardown()
        provider.shutdown()
        provider.server_close()
    report = {
        "schema": "camoai-agent-workflow-replay-v1",
        "aggregate_only": True,
        "replay_only": True,
        "verified_client_runs": False,
        "note": "Synthetic protocol replays; verified real-client checks live in tests/agents.sh (opt-in).",
        "workflows": results,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps({
        name: {"passed": row["passed"], "leaks": row.get("leaks"),
               "mode": row["mode"], "verified_client": row["verified_client"]}
        for name, row in results.items()
    }, indent=2, sort_keys=True))
    return 0 if all(row["passed"] for row in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
