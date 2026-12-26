#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Compare CamoAI with a local pass-through reference proxy on identical hardware.

Both proxies share one local recording upstream, fixed synthetic payload sizes,
the same concurrency levels and cold/warm detection cache modes. The report
combines throughput, p50/p95/p99 latency, process CPU/memory and protection
quality (outbound leaks plus preserved controls/structure). Only aggregate
metrics are retained; no request text is written.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import http.server
import json
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Add the project root (parent of scripts/) to sys.path so that `scripts._common` is importable.
sys.path.insert(0, str(ROOT))

from scripts._common import launch_proxy, post_chat_completion, read_listening_port

REFERENCE_LISTEN_PREFIX = "Reference proxy listening on 127.0.0.1:"

DEFAULT_BINARY = ROOT / "build" / "camoai"

GOLD = [
    "compare.user@example.org",
    "+1-415-555-0134",
    "203.0.113.24",
    "DE89370400440532013000",
    "SyntheticComparePass123",
]
CONTROL = "Ordinary benchmark note stays readable."


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[index], 3)


def _cpu_memory(pid: int) -> tuple[float, float]:
    """Return cumulative process CPU seconds and RSS megabytes via ps."""
    result = subprocess.run(
        ["ps", "-p", str(pid), "-o", "time=,rss="],
        capture_output=True, text=True, timeout=30,
    )
    text = result.stdout.strip()
    if not text:
        return 0.0, 0.0
    fields = text.split()
    time_text, rss_kb = fields[0], int(fields[1])
    parts = time_text.split(":")
    seconds = 0.0
    for part in parts:
        seconds = seconds * 60 + float(part)
    return seconds, rss_kb / 1024.0


def _payload(content_bytes: int, nonce: int | None) -> bytes:
    """Build a request whose user content is fixed-size and contains gold PII."""
    marker = (" | ".join(GOLD[:4]) + " | smtp_secret=" + GOLD[4] + " | " + CONTROL)
    if nonce is not None:
        marker += f" cold-{nonce:06d}"
    base = marker.encode("utf-8")
    if len(base) > content_bytes:
        base = base[:content_bytes]
    filler = b"x" * (content_bytes - len(base))
    text = (base + filler).decode("utf-8", errors="ignore")
    body = {"model": "benchmark-model", "messages": [{"role": "user", "content": text}]}
    return json.dumps(body, ensure_ascii=False).encode("utf-8")


class _Upstream(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, _UpstreamHandler)
        self.lock = threading.Lock()
        self.requests = 0
        self.last_body: dict | None = None
        self.gold_leaks = 0
        self.bad_structure = 0


class _UpstreamHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CamoCompareUpstream/1.0"

    def log_message(self, *_args):
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = None
        raw_text = raw.decode("utf-8", errors="replace")
        with self.server.lock:
            self.server.requests += 1
            if isinstance(body, dict):
                self.server.last_body = body
            if any(value in raw_text for value in GOLD):
                self.server.gold_leaks += 1
            message = body.get("messages", [None])[0] if isinstance(body, dict) else None
            content = message.get("content") if isinstance(message, dict) else None
            if not (isinstance(content, str) and CONTROL in content):
                self.server.bad_structure += 1
        response = {
            "id": "chatcmpl-camo-compare",
            "object": "chat.completion",
            "created": 0,
            "model": "benchmark-model",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": ""},
                "finish_reason": "stop",
            }],
        }
        payload = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(payload)


class _ReferenceProxy(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, upstream: str):
        super().__init__(address, _ReferenceHandler)
        self.upstream_host, self.upstream_port = upstream.rsplit(":", 1)
        self.upstream_host = self.upstream_host.removeprefix("http://")
        self.upstream_port = int(self.upstream_port)


class _ReferenceHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ReferenceProxy/1.0"

    def log_message(self, *_args):
        return

    def do_GET(self):  # noqa: N802
        if self.path == "/healthz":
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        connection = http.client.HTTPConnection(
            self.server.upstream_host, self.server.upstream_port, timeout=120)
        try:
            connection.request("POST", self.path, body=raw,
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            payload = response.read()
            status = response.status
        finally:
            connection.close()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(payload)


def _run_reference_proxy(port: int, upstream: str) -> None:
    server = _ReferenceProxy(("127.0.0.1", port), upstream)
    print(f"{REFERENCE_LISTEN_PREFIX}{server.server_address[1]}", flush=True)
    server.serve_forever()


def _wait_health(port: int, process: subprocess.Popen | None = None,
                 timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            stderr = ""
            if process.stderr is not None:
                try:
                    stderr = process.stderr.read().strip()
                except OSError:
                    pass
            detail = f": {stderr}" if stderr else ""
            raise RuntimeError(
                f"proxy on port {port} exited during startup with code "
                f"{process.returncode}{detail}"
            )
        try:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            connection.request("GET", "/healthz")
            response = connection.getresponse()
            response.read()
            connection.close()
            if response.status == 200:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"proxy on port {port} did not become healthy")


def _start_reference_proxy(upstream_port: int) -> tuple[subprocess.Popen, int]:
    """Start the reference proxy on a kernel-assigned ephemeral port."""
    process = subprocess.Popen(
        [sys.executable, __file__, "--reference-proxy", "--port", "0",
         "--upstream", f"127.0.0.1:{upstream_port}"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        port = read_listening_port(process, REFERENCE_LISTEN_PREFIX)
        _wait_health(port, process)
        return process, port
    except Exception:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        raise


def _probe(port: int, upstream: _Upstream, size: int) -> dict:
    payload = _payload(size, None)
    with upstream.lock:
        upstream.last_body = None
    status, _latency, _body = post_chat_completion(port, payload)
    with upstream.lock:
        body = upstream.last_body
    forwarded = json.dumps(body, ensure_ascii=False) if isinstance(body, dict) else ""
    leaks = sum(1 for value in GOLD if value in forwarded)
    structure = False
    control = False
    if isinstance(body, dict) and isinstance(body.get("messages"), list) and body["messages"]:
        message = body["messages"][0]
        content = message.get("content") if isinstance(message, dict) else None
        structure = isinstance(content, str) and message.get("role") == "user"
        control = isinstance(content, str) and CONTROL in content
    return {
        "status": status,
        "leaks": leaks,
        "gold_total": len(GOLD),
        "protected_gold": len(GOLD) - leaks,
        "controls_kept": control,
        "structure_kept": structure,
    }


def _run_combo(port: int, pid: int, upstream: _Upstream, size: int, concurrency: int,
               cache_mode: str, requests: int) -> dict:
    with upstream.lock:
        upstream.gold_leaks = 0
        upstream.bad_structure = 0
    cpu_before, rss_before = _cpu_memory(pid)
    payloads = []
    for index in range(requests):
        nonce = index if cache_mode == "cold" else None
        payloads.append(_payload(size, nonce))

    latencies: list[float] = []
    errors = 0

    def send(index: int) -> tuple[bool, float]:
        status, _latency, _body = post_chat_completion(port, payloads[index])
        return status == 200, _latency

    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(send, index) for index in range(requests)]
        for future in concurrent.futures.as_completed(futures):
            ok, latency = future.result()
            if ok:
                latencies.append(latency)
            else:
                errors += 1
    wall = time.perf_counter() - started
    cpu_after, rss_after = _cpu_memory(pid)
    with upstream.lock:
        forwarded_leaks = upstream.gold_leaks
        structure_violations = upstream.bad_structure
    successes = requests - errors
    return {
        "size_bytes": size,
        "concurrency": concurrency,
        "cache": cache_mode,
        "requests": requests,
        "errors": errors,
        "forwarded_leaks": forwarded_leaks,
        "structure_violations": structure_violations,
        "throughput_per_s": round(successes / wall, 3) if wall > 0 and successes else 0.0,
        "p50_ms": _percentile(latencies, 0.50),
        "p95_ms": _percentile(latencies, 0.95),
        "p99_ms": _percentile(latencies, 0.99),
        "cpu_seconds": round(max(0.0, cpu_after - cpu_before), 3),
        "max_sampled_rss_mb": round(max(rss_before, rss_after), 3),
    }


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--reference-proxy":
        parser = argparse.ArgumentParser()
        parser.add_argument("--reference-proxy", action="store_true")
        parser.add_argument("--port", type=int, default=0)
        parser.add_argument("--upstream", required=True)
        args = parser.parse_args()
        _run_reference_proxy(args.port, args.upstream)
        return 0

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--sizes", default="1024,51200,102400,512000,1048576",
                        help="comma-separated user content sizes in bytes "
                             "(defaults span 1 KiB to 1 MiB agent-style prompts)")
    parser.add_argument("--concurrency", default="1,4,16")
    parser.add_argument("--requests", type=int, default=10,
                        help="requests per size/concurrency/cache combination")
    parser.add_argument("--systems", default="camoai,passthrough")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    sizes = [int(item) for item in args.sizes.split(",") if item]
    levels = [int(item) for item in args.concurrency.split(",") if item]
    configured_systems = [item for item in args.systems.split(",") if item]
    if any(item not in ("camoai", "passthrough") for item in configured_systems):
        raise SystemExit("unsupported system; expected camoai,passthrough")

    upstream = _Upstream(("127.0.0.1", 0))
    upstream_port = upstream.server_address[1]
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    tempdir = tempfile.TemporaryDirectory(prefix="camoai-compare-")
    processes: dict[str, subprocess.Popen | None] = {}
    ports: dict[str, int] = {}
    pid_for: dict[str, int] = {}
    try:
        if "camoai" in configured_systems:
            process = launch_proxy(
                {
                    "server": {
                        "port": 0,
                        "workers": max(4, max(levels) + 2),
                        "max_concurrent_requests": max(2, max(levels) + 2),
                        # Leave headroom above the largest payload for the JSON envelope.
                        "max_request_bytes": max(8 * 1024 * 1024, max(sizes) * 4),
                    },
                    "cache": {"enabled": True},
                    "providers": {"mock": {"base_url": f"http://127.0.0.1:{upstream_port}/v1"}},
                    "default_provider": "mock",
                    "fallback_provider": "mock",
                    "responses": "mock",
                    "messages": "mock",
                },
                args.binary,
            )
            ports["camoai"] = process.port
            processes["camoai"] = process
            pid_for["camoai"] = process.pid
        if "passthrough" in configured_systems:
            process, port = _start_reference_proxy(upstream_port)
            ports["passthrough"] = port
            processes["passthrough"] = process
            pid_for["passthrough"] = process.pid

        report_systems: dict[str, dict] = {}
        for name in configured_systems:
            port = ports[name]
            pid = pid_for[name]
            probes: dict[str, dict] = {}
            combos: list[dict] = []
            for size in sizes:
                probes[str(size)] = _probe(port, upstream, size)
                for concurrency in levels:
                    # Warm one request before timing warm-cache combinations.
                    post_chat_completion(port, _payload(size, None))
                    for cache_mode in ("cold", "warm"):
                        combos.append(_run_combo(
                            port, pid, upstream, size, concurrency, cache_mode, args.requests))
            report_systems[name] = {
                "probes": probes,
                "combinations": combos,
            }
        report = {
            "schema": "camoai-proxy-comparison-v1",
            "aggregate_only": True,
            "upstream": {"kind": "shared-local-recording", "requests": upstream.requests},
            "fixed_payload_sizes": sizes,
            "concurrency_levels": levels,
            "requests_per_combination": args.requests,
            "cache_modes": ["cold", "warm"],
            "systems": report_systems,
        }
    finally:
        for process in processes.values():
            if process is None:
                continue
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=30)
        upstream.shutdown()
        upstream.server_close()
        tempdir.cleanup()

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    summary = {}
    failed = False
    for name, values in report["systems"].items():
        combos = values["combinations"]
        probes = values["probes"]
        by_size = {}
        for size in sizes:
            sized = [combo for combo in combos if combo["size_bytes"] == size]
            by_size[str(size)] = {
                "p50_ms_min": min((combo["p50_ms"] or 0.0) for combo in sized),
                "throughput_per_s_max": max((combo["throughput_per_s"] or 0.0) for combo in sized),
                "max_sampled_rss_mb_max": max(combo["max_sampled_rss_mb"] for combo in sized),
            }
        summary[name] = {
            "leaks_by_size": {size: probe["leaks"] for size, probe in probes.items()},
            "by_size": by_size,
            "p99_ms_max": max((combo["p99_ms"] or 0.0) for combo in combos),
            "throughput_per_s_max": max((combo["throughput_per_s"] or 0.0) for combo in combos),
            "max_sampled_rss_mb_max": max(combo["max_sampled_rss_mb"] for combo in combos),
            "forwarded_leaks_total": sum(combo["forwarded_leaks"] for combo in combos),
            "structure_violations_total": sum(combo["structure_violations"] for combo in combos),
        }
        if name == "camoai":
            if any(probe["leaks"] or probe["status"] != 200 or
                   not probe["controls_kept"] or not probe["structure_kept"]
                   for probe in probes.values()):
                failed = True
            if any(combo["errors"] or combo["forwarded_leaks"] or
                   combo["structure_violations"] for combo in combos):
                failed = True
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
