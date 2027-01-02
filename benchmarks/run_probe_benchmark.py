"""Reproducible stdio probe cold-start, repeated-start, persistent warm-request, manifest, and cleanup benchmarks."""

from __future__ import annotations

import ctypes
import json
import math
import os
import stat
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.diagnostics import ProbeProtocolError
from mcp_doctor.models import ServerSpec
from mcp_doctor.probe import ProbeLimits, open_stdio_session, probe_stdio_server


def _read_pid_file(path: Path) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"refusing non-regular pid file: {path}")
        stream = os.fdopen(fd, "rb", closefd=True)
    except BaseException:
        os.close(fd)
        raise
    with stream:
        raw = stream.read(65)
    if len(raw) > 64:
        raise ValueError(f"pid file exceeds 64 bytes: {path}")
    return int(raw.decode("utf-8").strip())


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == 259
            return False
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((p / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def classify_request_error(exc: BaseException) -> str:
    """Map an exception raised during a warm request to one terminal outcome bucket."""
    msg = str(exc).lower()
    if "timed out" in msg or "timeout" in msg:
        return "timeouts"
    if any(
        marker in msg
        for marker in (
            "closed stdin",
            "missing response",
            "broken pipe",
            "process exited",
            "not started",
            "terminated",
        )
    ):
        return "process_crashes"
    return "protocol_errors"


def run_warm_request_soak(
    list_tools_fn: Callable[[], list[dict[str, Any]]],
    *,
    attempted_requests: int = 1000,
    expected_tool_count: int = 5,
    deadline_ms: float = 5000.0,
) -> dict[str, Any]:
    """Execute ``attempted_requests`` calls and assign exactly one terminal outcome to each."""
    latencies_ms: list[float] = []
    outcomes: dict[str, int] = {
        "successful_requests": 0,
        "timeouts": 0,
        "process_crashes": 0,
        "protocol_errors": 0,
        "incorrect_tool_counts": 0,
    }
    deadline_violations = 0
    errors_sample: list[dict[str, Any]] = []

    for idx in range(attempted_requests):
        t0 = time.perf_counter()
        try:
            listed = list_tools_fn()
            elapsed = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed)
            if elapsed > deadline_ms:
                deadline_violations += 1
            if len(listed) != expected_tool_count:
                outcomes["incorrect_tool_counts"] += 1
                if len(errors_sample) < 10:
                    errors_sample.append(
                        {
                            "request_index": idx,
                            "outcome": "incorrect_tool_counts",
                            "detail": f"Expected {expected_tool_count} tools, got {len(listed)}",
                        }
                    )
            else:
                outcomes["successful_requests"] += 1
        except Exception as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed)
            if elapsed > deadline_ms:
                deadline_violations += 1
            bucket = classify_request_error(exc)
            outcomes[bucket] += 1
            if len(errors_sample) < 10:
                errors_sample.append(
                    {
                        "request_index": idx,
                        "outcome": bucket,
                        "detail": str(exc),
                    }
                )

    total_accounted = sum(outcomes.values())
    assert total_accounted == attempted_requests, (
        f"Outcome accounting mismatch: {total_accounted} != {attempted_requests}"
    )

    return {
        "attempted_requests": attempted_requests,
        **outcomes,
        "success_rate": (
            round(outcomes["successful_requests"] / attempted_requests, 6)
            if attempted_requests
            else 0.0
        ),
        "deadline_violations": deadline_violations,
        "latency_ms": {
            "p50": round(_percentile(latencies_ms, 50), 3),
            "p95": round(_percentile(latencies_ms, 95), 3),
            "p99": round(_percentile(latencies_ms, 99), 3),
        },
        "errors_sample": errors_sample,
    }


def run_benchmark() -> dict[str, object]:
    """Measure cold startup, repeated startup, persistent warm requests, large manifest, and cleanup."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        srv = root / "bench_server.py"
        srv.write_text(
            """\
import json, os, subprocess, sys, time
mode = sys.argv[1]
pid_file = sys.argv[2] if len(sys.argv) > 2 else ""
if pid_file:
    with open(pid_file, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))
if mode == "hang_tree":
    grand_file = sys.argv[3] if len(sys.argv) > 3 else ""
    child_code = (
        "import os, sys, time; "
        "from pathlib import Path; "
        "Path(sys.argv[1]).write_text(str(os.getpid()), encoding='utf-8'); "
        "time.sleep(20)"
    )
    subprocess.Popen([sys.executable, "-c", child_code, grand_file])
    deadline = time.monotonic() + 5.0
    while grand_file and not os.path.exists(grand_file) and time.monotonic() < deadline:
        time.sleep(0.02)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("method") == "initialize":
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}), flush=True)
        elif msg.get("method") == "tools/list":
            time.sleep(20)
    time.sleep(20)
    sys.exit(0)
if mode == "flood":
    for i in range(10000):
        print("NOISE " + ("A" * 512), flush=True)
    sys.exit(0)
tool_count = int(sys.argv[3]) if len(sys.argv) > 3 else 5
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "bench", "version": "1.0"}}}), flush=True)
    elif m == "tools/list":
        tools = [{"name": f"tool_{i}", "description": f"Synthetic benchmark tool {i}", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}} for i in range(tool_count)]
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": tools}}), flush=True)
""",
            encoding="utf-8",
        )

        # 1. Cold startup probes (3 uncached process spawns).
        cold_ms: list[float] = []
        for _ in range(3):
            res, _ = probe_stdio_server(
                ServerSpec(
                    name="cold",
                    client="bench",
                    config_path="bench",
                    command=sys.executable,
                    args=(str(srv), "ok", "", "5"),
                ),
                limits=ProbeLimits(timeout_seconds=5.0),
            )
            cold_ms.append(res.latency_ms)

        # 2. Repeated fresh-process startups (30 spawns) with PID tracking & memory check.
        repeated_pids: list[Path] = []
        repeated_ms: list[float] = []
        repeated_failures = 0
        repeated_early_cur = 0
        tracemalloc.start()
        for idx in range(30):
            pf = root / f"rep_{idx}.pid"
            repeated_pids.append(pf)
            res, _ = probe_stdio_server(
                ServerSpec(
                    name="repeated",
                    client="bench",
                    config_path="bench",
                    command=sys.executable,
                    args=(str(srv), "ok", str(pf), "5"),
                ),
                limits=ProbeLimits(timeout_seconds=5.0),
            )
            if not res.ok:
                repeated_failures += 1
            repeated_ms.append(res.latency_ms)
            if idx == 9:
                repeated_early_cur, _ = tracemalloc.get_traced_memory()
        repeated_late_cur, repeated_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 3. Persistent-session warm requests (1,000 calls) on one child PID.
        warm_spec = ServerSpec(
            name="warm-session",
            client="bench",
            config_path="bench",
            command=sys.executable,
            args=(str(srv), "ok", "", "5"),
        )
        warm_early_cur = 0
        warm_calls_seen = 0
        session_pid: int | None = None
        tracemalloc.start()
        with open_stdio_session(warm_spec, timeout_seconds=5.0) as session:
            session_pid = session.pid
            for _ in range(10):
                session.list_tools()
            warm_early_cur, _ = tracemalloc.get_traced_memory()

            def _call() -> list[dict[str, Any]]:
                nonlocal warm_calls_seen, warm_early_cur
                res_tools = session.list_tools(timeout_seconds=5.0)
                if warm_calls_seen == 199:
                    warm_early_cur, _ = tracemalloc.get_traced_memory()
                warm_calls_seen += 1
                return res_tools

            warm_summary = run_warm_request_soak(
                _call,
                attempted_requests=1000,
                expected_tool_count=5,
                deadline_ms=5000.0,
            )
        warm_late_cur, warm_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        warm_summary["peak_kib"] = round(warm_peak / 1024.0, 2)
        warm_summary["memory_growth_kib"] = round((warm_late_cur - warm_early_cur) / 1024.0, 2)

        # 4. Large manifest (250 tools).
        tracemalloc.start()
        large_res, _ = probe_stdio_server(
            ServerSpec(
                name="large-250",
                client="bench",
                config_path="bench",
                command=sys.executable,
                args=(str(srv), "ok", "", "250"),
            ),
            limits=ProbeLimits(
                timeout_seconds=5.0,
                max_output_bytes=2_000_000,
                max_line_bytes=1_000_000,
            ),
            token_budget=50_000,
        )
        _, large_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 5. Cleanup & process-tree orphan check (30 repeated + 3 hang-tree + 1 flood + session).
        timeout_ms: list[float] = []
        orphan_count = 0
        if session_pid is not None and _is_pid_running(session_pid):
            orphan_count += 1
        for pf in repeated_pids:
            if pf.exists() and _is_pid_running(_read_pid_file(pf)):
                orphan_count += 1
        for idx in range(3):
            pid_file = root / f"hang_{idx}.pid"
            grand_file = root / f"grand_{idx}.pid"
            res, _ = probe_stdio_server(
                ServerSpec(
                    name="hang-tree",
                    client="bench",
                    config_path="bench",
                    command=sys.executable,
                    args=(str(srv), "hang_tree", str(pid_file), str(grand_file)),
                ),
                limits=ProbeLimits(timeout_seconds=1.8),
            )
            timeout_ms.append(res.latency_ms)
            for pf in (pid_file, grand_file):
                if pf.exists():
                    pid = _read_pid_file(pf)
                    if _is_pid_running(pid):
                        orphan_count += 1

        tracemalloc.start()
        flood_pid = root / "flood.pid"
        flood_res, _ = probe_stdio_server(
            ServerSpec(
                name="flood",
                client="bench",
                config_path="bench",
                command=sys.executable,
                args=(str(srv), "flood", str(flood_pid)),
            ),
            limits=ProbeLimits(timeout_seconds=2.0, max_output_bytes=4096, max_line_bytes=2048),
        )
        _, flood_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        if flood_pid.exists() and _is_pid_running(_read_pid_file(flood_pid)):
            orphan_count += 1

        _ = ProbeProtocolError
        return {
            "python": sys.version.split()[0],
            "cold_startup": {
                "samples": len(cold_ms),
                "median_ms": round(_percentile(cold_ms, 50), 2),
            },
            "repeated_startup": {
                "samples": len(repeated_ms),
                "failures": repeated_failures,
                "median_ms": round(_percentile(repeated_ms, 50), 2),
                "p95_ms": round(_percentile(repeated_ms, 95), 2),
                "peak_kib": round(repeated_peak / 1024.0, 2),
                "memory_growth_kib": round((repeated_late_cur - repeated_early_cur) / 1024.0, 2),
            },
            "warm_request": warm_summary,
            "large_manifest": {
                "tools": 250,
                "latency_ms": round(large_res.latency_ms, 2),
                "estimated_tokens": large_res.estimated_tokens,
                "peak_kib": round(large_peak / 1024.0, 2),
            },
            "cleanup": {
                "timeout_cleanup_median_ms": round(_percentile(timeout_ms, 50), 2),
                "flood_limit_latency_ms": round(flood_res.latency_ms, 2),
                "flood_limit_peak_kib": round(flood_peak / 1024.0, 2),
                "orphan_subprocesses": orphan_count,
            },
        }


if __name__ == "__main__":
    results = run_benchmark()
    out_path = Path(__file__).resolve().parent / "results" / "probe_benchmark_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2, allow_nan=False))
