"""Reproducible stdio probe resource, latency, memory, and orphan-PID benchmark."""

from __future__ import annotations

import ctypes
import json
import math
import os
from pathlib import Path
import sys
import tempfile
import tracemalloc

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.models import ServerSpec
from mcp_doctor.probe import ProbeLimits, probe_stdio_server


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
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((p / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def run_benchmark() -> dict[str, object]:
    """Measure cold-start, warm, large-manifest, timeout cleanup, and bounded flood behavior."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        srv = root / "bench_server.py"
        srv.write_text(
            """\
import json, os, sys, time
mode = sys.argv[1]
pid_file = sys.argv[2] if len(sys.argv) > 2 else ""
if pid_file:
    with open(pid_file, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))
if mode == "hang":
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

        # 1. Cold start latency (3 trials).
        cold_ms = []
        for _ in range(3):
            res, _ = probe_stdio_server(
                ServerSpec(name="cold", client="bench", config_path="bench", command=sys.executable, args=(str(srv), "ok", "", "5")),
                limits=ProbeLimits(timeout_seconds=5.0),
            )
            cold_ms.append(res.latency_ms)

        # 2. Warm repeated probes + peak memory.
        tracemalloc.start()
        warm_ms = []
        for _ in range(8):
            res, _ = probe_stdio_server(
                ServerSpec(name="warm", client="bench", config_path="bench", command=sys.executable, args=(str(srv), "ok", "", "5")),
                limits=ProbeLimits(timeout_seconds=5.0),
            )
            warm_ms.append(res.latency_ms)
        _, warm_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 3. Large manifest (250 tools).
        tracemalloc.start()
        large_res, _ = probe_stdio_server(
            ServerSpec(name="large-250", client="bench", config_path="bench", command=sys.executable, args=(str(srv), "ok", "", "250")),
            limits=ProbeLimits(timeout_seconds=5.0, max_output_bytes=2_000_000, max_line_bytes=1_000_000),
            token_budget=50_000,
        )
        _, large_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 4. Timeout cleanup + orphan PID check (3 runs).
        timeout_ms = []
        orphan_count = 0
        for idx in range(3):
            pid_file = root / f"hang_{idx}.pid"
            res, _ = probe_stdio_server(
                ServerSpec(name="hang", client="bench", config_path="bench", command=sys.executable, args=(str(srv), "hang", str(pid_file))),
                limits=ProbeLimits(timeout_seconds=0.25),
            )
            timeout_ms.append(res.latency_ms)
            if pid_file.exists():
                pid = int(pid_file.read_text(encoding="utf-8").strip())
                if _is_pid_running(pid):
                    orphan_count += 1

        # 5. Flood termination under ProbeLimits.
        tracemalloc.start()
        flood_pid = root / "flood.pid"
        flood_res, _ = probe_stdio_server(
            ServerSpec(name="flood", client="bench", config_path="bench", command=sys.executable, args=(str(srv), "flood", str(flood_pid))),
            limits=ProbeLimits(timeout_seconds=2.0, max_output_bytes=4096, max_line_bytes=2048),
        )
        _, flood_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        if flood_pid.exists() and _is_pid_running(int(flood_pid.read_text(encoding="utf-8").strip())):
            orphan_count += 1

        return {
            "python": sys.version.split()[0],
            "cold_start_median_ms": round(_percentile(cold_ms, 50), 2),
            "warm_median_ms": round(_percentile(warm_ms, 50), 2),
            "warm_p95_ms": round(_percentile(warm_ms, 95), 2),
            "warm_peak_kib": round(warm_peak / 1024.0, 2),
            "large_manifest_250_tools_ms": round(large_res.latency_ms, 2),
            "large_manifest_estimated_tokens": large_res.estimated_tokens,
            "large_manifest_peak_kib": round(large_peak / 1024.0, 2),
            "timeout_cleanup_median_ms": round(_percentile(timeout_ms, 50), 2),
            "flood_limit_latency_ms": round(flood_res.latency_ms, 2),
            "flood_limit_peak_kib": round(flood_peak / 1024.0, 2),
            "orphan_subprocesses": orphan_count,
        }


if __name__ == "__main__":
    results = run_benchmark()
    out_path = Path(__file__).resolve().parent / "results" / "probe_benchmark_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
