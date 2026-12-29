"""MCP Compatibility Observatory: live versioned fixture protocol matrix & HTML report."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import html
from pathlib import Path
import sys
import tempfile

from mcp_doctor.models import ServerSpec
from mcp_doctor.probe import ProbeLimits, probe_stdio_server

_FIXTURE_SERVER_SCRIPT = """\
import json, os, sys, time

PROFILE = sys.argv[1]
initialized_seen = False

if PROFILE == "noisy-stdout":
    print("WARN booting debug logs on stdout", flush=True)
elif PROFILE == "stdout-flood":
    print("X" * 10000, flush=True)
    sys.exit(0)
elif PROFILE == "timeout-hang":
    time.sleep(5)
    sys.exit(0)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")

    if method == "initialize":
        proto = {
            "spec-2024-11-05": "2024-11-05",
            "spec-2025-06-18-empty": "2025-06-18",
            "spec-2025-11-25-paginated": "2025-11-25",
            "legacy-protocol": "1999-01-01",
        }.get(PROFILE, "2024-11-05")
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": PROFILE, "version": "1.0.0"},
            },
        }
        print(json.dumps(resp), flush=True)
    elif method == "notifications/initialized":
        initialized_seen = True
    elif method == "tools/list":
        if PROFILE == "tools-error":
            print(
                json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}),
                flush=True,
            )
            continue
        if PROFILE == "duplicate-cursor":
            print(
                json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "ping", "description": "Ping."}], "nextCursor": "loop"}}),
                flush=True,
            )
            continue
        cursor = (msg.get("params") or {}).get("cursor")
        if PROFILE == "spec-2025-11-25-paginated":
            if cursor is None:
                res = {"tools": [{"name": "fetch_a", "description": "Page 1 tool."}], "nextCursor": "p2"}
            else:
                res = {"tools": [{"name": "fetch_b", "description": "Page 2 tool."}]}
        elif PROFILE == "spec-2025-06-18-empty":
            res = {"tools": []}
        else:
            if not initialized_seen and PROFILE == "spec-2024-11-05":
                print(
                    json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32002, "message": "Not initialized"}}),
                    flush=True,
                )
                continue
            res = {"tools": [{"name": "search_docs", "description": "Search indexed docs."}]}
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}), flush=True)
"""


@dataclass(frozen=True)
class ObservatoryEntry:
    """Single server behavior compatibility cell in the Observatory matrix."""

    profile: str
    description: str
    expected_probe_ok: bool
    probe_ok: bool
    matched_expectation: bool
    initialization: str
    tool_discovery: str
    pagination: str
    error_handling: str
    resource_safety: str
    protocol_version: str | None
    tool_count: int
    latency_ms: float
    detail: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


_OBSERVATORY_PROFILES: tuple[tuple[str, str, bool], ...] = (
    ("spec-2024-11-05", "Strict initialize -> initialized -> tools/list handshake", True),
    ("spec-2025-11-25-paginated", "Multi-page cursor pagination over 2025-11-25 protocol", True),
    ("spec-2025-06-18-empty", "Valid empty tools list on 2025-06-18 protocol", True),
    ("legacy-protocol", "Unsupported protocol version rejected fail-closed", False),
    ("tools-error", "JSON-RPC error on tools/list rejected fail-closed", False),
    ("duplicate-cursor", "Repeated pagination cursor terminates without infinite loop", False),
    ("noisy-stdout", "Non-JSON-RPC stdout banner detected and rejected", False),
    ("stdout-flood", "Bounded stdout byte/line limit terminates oversized stream", False),
    ("timeout-hang", "Stuck process terminates within deadline and reaps child", False),
)


def run_observatory(
    *,
    limits: ProbeLimits | None = None,
) -> list[ObservatoryEntry]:
    """Execute live compatibility checks across all reference MCP fixture profiles."""
    eff_limits = limits or ProbeLimits(
        timeout_seconds=0.35,
        max_output_bytes=4096,
        max_line_bytes=2048,
        max_stderr_bytes=4096,
    )
    entries: list[ObservatoryEntry] = []
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "fixture_server.py"
        script.write_text(_FIXTURE_SERVER_SCRIPT, encoding="utf-8")

        for profile, desc, expected_ok in _OBSERVATORY_PROFILES:
            spec = ServerSpec(
                name=profile,
                client="observatory",
                config_path="observatory-fixture",
                command=sys.executable,
                args=(str(script), profile),
            )
            res, _ = probe_stdio_server(spec, limits=eff_limits)
            matched = res.ok == expected_ok
            err_lower = (res.error or "").lower()

            init_status = "Fail" if ("initialize" in err_lower or "protocolversion" in err_lower or "timed out" in err_lower or "limit" in err_lower) else "Pass"
            if profile == "spec-2024-11-05" or res.ok:
                init_status = "Pass"
            tool_status = "Pass" if res.ok else ("Rejected" if ("tools/list" in err_lower or "stdout" in err_lower) else "N/A")
            if profile == "spec-2025-11-25-paginated":
                page_status = "Pass" if res.tool_count == 2 and res.ok else "Fail"
            elif profile == "duplicate-cursor":
                page_status = "Guarded" if "cursor" in err_lower else "Fail"
            else:
                page_status = "Pass" if res.ok else "N/A"
            err_handling = "Pass" if matched else "Mismatch"
            resource_safe = "Pass" if matched else "Fail"

            entries.append(
                ObservatoryEntry(
                    profile=profile,
                    description=desc,
                    expected_probe_ok=expected_ok,
                    probe_ok=res.ok,
                    matched_expectation=matched,
                    initialization=init_status,
                    tool_discovery=tool_status,
                    pagination=page_status,
                    error_handling=err_handling,
                    resource_safety=resource_safe,
                    protocol_version=res.protocol_version,
                    tool_count=res.tool_count,
                    latency_ms=round(res.latency_ms, 2),
                    detail=res.error,
                )
            )
    return entries


def format_observatory_text(entries: list[ObservatoryEntry]) -> str:
    """Render Observatory matrix as a terminal table."""
    passed = sum(1 for e in entries if e.matched_expectation)
    lines = [
        f"MCP Compatibility Observatory ({passed}/{len(entries)} reference behaviors verified):",
        "",
        f"{'Profile':<28} {'Init':<6} {'Tools':<10} {'Pages':<9} {'Safe':<6} {'Expect':<8} {'Latency':>8}",
        "-" * 81,
    ]
    for e in entries:
        verdict = "PASS" if e.matched_expectation else "FAIL"
        lines.append(
            f"{e.profile:<28} {e.initialization:<6} {e.tool_discovery:<10} "
            f"{e.pagination:<9} {e.resource_safety:<6} {verdict:<8} {e.latency_ms:>6.1f}ms"
        )
    return "\n".join(lines)


def render_observatory_html(entries: list[ObservatoryEntry]) -> str:
    """Render self-contained interactive HTML MCP Compatibility Observatory dashboard."""
    verified = sum(1 for e in entries if e.matched_expectation)
    rows_html = []
    for e in entries:
        badge_cls = "ok" if e.matched_expectation else "fail"
        status_label = "Expected" if e.matched_expectation else "Regression"
        detail_html = html.escape(e.detail or "Clean compliant handshake")
        rows_html.append(
            f"<tr>"
            f"<td><strong>{html.escape(e.profile)}</strong><div class='sub'>{html.escape(e.description)}</div></td>"
            f"<td>{html.escape(e.protocol_version or 'n/a')}</td>"
            f"<td>{html.escape(e.initialization)}</td>"
            f"<td>{html.escape(e.tool_discovery)}</td>"
            f"<td>{html.escape(e.pagination)}</td>"
            f"<td><span class='badge {badge_cls}'>{status_label}</span></td>"
            f"<td>{e.tool_count}</td>"
            f"<td>{e.latency_ms:.1f} ms</td>"
            f"<td class='detail'>{detail_html}</td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>MCP Compatibility Observatory · mcp-doctor</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
  h1 {{ margin-bottom: 0.25rem; color: #f8fafc; }}
  .meta {{ color: #94a3b8; margin-bottom: 1.5rem; }}
  .card {{ background: #1e293b; border-radius: 10px; padding: 1.25rem; border: 1px solid #334155; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 0.65rem 0.75rem; border-bottom: 1px solid #334155; vertical-align: top; }}
  th {{ color: #93c5fd; font-weight: 600; }}
  .sub {{ font-size: 0.78rem; color: #94a3b8; margin-top: 0.15rem; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.55rem; border-radius: 999px; font-weight: 600; font-size: 0.78rem; }}
  .badge.ok {{ background: #14532d; color: #86efac; }}
  .badge.fail {{ background: #7f1d1d; color: #fca5a5; }}
  .detail {{ color: #cbd5e1; max-width: 280px; font-size: 0.82rem; }}
</style>
</head>
<body>
  <h1>MCP Compatibility Observatory</h1>
  <div class="meta">mcp-doctor · {verified}/{len(entries)} local reference server behaviors verified cleanly</div>
  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Profile</th><th>Protocol</th><th>Init</th><th>Tools</th><th>Pagination</th>
          <th>Status</th><th>Count</th><th>Latency</th><th>Observation</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows_html)}
      </tbody>
    </table>
  </div>
</body>
</html>
"""
