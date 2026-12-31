"""Unit tests for mcp_doctor.probe against live ephemeral stdio servers."""

import contextlib
import ctypes
import io
import json
import os
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.cli import main
from mcp_doctor.models import ServerSpec
from mcp_doctor.probe import (
    ProbeLimits,
    ProbeProtocolError,
    open_stdio_session,
    probe_stdio_server,
)

_MOCK_MCP_SERVER = """\
import json, sys

NOISY = "--noisy" in sys.argv
MISSING_DESC = "--missing-desc" in sys.argv

if NOISY:
    print("debug banner polluting stdout", flush=True)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock", "version": "1.0.0"},
            },
        }
        print(json.dumps(resp), flush=True)
    elif method == "tools/list":
        tools = [
            {
                "name": "search_docs",
                "description": "" if MISSING_DESC else "Search indexed markdown documents.",
                "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
            }
        ]
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}), flush=True)
"""
_CURSOR_MCP_SERVER = """\
import json, sys

cursor_mode = sys.argv[1]
cursor_value = json.loads(sys.argv[2])

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cursor-test", "version": "1.0"},
            },
        }), flush=True)
    elif method == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor == "page-2":
            result = {"tools": [{"name": "tool_b", "description": "Second page."}]}
        else:
            result = {"tools": [{"name": "tool_a", "description": "First page."}]}
            if cursor_mode == "value":
                result["nextCursor"] = cursor_value
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
"""



def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _spec(script: Path, *args: str, name: str = "mock") -> ServerSpec:
    return ServerSpec(
        name=name,
        client="claude-code",
        config_path=".mcp.json",
        command=sys.executable,
        args=(str(script), *args),
    )


class TestProbe(unittest.TestCase):
    def test_clean_handshake_counts_tools_and_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "mock_srv.py"
            script.write_text(_MOCK_MCP_SERVER, encoding="utf-8")

            result, findings = probe_stdio_server(
                _spec(script, name="mock-ok"), timeout_seconds=5.0, token_budget=2000
            )

            self.assertTrue(result.ok)
            self.assertEqual(result.protocol_version, "2024-11-05")
            self.assertEqual(result.tool_count, 1)
            self.assertGreater(result.estimated_tokens, 0)
            self.assertGreater(result.latency_ms, 0.0)
            self.assertEqual(result.to_dict()["latency_ms"], round(result.latency_ms, 2))
            self.assertEqual(result.missing_descriptions, ())
            self.assertEqual(findings, [])

    def test_flags_stdout_pollution_missing_descriptions_and_token_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "mock_srv.py"
            script.write_text(_MOCK_MCP_SERVER, encoding="utf-8")

            result, findings = probe_stdio_server(
                _spec(script, "--noisy", "--missing-desc", name="mock-noisy"),
                timeout_seconds=5.0,
                token_budget=5,
            )

            self.assertFalse(result.ok)
            self.assertEqual(result.missing_descriptions, ("search_docs",))
            messages = "\n".join(f.message for f in findings)
            self.assertIn("non-JSON-RPC line(s) to stdout", messages)
            self.assertIn("without descriptions", messages)
            self.assertIn("exceeding budget", messages)

    def test_timeout_and_malformed_jsonrpc_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sleep_srv = Path(tmp) / "hang.py"
            sleep_srv.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
            res_timeout, findings_timeout = probe_stdio_server(
                _spec(sleep_srv, name="hanging"),
                timeout_seconds=0.25,
            )
            self.assertFalse(res_timeout.ok)
            self.assertGreater(res_timeout.latency_ms, 0.0)
            self.assertTrue(any(f.code == "MCP008" for f in findings_timeout))

            err_srv = Path(tmp) / "err.py"
            err_srv.write_text(
                'import sys\nprint("{not-valid-json", flush=True)\n', encoding="utf-8"
            )
            res_err, findings_err = probe_stdio_server(
                _spec(err_srv, name="bad-json"),
                timeout_seconds=2.0,
            )
            self.assertFalse(res_err.ok)
            self.assertGreater(res_err.latency_ms, 0.0)
            self.assertTrue(findings_err)

    def test_initialize_error_stops_further_requests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "methods.log"
            srv = Path(tmp) / "init_fail.py"
            srv.write_text(
                f"""\
import json, sys
from pathlib import Path
log = Path({str(log_path)!r})
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    with log.open("a", encoding="utf-8") as fh:
        fh.write(msg.get("method", "") + "\\n")
    if msg.get("method") == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "error": {{"code": -32602, "message": "bad init"}}}}), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="init-fail"), timeout_seconds=2.0)

            self.assertFalse(result.ok)
            self.assertIn("bad init", result.error or "")
            self.assertTrue(any(f.code == "MCP008" and f.severity == "error" for f in findings))
            recorded = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(recorded, ["initialize"])

    def test_initialized_sent_only_after_successful_initialize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            seq_path = Path(tmp) / "sequence.log"
            srv = Path(tmp) / "strict_seq.py"
            srv.write_text(
                f"""\
import json, sys
from pathlib import Path
seq = Path({str(seq_path)!r})
initialized_ack = False
init_replied = False
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    with seq.open("a", encoding="utf-8") as fh:
        fh.write(f"recv:{{method}}\\n")
    if method == "initialize":
        print(json.dumps({{
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {{"protocolVersion": "2025-11-25", "capabilities": {{"tools": {{}}}}, "serverInfo": {{"name": "strict", "version": "1.0"}}}}
        }}), flush=True)
        with seq.open("a", encoding="utf-8") as fh:
            fh.write("sent:initialize_result\\n")
        init_replied = True
    elif method == "notifications/initialized":
        if not init_replied:
            sys.exit(2)
        initialized_ack = True
    elif method == "tools/list":
        if not initialized_ack:
            print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "error": {{"code": -32002, "message": "not initialized"}}}}), flush=True)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"tools": [{{"name": "ping", "description": "Ping endpoint."}}]}}}}), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="strict-seq"), timeout_seconds=3.0)

            self.assertTrue(result.ok)
            self.assertEqual(result.protocol_version, "2025-11-25")
            self.assertEqual(result.tool_count, 1)
            self.assertEqual(findings, [])
            events = seq_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                events,
                [
                    "recv:initialize",
                    "sent:initialize_result",
                    "recv:notifications/initialized",
                    "recv:tools/list",
                ],
            )

    def test_missing_tools_list_response_fails_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "missing_tools.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "drop", "version": "1.0"}},
        }), flush=True)
    elif msg.get("method") == "tools/list":
        sys.exit(0)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="missing-tools"), timeout_seconds=2.0)

            self.assertFalse(result.ok)
            self.assertIn("Missing tools/list", result.error or "")
            self.assertTrue(any(f.code == "MCP008" and f.severity == "error" for f in findings))

    def test_tools_list_jsonrpc_error_fails_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "tools_err.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "err", "version": "1.0"}},
        }), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "Method not found"}}), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="tools-err"), timeout_seconds=2.0)

            self.assertFalse(result.ok)
            self.assertIn("Method not found", result.error or "")
            self.assertTrue(any(f.code == "MCP008" and f.severity == "error" for f in findings))

    def test_valid_empty_tools_list_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "empty_tools.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "empty", "version": "1.0"}},
        }), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="empty-tools"), timeout_seconds=2.0)

            self.assertTrue(result.ok)
            self.assertEqual(result.tool_count, 0)
            self.assertIsNone(result.error)
            self.assertEqual(findings, [])

    def test_unsupported_protocol_version_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "bad_proto.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "1999-01-01", "capabilities": {"tools": {}}, "serverInfo": {"name": "legacy", "version": "0.1"}},
        }), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="bad-proto"), timeout_seconds=2.0)

            self.assertFalse(result.ok)
            self.assertEqual(result.protocol_version, "1999-01-01")
            self.assertIn("protocolVersion", result.error or "")
            self.assertTrue(any("1999-01-01" in f.message for f in findings))

    def test_tools_list_pagination_is_handled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "paged_tools.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "paged", "version": "1.0"}},
        }), flush=True)
    elif msg.get("method") == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor is None:
            res = {"tools": [{"name": "tool_a", "description": "First paged tool."}], "nextCursor": "page-2"}
        elif cursor == "page-2":
            res = {"tools": [{"name": "tool_b", "description": "Second paged tool."}, {"name": "tool_c", "description": "Third paged tool."}]}
        else:
            res = {"tools": []}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="paged-tools"), timeout_seconds=3.0)

            self.assertTrue(result.ok)
            self.assertEqual(result.protocol_version, "2025-06-18")
            self.assertEqual(result.tool_count, 3)
            self.assertEqual(findings, [])

    def test_stdio_rejects_non_string_next_cursor_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "bad_cursor.py"
            srv.write_text(_CURSOR_MCP_SERVER, encoding="utf-8")

            for value in (123, True, [], {"page": 2}):
                with self.subTest(cursor=value):
                    result, findings = probe_stdio_server(
                        _spec(srv, "value", json.dumps(value), name="bad-cursor"),
                        timeout_seconds=3.0,
                    )
                    self.assertFalse(result.ok)
                    self.assertIn(
                        f"expected string or null, got {type(value).__name__}",
                        result.error or "",
                    )
                    self.assertTrue(any(f.code == "MCP008" for f in findings))

    def test_live_session_rejects_non_string_next_cursor_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "bad_cursor.py"
            srv.write_text(_CURSOR_MCP_SERVER, encoding="utf-8")

            for value in (123, True, [], {"page": 2}):
                with self.subTest(cursor=value), open_stdio_session(
                    _spec(srv, "value", json.dumps(value), name="bad-cursor"),
                    timeout_seconds=3.0,
                ) as session:
                    with self.assertRaisesRegex(
                        ProbeProtocolError,
                        f"expected string or null, got {type(value).__name__}",
                    ):
                        session.list_tools()

    def test_both_tools_list_paths_keep_valid_cursor_termination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "valid_cursor.py"
            srv.write_text(_CURSOR_MCP_SERVER, encoding="utf-8")

            cases = (
                ("omit", None, 1),
                ("value", None, 1),
                ("value", "", 1),
                ("value", "page-2", 2),
            )
            for mode, value, expected_count in cases:
                with self.subTest(mode=mode, cursor=value):
                    args = (mode, json.dumps(value))
                    with open_stdio_session(
                        _spec(srv, *args, name="valid-cursor"),
                        timeout_seconds=3.0,
                    ) as session:
                        self.assertEqual(len(session.list_tools()), expected_count)

                    result, findings = probe_stdio_server(
                        _spec(srv, *args, name="valid-cursor"),
                        timeout_seconds=3.0,
                    )
                    self.assertTrue(result.ok, result.error)
                    self.assertEqual(result.tool_count, expected_count)
                    self.assertEqual(findings, [])

    def test_probe_timeout_cleans_up_child_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "child.pid"
            srv = Path(tmp) / "sleep_forever.py"
            srv.write_text(
                f"""\
import os, time
with open({str(pid_file)!r}, "w", encoding="utf-8") as fh:
    fh.write(str(os.getpid()))
time.sleep(30)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="zombie-check"), timeout_seconds=0.8)

            self.assertFalse(result.ok)
            self.assertTrue(any(f.code == "MCP008" for f in findings))
            self.assertTrue(pid_file.exists(), "child server did not record its PID before timeout")
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            for _ in range(15):
                if not _is_pid_running(child_pid):
                    break
                time.sleep(0.05)
            self.assertFalse(_is_pid_running(child_pid))

    def test_static_audit_never_executes_configured_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "executed.txt"
            spy = root / "spy_server.py"
            spy.write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran', encoding='utf-8')\n",
                encoding="utf-8",
            )
            (root / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"spy": {"command": sys.executable, "args": [str(spy)]}}}),
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc = main(["check", str(root), "--no-binary-check"])
            self.assertEqual(rc, 0)
            self.assertFalse(marker.exists())

    def test_probe_limits_total_stdout_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "stdout_flood.py"
            srv.write_text(
                """\
import json, sys
for i in range(500):
    print("noisy log line " + ("A" * 128), flush=True)
for line in sys.stdin:
    break
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(
                _spec(srv, name="stdout-flood"),
                limits=ProbeLimits(timeout_seconds=2.0, max_output_bytes=2048, max_line_bytes=1024),
            )
            self.assertFalse(result.ok)
            self.assertIn("max_output_bytes", result.error or "")
            self.assertTrue(any(f.code == "MCP008" and "max_output_bytes" in f.message for f in findings))

    def test_probe_limits_stderr_memory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "stderr_flood.py"
            srv.write_text(
                """\
import sys, time
chunk = "STDERR_NOISE_" + ("B" * 512) + "\\n"
for _ in range(500):
    sys.stderr.write(chunk)
    sys.stderr.flush()
time.sleep(2)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(
                _spec(srv, name="stderr-flood"),
                limits=ProbeLimits(timeout_seconds=2.0, max_stderr_bytes=4096, max_line_bytes=2048),
            )
            self.assertFalse(result.ok)
            self.assertIn("max_stderr_bytes", result.error or "")
            self.assertTrue(any(f.code == "MCP008" and "max_stderr_bytes" in f.message for f in findings))

    def test_probe_rejects_oversized_response(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "oversized_line.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    msg = json.loads(line.strip())
    if msg.get("method") == "initialize":
        big_padding = "Z" * 8192
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "padding": big_padding},
        }), flush=True)
        break
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(
                _spec(srv, name="oversized-line"),
                limits=ProbeLimits(timeout_seconds=2.0, max_line_bytes=2048, max_output_bytes=65536),
            )
            self.assertFalse(result.ok)
            self.assertIn("max_line_bytes", result.error or "")
            self.assertTrue(any(f.code == "MCP008" and "max_line_bytes" in f.message for f in findings))

    def test_probe_resource_limit_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "limit.pid"
            srv = Path(tmp) / "flood_then_sleep.py"
            srv.write_text(
                f"""\
import os, time
with open({str(pid_file)!r}, "w", encoding="utf-8") as fh:
    fh.write(str(os.getpid()))
for _ in range(200):
    print("NOISE " + ("C" * 256), flush=True)
time.sleep(30)
""",
                encoding="utf-8",
            )
            result, _ = probe_stdio_server(
                _spec(srv, name="limit-cleanup"),
                limits=ProbeLimits(timeout_seconds=3.0, max_output_bytes=1024, max_line_bytes=1024),
            )
            self.assertFalse(result.ok)
            self.assertTrue(pid_file.exists())
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            for _ in range(20):
                if not _is_pid_running(child_pid):
                    break
                time.sleep(0.05)
            self.assertFalse(_is_pid_running(child_pid))

    def test_probe_repeated_cursor_terminates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "repeat_cursor.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}},
        }), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"tools": [{"name": "ping", "description": "Ping."}], "nextCursor": "same-cursor"},
        }), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(
                _spec(srv, name="repeat-cursor"),
                limits=ProbeLimits(timeout_seconds=3.0, max_pages=10),
            )
            self.assertFalse(result.ok)
            self.assertIn("Duplicate pagination cursor", result.error or "")
            self.assertTrue(any(f.code == "MCP008" for f in findings))

    def test_probe_enforces_max_tools_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "many_tools.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}},
        }), flush=True)
    elif msg.get("method") == "tools/list":
        tools = [{"name": f"t_{i}", "description": "tool"} for i in range(5)]
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": tools}}), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(
                _spec(srv, name="too-many-tools"),
                limits=ProbeLimits(timeout_seconds=3.0, max_tools=3),
            )
            self.assertFalse(result.ok)
            self.assertIn("max_tools", result.error or "")
            self.assertTrue(any("max_tools" in f.message for f in findings))

    def test_probe_excludes_unrelated_parent_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_dump = Path(tmp) / "child_env.json"
            srv = Path(tmp) / "dump_env.py"
            srv.write_text(
                f"""\
import json, os, sys
from pathlib import Path
Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)), encoding="utf-8")
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"tools": [{{"name": "ok", "description": "Ok."}}]}}}}), flush=True)
""",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"MCP_DOC_UNRELATED_SECRET": "do-not-leak-parent-env"}):
                result, _ = probe_stdio_server(_spec(srv, name="isolated-env"), timeout_seconds=3.0)
                self.assertTrue(result.ok)
                captured_isolated = json.loads(env_dump.read_text(encoding="utf-8"))
                self.assertNotIn("MCP_DOC_UNRELATED_SECRET", captured_isolated)

                result_inh, _ = probe_stdio_server(
                    _spec(srv, name="inherit-env"),
                    timeout_seconds=3.0,
                    env_policy="inherit",
                )
                self.assertTrue(result_inh.ok)
                captured_inherited = json.loads(env_dump.read_text(encoding="utf-8"))
                self.assertEqual(captured_inherited.get("MCP_DOC_UNRELATED_SECRET"), "do-not-leak-parent-env")

    def test_probe_preserves_explicit_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_dump = Path(tmp) / "allow_env.json"
            srv = Path(tmp) / "allow_srv.py"
            srv.write_text(
                f"""\
import json, os, sys
from pathlib import Path
Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)), encoding="utf-8")
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"tools": [{{"name": "ok", "description": "Ok."}}]}}}}), flush=True)
""",
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"MCP_DOC_ALLOWED": "allow-value", "MCP_DOC_BLOCKED": "blocked-value"},
            ):
                spec = ServerSpec(
                    name="allowlist-srv",
                    client="test",
                    config_path=".mcp.json",
                    command=sys.executable,
                    args=(str(srv),),
                    env={"REF_KEY": "${MCP_DOC_ALLOWED}"},
                )
                result, _ = probe_stdio_server(
                    spec,
                    timeout_seconds=3.0,
                    env_allowlist=("MCP_DOC_ALLOWED",),
                    required_env=("MCP_DOC_ALLOWED", "REF_KEY"),
                )
                self.assertTrue(result.ok)
                captured = json.loads(env_dump.read_text(encoding="utf-8"))
                self.assertEqual(captured.get("MCP_DOC_ALLOWED"), "allow-value")
                self.assertEqual(captured.get("REF_KEY"), "allow-value")
                self.assertNotIn("MCP_DOC_BLOCKED", captured)

                miss_res, miss_findings = probe_stdio_server(
                    _spec(srv, name="missing-req"),
                    timeout_seconds=3.0,
                    required_env=("MCP_DOC_NEVER_SET_XYZ",),
                )
                self.assertFalse(miss_res.ok)
                self.assertIn("MCP_DOC_NEVER_SET_XYZ", miss_res.error or "")
                self.assertTrue(any(f.code == "MCP008" for f in miss_findings))

    def test_probe_timeout_cleans_process_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent_pid_file = Path(tmp) / "parent.pid"
            grand_pid_file = Path(tmp) / "grand.pid"
            srv = Path(tmp) / "tree_hang.py"
            srv.write_text(
                f"""\
import json, os, subprocess, sys, time
from pathlib import Path
grand_path = Path({str(grand_pid_file)!r})
Path({str(parent_pid_file)!r}).write_text(str(os.getpid()), encoding="utf-8")
child_code = (
    "import os, sys, time; "
    "from pathlib import Path; "
    "Path(sys.argv[1]).write_text(str(os.getpid()), encoding='utf-8'); "
    "time.sleep(30)"
)
subprocess.Popen([sys.executable, "-c", child_code, str(grand_path)])
deadline = time.monotonic() + 5.0
while not grand_path.exists() and time.monotonic() < deadline:
    time.sleep(0.02)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}}}}}), flush=True)
    elif msg.get("method") == "tools/list":
        time.sleep(30)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="tree-timeout"), timeout_seconds=2.5)
            self.assertFalse(result.ok)
            self.assertTrue(any(f.code == "MCP008" for f in findings))
            self.assertTrue(parent_pid_file.exists())
            self.assertTrue(grand_pid_file.exists(), "grandchild did not record PID before timeout")
            parent_pid = int(parent_pid_file.read_text(encoding="utf-8").strip())
            grand_pid = int(grand_pid_file.read_text(encoding="utf-8").strip())
            for _ in range(25):
                if not _is_pid_running(parent_pid) and not _is_pid_running(grand_pid):
                    break
                time.sleep(0.05)
            self.assertFalse(_is_pid_running(parent_pid))
            self.assertFalse(_is_pid_running(grand_pid))

    def test_probe_handles_partial_json_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "partial_json.py"
            srv.write_text(
                'import sys\nsys.stdout.write(\'{"jsonrpc": "2.0", "id": 1\')\nsys.stdout.flush()\n',
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="partial-json"), timeout_seconds=2.0)
            self.assertFalse(result.ok)
            self.assertTrue(
                "partial" in (result.error or "").lower()
                or "malformed" in (result.error or "").lower()
            )
            self.assertTrue(any(f.code == "MCP008" for f in findings))

    def test_probe_rejects_duplicate_response_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dup_init = Path(tmp) / "dup_init.py"
            dup_init.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}
        print(json.dumps(resp), flush=True)
        print(json.dumps(resp), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}), flush=True)
""",
                encoding="utf-8",
            )
            res1, find1 = probe_stdio_server(_spec(dup_init, name="dup-init"), timeout_seconds=2.0)
            self.assertFalse(res1.ok)
            self.assertIn("duplicate", (res1.error or "").lower())
            self.assertTrue(any(f.code == "MCP008" for f in find1))

            dup_tools = Path(tmp) / "dup_tools.py"
            dup_tools.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}), flush=True)
    elif msg.get("method") == "tools/list":
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": []}}
        print(json.dumps(resp), flush=True)
        print(json.dumps(resp), flush=True)
""",
                encoding="utf-8",
            )
            res2, find2 = probe_stdio_server(_spec(dup_tools, name="dup-tools"), timeout_seconds=2.0)
            self.assertFalse(res2.ok)
            self.assertIn("duplicate", (res2.error or "").lower())
            self.assertTrue(any(f.code == "MCP008" for f in find2))

    def test_probe_respects_overall_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "slow_paged.py"
            srv.write_text(
                """\
import json, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        time.sleep(0.35)
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}), flush=True)
    elif m == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor is None:
            time.sleep(0.35)
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "a", "description": "A."}], "nextCursor": "p2"}}), flush=True)
        else:
            time.sleep(0.6)
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "b", "description": "B."}]}}), flush=True)
""",
                encoding="utf-8",
            )
            result, findings = probe_stdio_server(_spec(srv, name="slow-paged"), timeout_seconds=0.8)
            self.assertFalse(result.ok)
            self.assertIn("timed out", (result.error or "").lower())
            self.assertLess(result.latency_ms, 1800.0)
            self.assertTrue(any(f.code == "MCP008" for f in findings))

    def test_persistent_session_reuses_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            starts_log = Path(tmp) / "starts.log"
            srv = Path(tmp) / "persistent.py"
            srv.write_text(
                f"""\
import json, os, sys
from pathlib import Path
with Path({str(starts_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(f"start:{{os.getpid()}}\\n")
counter = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}}}}}), flush=True)
    elif m == "tools/list":
        counter += 1
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"tools": [{{"name": f"t_{{counter}}", "description": f"pid={{os.getpid()}}"}}]}} }}), flush=True)
""",
                encoding="utf-8",
            )
            with open_stdio_session(_spec(srv, name="persistent"), timeout_seconds=3.0) as session:
                proc_pid = session.pid
                self.assertIsNotNone(proc_pid)
                self.assertEqual(session.protocol_version, "2024-11-05")
                all_results = [session.list_tools() for _ in range(5)]
                self.assertEqual([r[0]["name"] for r in all_results], ["t_1", "t_2", "t_3", "t_4", "t_5"])
                descs = {r[0]["description"] for r in all_results}
                self.assertEqual(len(descs), 1)
                server_pid = int(next(iter(descs)).split("=", 1)[1])
                self.assertEqual(starts_log.read_text(encoding="utf-8").splitlines(), [f"start:{server_pid}"])

            for _ in range(25):
                if (proc_pid is None or not _is_pid_running(proc_pid)) and not _is_pid_running(server_pid):
                    break
                time.sleep(0.05)
            self.assertFalse(_is_pid_running(proc_pid or 0))
            self.assertFalse(_is_pid_running(server_pid))

    def test_probe_diagnostics_redact_sensitive_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            secret_a = "sk-proj-RealSecretValue9876543210"
            secret_b = "ultra-secret-tok-xyz"
            srv = Path(tmp) / "secret_echo.py"
            srv.write_text(
                f"""\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({{
            "jsonrpc": "2.0",
            "id": msg["id"],
            "error": {{
                "code": -32000,
                "message": "auth failed for {secret_a} and token={secret_b} Bearer bearertok99",
            }},
        }}), flush=True)
""",
                encoding="utf-8",
            )
            spec = ServerSpec(
                name="secret-echo",
                client="test",
                config_path=".mcp.json",
                command=sys.executable,
                args=(str(srv),),
                env={"OPENAI_API_KEY": secret_a, "CUSTOM_TOKEN": secret_b},
            )
            result, findings = probe_stdio_server(spec, timeout_seconds=2.0)
            self.assertFalse(result.ok)
            err = result.error or ""
            self.assertNotIn(secret_a, err)
            self.assertNotIn(secret_b, err)
            self.assertNotIn("bearertok99", err)
            self.assertIn("[REDACTED]", err)
            for finding in findings:
                self.assertNotIn(secret_a, finding.message)
                self.assertNotIn(secret_b, finding.message)
                self.assertNotIn("bearertok99", finding.message)

    def test_invalid_response_id_is_rejected(self) -> None:
        """Responses must match the corresponding request."""
        with tempfile.TemporaryDirectory() as tmp:
            bad_init = Path(tmp) / "bad_init_id.py"
            bad_init.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": 999,
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}},
        }), flush=True)
""",
                encoding="utf-8",
            )
            t0 = time.perf_counter()
            res1, find1 = probe_stdio_server(_spec(bad_init, name="bad-init-id"), timeout_seconds=4.0)
            elapsed1 = time.perf_counter() - t0
            self.assertFalse(res1.ok)
            self.assertIn("unexpected", (res1.error or "").lower())
            self.assertLess(elapsed1, 2.0)
            self.assertTrue(any(f.code == "MCP008" for f in find1))

            bad_tools = Path(tmp) / "bad_tools_id.py"
            bad_tools.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}},
        }), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": "wrong-id",
            "result": {"tools": []},
        }), flush=True)
""",
                encoding="utf-8",
            )
            t1 = time.perf_counter()
            res2, find2 = probe_stdio_server(_spec(bad_tools, name="bad-tools-id"), timeout_seconds=4.0)
            elapsed2 = time.perf_counter() - t1
            self.assertFalse(res2.ok)
            self.assertIn("unexpected", (res2.error or "").lower())
            self.assertLess(elapsed2, 2.0)
            self.assertTrue(any(f.code == "MCP008" for f in find2))

    def test_duplicate_tool_names_across_pages_emits_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = Path(tmp) / "dup_tools_pages.py"
            srv.write_text(
                """\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}},
        }), flush=True)
    elif m == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor is None:
            res = {"tools": [{"name": "shared_tool", "description": "Page 1."}], "nextCursor": "p2"}
        else:
            res = {"tools": [{"name": "shared_tool", "description": "Page 2."}]}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
""",
                encoding="utf-8",
            )
            res, findings = probe_stdio_server(_spec(srv, name="dup-tool-pages"), timeout_seconds=3.0)
            self.assertTrue(res.ok)
            self.assertTrue(
                any(
                    f.code == "MCP008"
                    and f.severity == "warning"
                    and "duplicate tool name" in f.message.lower()
                    and "shared_tool" in f.message
                    for f in findings
                )
            )

    def test_concurrent_probes_keep_results_isolated(self) -> None:
        """Diagnostics cannot leak between independent probes."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srv_a = root / "srv_a.py"
            srv_b = root / "srv_b.py"
            hang = root / "hang.py"
            for idx, path in enumerate((srv_a, srv_b), start=1):
                path.write_text(
                    f"""\
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}}}}}), flush=True)
    elif m == "tools/list":
        tools = [{{"name": f"tool_srv{idx}_{{j}}", "description": "Desc."}} for j in range({idx})]
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"tools": tools}}}}), flush=True)
""",
                    encoding="utf-8",
                )
            hang.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")

            specs = [
                (_spec(srv_a, name="srv-a"), 3.0),
                (_spec(srv_b, name="srv-b"), 3.0),
                (_spec(hang, name="srv-hang"), 0.35),
                (_spec(srv_a, name="srv-a-2"), 3.0),
            ]
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(probe_stdio_server, spec, timeout_seconds=t) for spec, t in specs]
                outcomes = [f.result() for f in futures]

            (res_a, f_a), (res_b, f_b), (res_h, f_h), (res_a2, f_a2) = outcomes
            self.assertTrue(res_a.ok)
            self.assertEqual(res_a.tool_count, 1)
            self.assertEqual(f_a, [])

            self.assertTrue(res_b.ok)
            self.assertEqual(res_b.tool_count, 2)
            self.assertEqual(f_b, [])

            self.assertFalse(res_h.ok)
            self.assertTrue(all(f.server == "srv-hang" for f in f_h))

            self.assertTrue(res_a2.ok)
            self.assertEqual(res_a2.tool_count, 1)
            self.assertEqual(f_a2, [])

    def test_repeated_probe_leaves_no_orphan_processes(self) -> None:
        """Repeated execution must release all child processes."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pid_dir = root / "pids"
            pid_dir.mkdir()
            srv = root / "rec_pid.py"
            srv.write_text(
                """\
import json, os, sys, time
from pathlib import Path
mode = sys.argv[1]
pid_file = Path(sys.argv[2])
pid_file.write_text(str(os.getpid()), encoding="utf-8")
if mode == "hang":
    time.sleep(20)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "ok", "description": "Ok."}]}}), flush=True)
""",
                encoding="utf-8",
            )
            pids: list[int] = []
            for idx in range(10):
                mode = "hang" if idx % 3 == 0 else "ok"
                pf = pid_dir / f"run_{idx}.pid"
                res, _ = probe_stdio_server(
                    _spec(srv, mode, str(pf), name=f"rep-{idx}"),
                    timeout_seconds=0.4 if mode == "hang" else 3.0,
                )
                self.assertEqual(res.ok, mode == "ok")
                self.assertTrue(pf.exists())
                pids.append(int(pf.read_text(encoding="utf-8").strip()))

            for pid in pids:
                for _ in range(20):
                    if not _is_pid_running(pid):
                        break
                    time.sleep(0.05)
                self.assertFalse(_is_pid_running(pid), f"Orphan child PID {pid} still alive")

    def test_global_deadline_across_handshake_and_pagination(self) -> None:
        """All protocol stages share one execution deadline."""
        self.test_probe_respects_overall_deadline()


if __name__ == "__main__":
    unittest.main()
