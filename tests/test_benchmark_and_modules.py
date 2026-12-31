"""Tests for modular probe component boundaries and benchmark terminal-outcome accounting."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

import run_probe_benchmark  # noqa: E402
from mcp_doctor import (  # noqa: E402
    diagnostics,
    limits,
    pagination,
    probe,
    process,
    protocol,
    transport,
)


class TestModuleBoundariesAndBenchmarkAccounting(unittest.TestCase):
    def test_refactored_modules_export_expected_responsibilities(self) -> None:
        self.assertTrue(hasattr(limits, "ProbeLimits"))
        self.assertTrue(hasattr(diagnostics, "ProbeProtocolError"))
        self.assertTrue(hasattr(diagnostics, "_redact_probe_text"))
        self.assertTrue(hasattr(process, "_spawn_stdio_process"))
        self.assertTrue(hasattr(process, "_cleanup_process"))
        self.assertTrue(hasattr(transport, "_read_jsonrpc_response"))
        self.assertTrue(hasattr(protocol, "_perform_handshake"))
        self.assertTrue(hasattr(protocol, "SUPPORTED_PROTOCOL_VERSIONS"))
        self.assertTrue(hasattr(pagination, "collect_tools_paginated_session"))
        self.assertTrue(hasattr(pagination, "collect_tools_paginated_probe"))
        self.assertTrue(hasattr(probe, "probe_stdio_server"))
        self.assertTrue(hasattr(probe, "open_stdio_session"))
        # Public re-exports remain intact on probe module.
        self.assertIs(probe.ProbeLimits, limits.ProbeLimits)
        self.assertIs(probe.ProbeProtocolError, diagnostics.ProbeProtocolError)
        self.assertIs(probe.SUPPORTED_PROTOCOL_VERSIONS, protocol.SUPPORTED_PROTOCOL_VERSIONS)

    def test_warm_request_soak_assigns_every_request_one_terminal_outcome(self) -> None:
        # 10 calls: 4 ok, 2 tool-count mismatches, 2 timeouts, 1 crash, 1 protocol error.
        sequence = [
            [{"name": f"t{i}"} for i in range(5)],
            [{"name": f"t{i}"} for i in range(3)],  # incorrect tool count != crash
            RuntimeError("Timed out after 1.0s waiting for tools/list."),
            [{"name": f"t{i}"} for i in range(5)],
            RuntimeError("Server 's' closed stdin before tools/list."),
            RuntimeError("Malformed tools/list pagination cursor: expected string or null."),
            [{"name": f"t{i}"} for i in range(5)],
            [{"name": f"t{i}"} for i in range(7)],  # incorrect tool count
            RuntimeError("Timeout expired"),
            [{"name": f"t{i}"} for i in range(5)],
        ]
        idx = 0

        def _fake_list_tools() -> list[dict]:
            nonlocal idx
            item = sequence[idx]
            idx += 1
            if isinstance(item, BaseException):
                raise item
            return item

        report = run_probe_benchmark.run_warm_request_soak(
            _fake_list_tools,
            attempted_requests=len(sequence),
            expected_tool_count=5,
        )
        self.assertEqual(report["attempted_requests"], 10)
        self.assertEqual(report["successful_requests"], 4)
        self.assertEqual(report["incorrect_tool_counts"], 2)
        self.assertEqual(report["timeouts"], 2)
        self.assertEqual(report["process_crashes"], 1)
        self.assertEqual(report["protocol_errors"], 1)
        self.assertEqual(
            report["successful_requests"]
            + report["incorrect_tool_counts"]
            + report["timeouts"]
            + report["process_crashes"]
            + report["protocol_errors"],
            report["attempted_requests"],
        )
        self.assertAlmostEqual(report["success_rate"], 0.4)
        self.assertEqual(set(report["latency_ms"].keys()), {"p50", "p95", "p99"})
        self.assertEqual(len(report["errors_sample"]), 6)


if __name__ == "__main__":
    unittest.main()
