"""Regression test for resource-limit reporting when initialize send fails."""

from __future__ import annotations

import queue
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor import protocol  # noqa: E402
from mcp_doctor.limits import _ProbeResourceState  # noqa: E402


class ProtocolInitLimitErrorTests(unittest.TestCase):
    def test_initialize_send_failure_reports_tripped_resource_limit(self) -> None:
        state = _ProbeResourceState(queue.Queue())
        state.trip("max_stderr_bytes", "stderr output exceeded max_stderr_bytes (64 bytes).")
        proc = mock.MagicMock()

        with mock.patch.object(protocol, "_send_message", return_value=False):
            _, _, _, _, err = protocol._perform_handshake(
                proc,
                queue.Queue(),
                state,
                deadline=time.perf_counter() + 5.0,
                seen_response_ids=set(),
                server_name="noisy-srv",
                effective_timeout=5.0,
            )

        self.assertEqual(
            err,
            "Resource limit exceeded (max_stderr_bytes): "
            "stderr output exceeded max_stderr_bytes (64 bytes).",
        )


if __name__ == "__main__":
    unittest.main()
