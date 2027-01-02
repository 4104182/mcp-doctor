"""Regression test ensuring StdioMCPSession.start() cleans up on BaseException."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor import probe  # noqa: E402
from mcp_doctor.models import ServerSpec  # noqa: E402


class ProbeSessionCleanupTests(unittest.TestCase):
    def test_start_closes_session_on_keyboard_interrupt_during_handshake(self) -> None:
        spec = ServerSpec(
            name="interrupt-test",
            client="test",
            config_path="test.json",
            command=sys.executable,
            args=("-c", "import time; time.sleep(10)"),
        )
        session = probe.StdioMCPSession(spec, timeout_seconds=1.0)
        called_by_start = 0
        with (
            mock.patch.object(
                probe, "_perform_handshake", side_effect=KeyboardInterrupt("stop")
            ),
            mock.patch.object(session, "close", wraps=session.close) as close_spy,
        ):
            try:
                with self.assertRaises(KeyboardInterrupt):
                    session.start()
            finally:
                called_by_start = close_spy.call_count
                if called_by_start == 0:
                    # Reap the leaked child process after observing RED behavior.
                    session.close()
        self.assertEqual(called_by_start, 1)


if __name__ == "__main__":
    unittest.main()
