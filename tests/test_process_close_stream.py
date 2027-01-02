"""Regression tests for _close_stream and _cleanup_process error resilience."""

from __future__ import annotations

import queue
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.limits import _ProbeResourceState  # noqa: E402
from mcp_doctor.process import _cleanup_process, _close_stream  # noqa: E402


class _RaisingStream:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc
        self.closed = False

    def close(self) -> None:
        self.closed = True
        raise self._exc


class _DummyStream:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class ProcessCloseStreamTests(unittest.TestCase):
    def test_close_stream_ignores_value_error(self) -> None:
        stream = _RaisingStream(ValueError("I/O operation on closed file"))
        _close_stream(stream)  # type: ignore[arg-type]
        self.assertTrue(stream.closed)

    def test_cleanup_process_closes_remaining_streams_and_joins_on_value_error(self) -> None:
        proc = mock.MagicMock()
        proc.stdin = _RaisingStream(ValueError("stdin closed"))
        proc.stdout = _DummyStream()
        proc.stderr = _DummyStream()
        proc.poll.return_value = 0
        proc._mcp_doctor_job = None

        stdout_thread = mock.MagicMock(spec=threading.Thread)
        stderr_thread = mock.MagicMock(spec=threading.Thread)
        state = _ProbeResourceState(queue.Queue())

        _cleanup_process(proc, stdout_thread, stderr_thread, state)

        self.assertTrue(proc.stdout.closed)
        self.assertTrue(proc.stderr.closed)
        stdout_thread.join.assert_called_once_with(timeout=0.5)
        stderr_thread.join.assert_called_once_with(timeout=0.5)


if __name__ == "__main__":
    unittest.main()
