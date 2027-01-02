"""Regression tests for bounded stderr reads in mcp_doctor.transport._drain_stderr."""

from __future__ import annotations

import queue
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_doctor.limits import ProbeLimits, _ProbeResourceState  # noqa: E402
from mcp_doctor.transport import _drain_stderr  # noqa: E402


class _RecordingStream:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._pos = 0
        self.sizes: list[int] = []

    def readline(self, size: int = -1) -> bytes:
        self.sizes.append(size)
        if self._pos >= len(self._payload):
            return b""
        if size < 0:
            chunk = self._payload[self._pos :]
        else:
            chunk = self._payload[self._pos : self._pos + size]
        nl = chunk.find(b"\n")
        if nl >= 0:
            chunk = chunk[: nl + 1]
        self._pos += len(chunk)
        return chunk


class TransportStderrBoundTests(unittest.TestCase):
    def test_drain_stderr_caps_readline_to_remaining_stderr_budget(self) -> None:
        limits = ProbeLimits(max_line_bytes=1024, max_stderr_bytes=64)
        state = _ProbeResourceState(queue.Queue())
        stream = _RecordingStream(b"x" * 2048)

        _drain_stderr(stream, limits, state)  # type: ignore[arg-type]

        self.assertEqual(state.tripped_limit, "max_stderr_bytes")
        self.assertEqual(stream.sizes, [65])
        self.assertEqual(state.stderr_bytes, 65)


if __name__ == "__main__":
    unittest.main()
