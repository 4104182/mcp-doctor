"""Bounded stdio transport streams and JSON-RPC frame reading for MCP probes."""

from __future__ import annotations

import json
import queue
import subprocess
import time
from dataclasses import dataclass
from typing import IO, Any

from mcp_doctor.limits import ProbeLimits, _ProbeResourceState


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"non-finite JSON constant: {value}")


@dataclass(slots=True)
class _ReadOutcome:
    response: dict[str, Any] | None
    timed_out: bool
    noisy_stdout: int
    malformed_json: int
    duplicate_id: Any | None = None
    unexpected_id_seen: bool = False
    unexpected_id: Any | None = None


def _drain_stdout(
    stream: IO[bytes] | None,
    out_queue: queue.Queue[str | None],
    limits: ProbeLimits,
    state: _ProbeResourceState,
) -> None:
    if stream is None:
        try:
            out_queue.put_nowait(None)
        except queue.Full:
            pass
        return
    try:
        while not state.stop_event.is_set():
            raw_line = stream.readline(limits.max_line_bytes + 1)
            if not raw_line:
                break
            if len(raw_line) > limits.max_line_bytes:
                state.trip(
                    "max_line_bytes",
                    f"stdout response line exceeded max_line_bytes ({limits.max_line_bytes} bytes).",
                )
                break
            with state._lock:
                state.stdout_bytes += len(raw_line)
                total = state.stdout_bytes
            if total > limits.max_output_bytes:
                state.trip(
                    "max_output_bytes",
                    f"stdout output exceeded max_output_bytes ({limits.max_output_bytes} bytes).",
                )
                break
            text_line = raw_line.decode("utf-8", errors="replace")
            while not state.stop_event.is_set():
                try:
                    out_queue.put(text_line, timeout=0.05)
                    break
                except queue.Full:
                    continue
    except (OSError, ValueError):
        pass
    finally:
        try:
            out_queue.put_nowait(None)
        except queue.Full:
            pass


def _drain_stderr(
    stream: IO[bytes] | None,
    limits: ProbeLimits,
    state: _ProbeResourceState,
) -> None:
    if stream is None:
        return
    try:
        while not state.stop_event.is_set():
            with state._lock:
                remaining = limits.max_stderr_bytes - state.stderr_bytes
            read_limit = min(limits.max_line_bytes, max(0, remaining)) + 1
            raw_line = stream.readline(read_limit)
            if not raw_line:
                break
            with state._lock:
                state.stderr_bytes += len(raw_line)
                if raw_line.strip():
                    state.stderr_lines += 1
                total = state.stderr_bytes
            if total > limits.max_stderr_bytes:
                state.trip(
                    "max_stderr_bytes",
                    f"stderr output exceeded max_stderr_bytes ({limits.max_stderr_bytes} bytes).",
                )
                break
    except (OSError, ValueError):
        pass


def _send_message(proc: subprocess.Popen[bytes], message: dict[str, Any]) -> bool:
    if proc.stdin is None:
        return False
    try:
        proc.stdin.write((json.dumps(message, allow_nan=False) + "\n").encode("utf-8"))
        proc.stdin.flush()
    except (BrokenPipeError, OSError, ValueError):
        return False
    return True


def _is_response_message(msg: dict[str, Any]) -> bool:
    return (
        "id" in msg
        and msg["id"] is not None
        and ("result" in msg or "error" in msg)
    )


def _read_jsonrpc_response(
    out_queue: queue.Queue[str | None],
    expected_id: int,
    deadline: float,
    state: _ProbeResourceState,
    seen_response_ids: set[Any] | None = None,
) -> _ReadOutcome:
    """Wait for JSON-RPC response matching ``expected_id`` up to ``deadline``."""
    noisy_stdout = 0
    malformed_json = 0
    seen_ids = seen_response_ids if seen_response_ids is not None else set()

    while True:
        if state.tripped:
            return _ReadOutcome(None, False, noisy_stdout, malformed_json)
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            return _ReadOutcome(None, True, noisy_stdout, malformed_json)
        try:
            item = out_queue.get(timeout=min(remaining, 0.05))
        except queue.Empty:
            if state.tripped:
                return _ReadOutcome(None, False, noisy_stdout, malformed_json)
            if time.perf_counter() >= deadline:
                return _ReadOutcome(None, True, noisy_stdout, malformed_json)
            continue
        if item is None:
            return _ReadOutcome(None, False, noisy_stdout, malformed_json)
        stripped = item.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped, parse_constant=_reject_json_constant)
        except ValueError:
            noisy_stdout += 1
            if stripped.startswith(("{", "[")):
                malformed_json += 1
            continue
        if not isinstance(msg, dict):
            noisy_stdout += 1
            continue
        if _is_response_message(msg):
            resp_id = msg["id"]
            if not isinstance(resp_id, int | str) or isinstance(resp_id, bool):
                return _ReadOutcome(
                    None,
                    False,
                    noisy_stdout,
                    malformed_json,
                    unexpected_id_seen=True,
                    unexpected_id=resp_id,
                )
            if resp_id in seen_ids:
                return _ReadOutcome(None, False, noisy_stdout, malformed_json, duplicate_id=resp_id)
            seen_ids.add(resp_id)
            if resp_id != expected_id:
                return _ReadOutcome(
                    None,
                    False,
                    noisy_stdout,
                    malformed_json,
                    unexpected_id_seen=True,
                    unexpected_id=resp_id,
                )
            return _ReadOutcome(msg, False, noisy_stdout, malformed_json)


def _drain_queued_duplicate_check(
    out_queue: queue.Queue[str | None],
    seen_response_ids: set[Any],
) -> tuple[Any | None, int, int]:
    """Non-blocking scan of already-queued stdout items for duplicate IDs or malformed JSON."""
    noisy = 0
    malformed = 0
    while True:
        try:
            item = out_queue.get_nowait()
        except queue.Empty:
            break
        if item is None:
            break
        stripped = item.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped, parse_constant=_reject_json_constant)
        except ValueError:
            noisy += 1
            if stripped.startswith(("{", "[")):
                malformed += 1
            continue
        if not isinstance(msg, dict):
            noisy += 1
            continue
        if _is_response_message(msg):
            resp_id = msg["id"]
            if not isinstance(resp_id, int | str) or isinstance(resp_id, bool):
                continue
            if resp_id in seen_response_ids:
                return resp_id, noisy, malformed
            seen_response_ids.add(resp_id)
    return None, noisy, malformed
