"""Live stdio JSON-RPC handshake and bounded resource probe for MCP servers."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import queue
import subprocess
import threading
import time
from typing import IO, Any

from mcp_doctor._version import __version__
from mcp_doctor.models import Finding, ProbeResult, ServerSpec

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
)
_CLIENT_PROTOCOL_VERSION = "2024-11-05"
_STDOUT_QUEUE_MAXSIZE = 256


@dataclass(frozen=True)
class ProbeLimits:
    """Configurable timeout and memory/count limits for live stdio probing."""

    timeout_seconds: float = 5.0
    max_output_bytes: int = 1_048_576
    max_stderr_bytes: int = 65_536
    max_line_bytes: int = 262_144
    max_pages: int = 100
    max_tools: int = 10_000


class _ProbeResourceState:
    """Thread-safe tracker enforcing stdout/stderr/line byte caps across reader threads."""

    def __init__(self, out_queue: queue.Queue[str | None]) -> None:
        self._lock = threading.Lock()
        self._out_queue = out_queue
        self.stop_event = threading.Event()
        self.stdout_bytes = 0
        self.stderr_bytes = 0
        self.stderr_lines = 0
        self.tripped_limit: str | None = None
        self.tripped_reason: str | None = None

    def trip(self, limit_name: str, reason: str) -> None:
        with self._lock:
            if self.tripped_limit is None:
                self.tripped_limit = limit_name
                self.tripped_reason = reason
            self.stop_event.set()
        try:
            self._out_queue.put_nowait(None)
        except queue.Full:
            pass

    @property
    def tripped(self) -> bool:
        with self._lock:
            return self.tripped_limit is not None

    def status(self) -> tuple[str | None, str | None, int]:
        with self._lock:
            return self.tripped_limit, self.tripped_reason, self.stderr_lines


def _build_initialize_request() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": _CLIENT_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-doctor", "version": __version__},
        },
    }


def _build_initialized_notification() -> dict[str, Any]:
    return {"jsonrpc": "2.0", "method": "notifications/initialized"}


def _build_tools_list_request(req_id: int, cursor: str | None = None) -> dict[str, Any]:
    params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
    return {"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params}


def estimate_tokens(payload: Any) -> int:
    """Estimate LLM prompt token overhead (~4 characters per token) for a JSON payload."""
    serialized = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return max(1, (len(serialized) + 3) // 4) if payload else 0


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
            raw_line = stream.readline(limits.max_line_bytes + 1)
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
        proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        proc.stdin.flush()
    except (BrokenPipeError, OSError, ValueError):
        return False
    return True


def _read_jsonrpc_response(
    out_queue: queue.Queue[str | None],
    expected_id: int,
    deadline: float,
    state: _ProbeResourceState,
) -> tuple[dict[str, Any] | None, bool, int]:
    """Wait for JSON-RPC response matching ``expected_id`` up to ``deadline``.

    Returns ``(response, timed_out, noisy_stdout_count)``.
    """
    noisy_stdout = 0
    while True:
        if state.tripped:
            return None, False, noisy_stdout
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            return None, True, noisy_stdout
        try:
            item = out_queue.get(timeout=min(remaining, 0.05))
        except queue.Empty:
            if state.tripped:
                return None, False, noisy_stdout
            if time.perf_counter() >= deadline:
                return None, True, noisy_stdout
            continue
        if item is None:
            return None, False, noisy_stdout
        stripped = item.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            noisy_stdout += 1
            continue
        if not isinstance(msg, dict):
            noisy_stdout += 1
            continue
        if msg.get("id") == expected_id:
            return msg, False, noisy_stdout


def _close_stream(stream: IO[bytes] | None) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        pass


def _cleanup_process(
    proc: subprocess.Popen[bytes],
    stdout_thread: threading.Thread,
    stderr_thread: threading.Thread,
    state: _ProbeResourceState,
    *,
    grace_seconds: float = 0.25,
) -> None:
    state.stop_event.set()
    _close_stream(proc.stdin)
    if proc.poll() is None:
        try:
            proc.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
    _close_stream(proc.stdout)
    _close_stream(proc.stderr)
    stdout_thread.join(timeout=0.5)
    stderr_thread.join(timeout=0.5)


def _extract_rpc_error(resp: dict[str, Any] | None, fallback: str) -> str:
    if isinstance(resp, dict) and isinstance(resp.get("error"), dict):
        err = resp["error"]
        msg = err.get("message")
        code = err.get("code")
        if msg is not None and code is not None:
            return f"{msg} (code {code})"
        if msg is not None:
            return str(msg)
    return fallback


def _failure(
    server: ServerSpec,
    findings: list[Finding],
    *,
    message: str,
    error: str,
    stderr_count: int,
    t0: float,
    protocol_version: str | None = None,
) -> tuple[ProbeResult, list[Finding]]:
    findings.append(
        Finding(
            code="MCP008",
            severity="error",
            message=message,
            file=server.config_path,
            line=server.line,
            server=server.name,
        )
    )
    return (
        ProbeResult(
            server=server.name,
            ok=False,
            stderr_lines=stderr_count,
            latency_ms=(time.perf_counter() - t0) * 1000,
            error=error,
            protocol_version=protocol_version,
        ),
        findings,
    )


def probe_stdio_server(
    server: ServerSpec,
    *,
    timeout_seconds: float = 5.0,
    token_budget: int = 4000,
    limits: ProbeLimits | None = None,
) -> tuple[ProbeResult, list[Finding]]:
    """Run an opt-in bounded stdio MCP initialize -> initialized -> tools/list probe."""
    if not server.command:
        return (
            ProbeResult(
                server=server.name,
                ok=False,
                error="Live probe currently supports stdio servers with a 'command'.",
            ),
            [],
        )

    eff_limits = limits if limits is not None else ProbeLimits(timeout_seconds=timeout_seconds)
    effective_timeout = max(0.05, eff_limits.timeout_seconds)
    cmd = [server.command, *server.args]
    env = {**os.environ, **server.env}
    t0 = time.perf_counter()
    deadline = t0 + effective_timeout

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            env=env,
            bufsize=0,
        )
    except OSError as exc:
        return (
            ProbeResult(
                server=server.name,
                ok=False,
                latency_ms=(time.perf_counter() - t0) * 1000,
                error=f"Failed to launch server: {exc}",
            ),
            [
                Finding(
                    code="MCP008",
                    severity="error",
                    message=f"Server '{server.name}' failed to start for probe: {exc}",
                    file=server.config_path,
                    line=server.line,
                    server=server.name,
                )
            ],
        )

    stdout_q: queue.Queue[str | None] = queue.Queue(maxsize=_STDOUT_QUEUE_MAXSIZE)
    state = _ProbeResourceState(stdout_q)
    stdout_thread = threading.Thread(
        target=_drain_stdout,
        args=(proc.stdout, stdout_q, eff_limits, state),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=_drain_stderr,
        args=(proc.stderr, eff_limits, state),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()

    findings: list[Finding] = []
    noisy_stdout = 0

    def _emit_stdout_noise_if_needed() -> None:
        if noisy_stdout > 0:
            findings.append(
                Finding(
                    code="MCP008",
                    severity="error",
                    message=(
                        f"Server '{server.name}' wrote {noisy_stdout} non-JSON-RPC line(s) to stdout; "
                        "stdio MCP servers must write logs to stderr only."
                    ),
                    file=server.config_path,
                    line=server.line,
                    server=server.name,
                )
            )

    def _check_limit_failure(proto: str | None = None) -> tuple[ProbeResult, list[Finding]] | None:
        limit_name, limit_reason, stderr_count = state.status()
        if limit_name is None or limit_reason is None:
            return None
        _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0)
        _emit_stdout_noise_if_needed()
        return _failure(
            server,
            findings,
            message=f"Server '{server.name}' terminated after exceeding {limit_name} ({limit_reason}).",
            error=f"Resource limit exceeded ({limit_name}): {limit_reason}",
            stderr_count=stderr_count,
            t0=t0,
            protocol_version=proto,
        )

    try:
        # Stage 1: send initialize and wait for its explicit response before anything else.
        if not _send_message(proc, _build_initialize_request()):
            limit_fail = _check_limit_failure()
            if limit_fail is not None:
                return limit_fail
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.05)
            _, _, stderr_count = state.status()
            return _failure(
                server,
                findings,
                message=f"Server '{server.name}' failed MCP initialize handshake (stdin closed).",
                error="Initialize failed: stdin closed before request could be written.",
                stderr_count=stderr_count,
                t0=t0,
            )

        init_resp, timed_out, noise_delta = _read_jsonrpc_response(stdout_q, 1, deadline, state)
        noisy_stdout += noise_delta

        limit_fail = _check_limit_failure()
        if limit_fail is not None:
            return limit_fail

        if timed_out:
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0)
            _emit_stdout_noise_if_needed()
            _, _, stderr_count = state.status()
            return _failure(
                server,
                findings,
                message=f"Server '{server.name}' timed out during live probe ({effective_timeout}s).",
                error=f"Timed out after {effective_timeout:.1f}s waiting for MCP initialize response.",
                stderr_count=stderr_count,
                t0=t0,
            )

        if init_resp is None or "error" in init_resp or not isinstance(init_resp.get("result"), dict):
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
            _emit_stdout_noise_if_needed()
            _, _, stderr_count = state.status()
            exit_code = proc.poll()
            fallback = (
                f"process exited with code {exit_code}"
                if exit_code is not None
                else "missing initialize result"
            )
            err_detail = _extract_rpc_error(init_resp, fallback)
            return _failure(
                server,
                findings,
                message=f"Server '{server.name}' failed MCP initialize handshake ({err_detail}).",
                error=f"Initialize failed: {err_detail}",
                stderr_count=stderr_count,
                t0=t0,
            )

        init_result = init_resp["result"]
        proto_ver = init_result.get("protocolVersion")
        if not isinstance(proto_ver, str) or proto_ver not in SUPPORTED_PROTOCOL_VERSIONS:
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
            _emit_stdout_noise_if_needed()
            _, _, stderr_count = state.status()
            ver_display = proto_ver if proto_ver is not None else "<missing>"
            return _failure(
                server,
                findings,
                message=(
                    f"Server '{server.name}' returned unsupported MCP protocolVersion "
                    f"{ver_display!r} (supported: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)})."
                ),
                error=f"Unsupported protocolVersion: {ver_display!r}",
                stderr_count=stderr_count,
                t0=t0,
                protocol_version=str(proto_ver) if proto_ver is not None else None,
            )

        capabilities = init_result.get("capabilities")
        if not isinstance(capabilities, dict):
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
            _emit_stdout_noise_if_needed()
            _, _, stderr_count = state.status()
            return _failure(
                server,
                findings,
                message=f"Server '{server.name}' returned invalid initialize capabilities object.",
                error="Initialize failed: missing or non-object capabilities.",
                stderr_count=stderr_count,
                t0=t0,
                protocol_version=proto_ver,
            )

        # Stage 2: send notifications/initialized only after initialize succeeded.
        if not _send_message(proc, _build_initialized_notification()):
            limit_fail = _check_limit_failure(proto_ver)
            if limit_fail is not None:
                return limit_fail
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.05)
            _emit_stdout_noise_if_needed()
            _, _, stderr_count = state.status()
            return _failure(
                server,
                findings,
                message=f"Server '{server.name}' closed stdin after initialize handshake.",
                error="Server closed stdin before notifications/initialized.",
                stderr_count=stderr_count,
                t0=t0,
                protocol_version=proto_ver,
            )

        # Stage 3: request tools/list (paginated) when server advertises tools capability.
        tools: list[dict[str, Any]] = []
        advertises_tools = "tools" in capabilities
        if advertises_tools:
            cursor: str | None = None
            seen_cursors: set[str] = set()
            req_id = 2
            for _ in range(eff_limits.max_pages):
                if not _send_message(proc, _build_tools_list_request(req_id, cursor)):
                    limit_fail = _check_limit_failure(proto_ver)
                    if limit_fail is not None:
                        return limit_fail
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.05)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' closed stdin before tools/list request.",
                        error="tools/list failed: stdin closed.",
                        stderr_count=stderr_count,
                        t0=t0,
                        protocol_version=proto_ver,
                    )

                tools_resp, timed_out, noise_delta = _read_jsonrpc_response(
                    stdout_q, req_id, deadline, state
                )
                noisy_stdout += noise_delta

                limit_fail = _check_limit_failure(proto_ver)
                if limit_fail is not None:
                    return limit_fail

                if timed_out:
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' timed out waiting for tools/list ({effective_timeout}s).",
                        error=f"Timed out after {effective_timeout:.1f}s waiting for tools/list response.",
                        stderr_count=stderr_count,
                        t0=t0,
                        protocol_version=proto_ver,
                    )

                if tools_resp is None:
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' did not return a response to tools/list.",
                        error="Missing tools/list response.",
                        stderr_count=stderr_count,
                        t0=t0,
                        protocol_version=proto_ver,
                    )

                if "error" in tools_resp:
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    err_detail = _extract_rpc_error(tools_resp, "JSON-RPC error")
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' failed tools/list request ({err_detail}).",
                        error=f"tools/list failed: {err_detail}",
                        stderr_count=stderr_count,
                        t0=t0,
                        protocol_version=proto_ver,
                    )

                tools_result = tools_resp.get("result")
                if not isinstance(tools_result, dict) or not isinstance(tools_result.get("tools"), list):
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' returned malformed tools/list result.",
                        error="Malformed tools/list result: expected object with 'tools' list.",
                        stderr_count=stderr_count,
                        t0=t0,
                        protocol_version=proto_ver,
                    )

                page_tools = [t for t in tools_result["tools"] if isinstance(t, dict)]
                if len(tools) + len(page_tools) > eff_limits.max_tools:
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' exceeded max_tools ({eff_limits.max_tools}).",
                        error=f"Resource limit exceeded (max_tools): {len(tools) + len(page_tools)} > {eff_limits.max_tools}",
                        stderr_count=stderr_count,
                        t0=t0,
                        protocol_version=proto_ver,
                    )
                tools.extend(page_tools)

                next_cursor = tools_result.get("nextCursor")
                if isinstance(next_cursor, str) and next_cursor:
                    if next_cursor in seen_cursors:
                        _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
                        _emit_stdout_noise_if_needed()
                        _, _, stderr_count = state.status()
                        return _failure(
                            server,
                            findings,
                            message=f"Server '{server.name}' returned duplicate tools/list cursor {next_cursor!r}.",
                            error=f"Duplicate pagination cursor: {next_cursor!r}",
                            stderr_count=stderr_count,
                            t0=t0,
                            protocol_version=proto_ver,
                        )
                    seen_cursors.add(next_cursor)
                    cursor = next_cursor
                    req_id += 1
                else:
                    break
            else:
                _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
                _emit_stdout_noise_if_needed()
                _, _, stderr_count = state.status()
                return _failure(
                    server,
                    findings,
                    message=f"Server '{server.name}' exceeded max tools/list pagination depth ({eff_limits.max_pages}).",
                    error="Exceeded maximum tools/list pagination pages.",
                    stderr_count=stderr_count,
                    t0=t0,
                    protocol_version=proto_ver,
                )

        limit_fail = _check_limit_failure(proto_ver)
        if limit_fail is not None:
            return limit_fail

        _cleanup_process(proc, stdout_thread, stderr_thread, state)
    finally:
        state.stop_event.set()
        if proc.poll() is None:
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0)
        else:
            _close_stream(proc.stdin)
            _close_stream(proc.stdout)
            _close_stream(proc.stderr)
            stdout_thread.join(timeout=0.5)
            stderr_thread.join(timeout=0.5)

    limit_fail = _check_limit_failure(proto_ver)
    if limit_fail is not None:
        return limit_fail

    _emit_stdout_noise_if_needed()
    _, _, stderr_count = state.status()

    missing_desc = tuple(
        str(t.get("name", "<unnamed>"))
        for t in tools
        if not isinstance(t.get("description"), str) or not t["description"].strip()
    )
    est_tokens = estimate_tokens(tools)

    if missing_desc:
        findings.append(
            Finding(
                code="MCP008",
                severity="warning",
                message=(
                    f"Server '{server.name}' exposes {len(missing_desc)} tool(s) without "
                    f"descriptions: {', '.join(missing_desc)}."
                ),
                file=server.config_path,
                line=server.line,
                server=server.name,
            )
        )

    if token_budget > 0 and est_tokens > token_budget:
        findings.append(
            Finding(
                code="MCP008",
                severity="warning",
                message=(
                    f"Server '{server.name}' exposes {len(tools)} tools (~{est_tokens} tokens), "
                    f"exceeding budget of {token_budget} tokens."
                ),
                file=server.config_path,
                line=server.line,
                server=server.name,
            )
        )

    probe_ok = noisy_stdout == 0
    return (
        ProbeResult(
            server=server.name,
            ok=probe_ok,
            tool_count=len(tools),
            estimated_tokens=est_tokens,
            missing_descriptions=missing_desc,
            stderr_lines=stderr_count,
            latency_ms=(time.perf_counter() - t0) * 1000,
            error=(
                f"Server wrote {noisy_stdout} non-JSON-RPC line(s) to stdout."
                if noisy_stdout
                else None
            ),
            protocol_version=proto_ver,
        ),
        findings,
    )
