"""Public API and orchestration for live stdio MCP probes and persistent sessions."""

from __future__ import annotations

import queue
import subprocess
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

from mcp_doctor.diagnostics import (
    ProbeProtocolError,
    _collect_sensitive_values,
    _emit_stdout_noise_finding,
    _extract_rpc_error,
    _failure,
    _redact_probe_text,
)
from mcp_doctor.limits import (
    _STDOUT_QUEUE_MAXSIZE,
    EnvPolicy,
    ProbeLimits,
    _build_probe_env,
    _deadline_from,
    _effective_timeout,
    _ProbeResourceState,
    _resolve_limits,
)
from mcp_doctor.models import Finding, ProbeResult, ServerSpec
from mcp_doctor.pagination import (
    collect_tools_paginated_probe,
    collect_tools_paginated_session,
)
from mcp_doctor.process import _cleanup_process, _close_stream, _spawn_stdio_process
from mcp_doctor.protocol import (
    SUPPORTED_PROTOCOL_VERSIONS,
    _perform_handshake,
    estimate_tokens,
)
from mcp_doctor.transport import (
    _drain_queued_duplicate_check,
    _drain_stderr,
    _drain_stdout,
    _read_jsonrpc_response,
    _send_message,
)

__all__ = [
    "EnvPolicy",
    "ProbeLimits",
    "ProbeProtocolError",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "StdioMCPSession",
    "estimate_tokens",
    "open_stdio_session",
    "probe_stdio_server",
]


class StdioMCPSession:
    """Reusable persistent stdio MCP session maintaining a single initialized child process."""

    def __init__(
        self,
        server: ServerSpec,
        *,
        timeout_seconds: float = 5.0,
        limits: ProbeLimits | None = None,
        env_policy: EnvPolicy | None = None,
        env_allowlist: Sequence[str] | None = None,
        required_env: Sequence[str] | None = None,
    ) -> None:
        self.server = server
        self.limits = _resolve_limits(
            timeout_seconds=timeout_seconds,
            limits=limits,
            env_policy=env_policy,
            env_allowlist=env_allowlist,
            required_env=required_env,
        )
        self._proc: subprocess.Popen[bytes] | None = None
        self._stdout_q: queue.Queue[str | None] | None = None
        self._state: _ProbeResourceState | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._seen_response_ids: set[Any] = set()
        self._next_req_id = 2
        self._sensitive_values: tuple[str, ...] = ()
        self.pid: int | None = None
        self.protocol_version: str | None = None
        self.capabilities: dict[str, Any] = {}
        self.handshake_latency_ms: float = 0.0
        self.env_keys: tuple[str, ...] = ()

    def start(self) -> StdioMCPSession:
        if not self.server.command:
            raise ProbeProtocolError("Live probe currently supports stdio servers with a 'command'.")
        env, missing_required = _build_probe_env(self.server, self.limits)
        self._sensitive_values = _collect_sensitive_values(self.server, env)
        if missing_required:
            raise ProbeProtocolError(
                f"Missing required environment variable(s): {', '.join(missing_required)}."
            )

        self.env_keys = tuple(sorted(env))
        effective_timeout, t0, deadline = _deadline_from(self.limits.timeout_seconds)

        try:
            proc = _spawn_stdio_process([self.server.command, *self.server.args], env)
        except OSError as exc:
            raise ProbeProtocolError(
                _redact_probe_text(
                    f"Failed to launch server: {exc}",
                    sensitive_values=self._sensitive_values,
                )
            ) from exc

        stdout_q: queue.Queue[str | None] = queue.Queue(maxsize=_STDOUT_QUEUE_MAXSIZE)
        state = _ProbeResourceState(stdout_q)
        stdout_thread = threading.Thread(
            target=_drain_stdout, args=(proc.stdout, stdout_q, self.limits, state), daemon=True
        )
        stderr_thread = threading.Thread(
            target=_drain_stderr, args=(proc.stderr, self.limits, state), daemon=True
        )
        stdout_thread.start()
        stderr_thread.start()

        self._proc = proc
        self._stdout_q = stdout_q
        self._state = state
        self._stdout_thread = stdout_thread
        self._stderr_thread = stderr_thread
        self.pid = proc.pid

        try:
            proto_ver, capabilities, _, _, err = _perform_handshake(
                proc,
                stdout_q,
                state,
                deadline=deadline,
                seen_response_ids=self._seen_response_ids,
                server_name=self.server.name,
                effective_timeout=effective_timeout,
            )
            if err is not None:
                self.close()
                raise ProbeProtocolError(
                    _redact_probe_text(err, sensitive_values=self._sensitive_values)
                )
            self.protocol_version = proto_ver
            self.capabilities = capabilities
            self.handshake_latency_ms = (time.perf_counter() - t0) * 1000
            return self
        except BaseException:
            self.close()
            raise

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if self._proc is None or self._stdout_q is None or self._state is None:
            raise ProbeProtocolError("StdioMCPSession is not started.")
        eff_timeout = _effective_timeout(
            timeout_seconds if timeout_seconds is not None else self.limits.timeout_seconds
        )
        deadline = time.perf_counter() + eff_timeout
        req_id = self._next_req_id
        self._next_req_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        if not _send_message(self._proc, payload):
            raise ProbeProtocolError(f"Server '{self.server.name}' closed stdin before {method}.")

        outcome = _read_jsonrpc_response(
            self._stdout_q,
            req_id,
            deadline,
            self._state,
            self._seen_response_ids,
        )
        limit_name, limit_reason, _ = self._state.status()
        if limit_name is not None and limit_reason is not None:
            raise ProbeProtocolError(f"Resource limit exceeded ({limit_name}): {limit_reason}")
        if outcome.duplicate_id is not None:
            raise ProbeProtocolError(f"Duplicate JSON-RPC response id: {outcome.duplicate_id!r}")
        if outcome.unexpected_id_seen:
            raise ProbeProtocolError(
                f"Unexpected JSON-RPC response id: {outcome.unexpected_id!r} (expected {req_id!r})"
            )
        if outcome.timed_out:
            raise ProbeProtocolError(f"Timed out after {eff_timeout:.1f}s waiting for {method}.")
        if outcome.response is None:
            if outcome.malformed_json > 0:
                raise ProbeProtocolError(f"Malformed or partial JSON-RPC response for {method}.")
            raise ProbeProtocolError(f"Missing response for {method}.")
        if "error" in outcome.response:
            detail = _extract_rpc_error(outcome.response, "JSON-RPC error")
            raise ProbeProtocolError(
                _redact_probe_text(
                    f"{method} failed: {detail}",
                    sensitive_values=self._sensitive_values,
                )
            )
        result = outcome.response.get("result")
        if not isinstance(result, dict):
            raise ProbeProtocolError(f"Malformed result object for {method}.")
        return result

    def list_tools(self, *, timeout_seconds: float | None = None) -> list[dict[str, Any]]:
        """List all tools over this live session (supporting cursor pagination)."""
        eff_timeout = _effective_timeout(
            timeout_seconds if timeout_seconds is not None else self.limits.timeout_seconds
        )
        return collect_tools_paginated_session(
            self.request,
            self.limits,
            effective_timeout=eff_timeout,
        )

    def close(self) -> None:
        if (
            self._proc is not None
            and self._stdout_thread is not None
            and self._stderr_thread is not None
            and self._state is not None
        ):
            _cleanup_process(
                self._proc,
                self._stdout_thread,
                self._stderr_thread,
                self._state,
                grace_seconds=0.1,
            )
        self._proc = None
        self._stdout_q = None
        self._state = None
        self._stdout_thread = None
        self._stderr_thread = None

    def __enter__(self) -> StdioMCPSession:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


@contextmanager
def open_stdio_session(
    server: ServerSpec,
    *,
    timeout_seconds: float = 5.0,
    limits: ProbeLimits | None = None,
    env_policy: EnvPolicy | None = None,
    env_allowlist: Sequence[str] | None = None,
    required_env: Sequence[str] | None = None,
) -> Iterator[StdioMCPSession]:
    """Open and yield a persistent initialized stdio MCP session, closing it on exit."""
    session = StdioMCPSession(
        server,
        timeout_seconds=timeout_seconds,
        limits=limits,
        env_policy=env_policy,
        env_allowlist=env_allowlist,
        required_env=required_env,
    )
    session.start()
    try:
        yield session
    finally:
        session.close()


def probe_stdio_server(
    server: ServerSpec,
    *,
    timeout_seconds: float = 5.0,
    token_budget: int = 4000,
    limits: ProbeLimits | None = None,
    env_policy: EnvPolicy | None = None,
    env_allowlist: Sequence[str] | None = None,
    required_env: Sequence[str] | None = None,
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

    eff_limits = _resolve_limits(
        timeout_seconds=timeout_seconds,
        limits=limits,
        env_policy=env_policy,
        env_allowlist=env_allowlist,
        required_env=required_env,
    )
    env, missing_required = _build_probe_env(server, eff_limits)
    sensitive_values = _collect_sensitive_values(server, env)

    if missing_required:
        missing_str = ", ".join(missing_required)
        return _failure(
            server,
            [],
            message=(
                f"Server '{server.name}' missing required environment variable(s): {missing_str}."
            ),
            error=f"Missing required environment variable(s): {missing_str}.",
            stderr_count=0,
            t0=time.perf_counter(),
            sensitive_values=sensitive_values,
        )

    effective_timeout, t0, deadline = _deadline_from(eff_limits.timeout_seconds)

    try:
        proc = _spawn_stdio_process([server.command, *server.args], env)
    except OSError as exc:
        err_msg = _redact_probe_text(str(exc), sensitive_values=sensitive_values)
        return (
            ProbeResult(
                server=server.name,
                ok=False,
                latency_ms=(time.perf_counter() - t0) * 1000,
                error=f"Failed to launch server: {err_msg}",
            ),
            [
                Finding(
                    code="MCP008",
                    severity="error",
                    message=f"Server '{server.name}' failed to start for probe: {err_msg}",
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
    malformed_json = 0
    seen_response_ids: set[Any] = set()
    proto_ver: str | None = None
    tools: list[dict[str, Any]] = []
    duplicate_tool_names: list[str] = []

    def _check_limit_failure(proto: str | None = None) -> tuple[ProbeResult, list[Finding]] | None:
        limit_name, limit_reason, stderr_count = state.status()
        if limit_name is None or limit_reason is None:
            return None
        _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0, force=True)
        _emit_stdout_noise_finding(server, findings, noisy_stdout, malformed_json)
        return _failure(
            server,
            findings,
            message=f"Server '{server.name}' terminated after exceeding {limit_name} ({limit_reason}).",
            error=f"Resource limit exceeded ({limit_name}): {limit_reason}",
            stderr_count=stderr_count,
            t0=t0,
            sensitive_values=sensitive_values,
            protocol_version=proto,
        )

    try:
        proto_ver, capabilities, noise_delta, bad_json_delta, init_err = _perform_handshake(
            proc,
            stdout_q,
            state,
            deadline=deadline,
            seen_response_ids=seen_response_ids,
            server_name=server.name,
            effective_timeout=effective_timeout,
        )
        noisy_stdout += noise_delta
        malformed_json += bad_json_delta

        limit_fail = _check_limit_failure(proto_ver)
        if limit_fail is not None:
            return limit_fail

        if init_err is not None:
            force_kill = "Timed out" in init_err
            _cleanup_process(
                proc,
                stdout_thread,
                stderr_thread,
                state,
                grace_seconds=0.0 if force_kill else 0.05,
                force=force_kill,
            )
            _emit_stdout_noise_finding(server, findings, noisy_stdout, malformed_json)
            _, _, stderr_count = state.status()
            return _failure(
                server,
                findings,
                message=f"Server '{server.name}' failed MCP initialize handshake ({init_err}).",
                error=init_err,
                stderr_count=stderr_count,
                t0=t0,
                sensitive_values=sensitive_values,
                protocol_version=proto_ver,
            )

        if "tools" in capabilities:
            page = collect_tools_paginated_probe(
                proc,
                stdout_q,
                state,
                server_name=server.name,
                limits=eff_limits,
                deadline=deadline,
                effective_timeout=effective_timeout,
                seen_response_ids=seen_response_ids,
            )
            noisy_stdout += page.noisy_stdout
            malformed_json += page.malformed_json
            tools = page.tools
            duplicate_tool_names = page.duplicate_tool_names

            if page.limit_tripped:
                limit_fail = _check_limit_failure(proto_ver)
                if limit_fail is not None:
                    return limit_fail
            if page.error is not None:
                _cleanup_process(
                    proc,
                    stdout_thread,
                    stderr_thread,
                    state,
                    grace_seconds=page.grace_seconds,
                    force=page.force_kill,
                )
                _emit_stdout_noise_finding(server, findings, noisy_stdout, malformed_json)
                _, _, stderr_count = state.status()
                return _failure(
                    server,
                    findings,
                    message=page.message or page.error,
                    error=page.error,
                    stderr_count=stderr_count,
                    t0=t0,
                    sensitive_values=sensitive_values,
                    protocol_version=proto_ver,
                )

        _close_stream(proc.stdin)
        if proc.poll() is None:
            try:
                proc.wait(timeout=min(0.15, max(0.01, deadline - time.perf_counter())))
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is not None:
            stdout_thread.join(timeout=0.2)

        dup_id, q_noise, q_bad = _drain_queued_duplicate_check(stdout_q, seen_response_ids)
        noisy_stdout += q_noise
        malformed_json += q_bad

        limit_fail = _check_limit_failure(proto_ver)
        if limit_fail is not None:
            return limit_fail

        _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.05)

        if dup_id is not None:
            _emit_stdout_noise_finding(server, findings, noisy_stdout, malformed_json)
            _, _, stderr_count = state.status()
            return _failure(
                server,
                findings,
                message=f"Server '{server.name}' emitted duplicate JSON-RPC response id {dup_id!r}.",
                error=f"Duplicate JSON-RPC response id: {dup_id!r}",
                stderr_count=stderr_count,
                t0=t0,
                sensitive_values=sensitive_values,
                protocol_version=proto_ver,
            )
    finally:
        state.stop_event.set()
        if proc.poll() is None:
            _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0, force=True)
        else:
            _close_stream(proc.stdin)
            _close_stream(proc.stdout)
            _close_stream(proc.stderr)
            stdout_thread.join(timeout=0.5)
            stderr_thread.join(timeout=0.5)

    limit_fail = _check_limit_failure(proto_ver)
    if limit_fail is not None:
        return limit_fail

    _emit_stdout_noise_finding(server, findings, noisy_stdout, malformed_json)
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

    if duplicate_tool_names:
        findings.append(
            Finding(
                code="MCP008",
                severity="warning",
                message=(
                    f"Server '{server.name}' returned duplicate tool name(s) across "
                    f"tools/list: {', '.join(duplicate_tool_names)}."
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
            error=_redact_probe_text(
                (
                    f"Server wrote {noisy_stdout} non-JSON-RPC line(s) to stdout"
                    + (
                        f" ({malformed_json} malformed/partial JSON)."
                        if malformed_json
                        else "."
                    )
                )
                if noisy_stdout
                else "",
                sensitive_values=sensitive_values,
            )
            or None,
            protocol_version=proto_ver,
        ),
        findings,
    )
