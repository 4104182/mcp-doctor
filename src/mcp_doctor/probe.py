"""Live stdio JSON-RPC handshake, persistent session, and bounded resource probe."""

from __future__ import annotations

import ctypes
import json
import os
import queue
import re
import signal
import subprocess
import threading
import time
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass, replace
from typing import IO, Any, Literal

from mcp_doctor._version import __version__
from mcp_doctor.models import Finding, ProbeResult, ServerSpec
from mcp_doctor.rules import _SECRET_RULES, _SENSITIVE_KEY_PARTS

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
)
_CLIENT_PROTOCOL_VERSION = "2024-11-05"
_STDOUT_QUEUE_MAXSIZE = 256

EnvPolicy = Literal["isolated", "inherit"]

_WINDOWS_BASELINE_ENV: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "OS",
    "SYSTEMDRIVE",
)
_POSIX_BASELINE_ENV: tuple[str, ...] = ("PATH", "LANG", "LC_ALL")
_ENV_PLACEHOLDER_RE = re.compile(r"^\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}$")
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([^\s\"',;]+)")
_KV_SECRET_RE = re.compile(
    r"(?i)\b((?:password|passwd|secret|token|api_key|apikey|authorization)\s*[=:]\s*)([^\s\"',;&]+)"
)


@dataclass(frozen=True)
class ProbeLimits:
    """Configurable timeout, environment policy, and memory/count limits for stdio probing."""

    timeout_seconds: float = 5.0
    max_output_bytes: int = 1_048_576
    max_stderr_bytes: int = 65_536
    max_line_bytes: int = 262_144
    max_pages: int = 100
    max_tools: int = 10_000
    env_policy: EnvPolicy = "isolated"
    env_allowlist: tuple[str, ...] = ()
    required_env: tuple[str, ...] = ()


class ProbeProtocolError(RuntimeError):
    """Raised when a persistent MCP stdio session encounters a protocol or limit failure."""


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


def _resolve_limits(
    *,
    timeout_seconds: float,
    limits: ProbeLimits | None,
    env_policy: EnvPolicy | None,
    env_allowlist: Sequence[str] | None,
    required_env: Sequence[str] | None,
) -> ProbeLimits:
    base = limits if limits is not None else ProbeLimits(timeout_seconds=timeout_seconds)
    updates: dict[str, Any] = {}
    if env_policy is not None:
        if env_policy not in ("isolated", "inherit"):
            raise ValueError(f"Unsupported env_policy: {env_policy!r}")
        updates["env_policy"] = env_policy
    if env_allowlist is not None:
        updates["env_allowlist"] = tuple(env_allowlist)
    if required_env is not None:
        updates["required_env"] = tuple(required_env)
    return replace(base, **updates) if updates else base


def _build_probe_env(server: ServerSpec, limits: ProbeLimits) -> tuple[dict[str, str], list[str]]:
    """Construct child environment safely under isolated/inherit policy and detect missing required keys."""
    if limits.env_policy == "inherit":
        env = dict(os.environ)
    else:
        baseline = _WINDOWS_BASELINE_ENV if os.name == "nt" else _POSIX_BASELINE_ENV
        env = {}
        for key in baseline:
            if key in os.environ:
                env[key] = os.environ[key]
        for key in limits.env_allowlist:
            if key in os.environ:
                env[key] = os.environ[key]

    missing_required: list[str] = []
    allowset = set(limits.env_allowlist)
    reqset = set(limits.required_env)

    for key, raw_val in server.env.items():
        match = _ENV_PLACEHOLDER_RE.fullmatch(raw_val.strip())
        if match:
            ref_name = match.group(1)
            can_read_ref = (
                limits.env_policy == "inherit" or ref_name in allowset or key in allowset
            )
            if can_read_ref and os.environ.get(ref_name):
                env[key] = os.environ[ref_name]
            elif key in reqset or ref_name in reqset:
                missing_required.append(key)
        else:
            env[key] = raw_val

    for req_key in limits.required_env:
        if not env.get(req_key):
            missing_required.append(req_key)

    deduped_missing = list(dict.fromkeys(missing_required))
    return env, deduped_missing


def _collect_sensitive_values(server: ServerSpec, env: dict[str, str]) -> tuple[str, ...]:
    """Collect literal secret values from server/probe env so diagnostics can redact them."""
    candidates: set[str] = set()
    for mapping in (server.env, env):
        for key, val in mapping.items():
            if not val or len(val) < 4:
                continue
            if _ENV_PLACEHOLDER_RE.fullmatch(val.strip()):
                continue
            upper = key.upper()
            if any(part in upper for part in _SENSITIVE_KEY_PARTS):
                candidates.add(val)
    return tuple(sorted(candidates, key=len, reverse=True))


def _redact_probe_text(text: str, *, sensitive_values: tuple[str, ...] = ()) -> str:
    """Redact literal sensitive env values and credential patterns from probe diagnostics."""
    redacted = text
    for secret in sensitive_values:
        if secret and secret in redacted:
            redacted = redacted.replace(secret, "[REDACTED]")
    for _label, _prefix, pattern in _SECRET_RULES:
        redacted = pattern.sub("[REDACTED]", redacted)
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _KV_SECRET_RE.sub(r"\1[REDACTED]", redacted)
    return redacted


def _build_initialize_request(req_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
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


def _is_response_message(msg: dict[str, Any]) -> bool:
    return (
        "id" in msg
        and msg["id"] is not None
        and ("result" in msg or "error" in msg)
    )


@dataclass(slots=True)
class _ReadOutcome:
    response: dict[str, Any] | None
    timed_out: bool
    noisy_stdout: int
    malformed_json: int
    duplicate_id: Any | None = None
    unexpected_id_seen: bool = False
    unexpected_id: Any | None = None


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
            msg = json.loads(stripped)
        except json.JSONDecodeError:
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
            msg = json.loads(stripped)
        except json.JSONDecodeError:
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


def _close_stream(stream: IO[bytes] | None) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        pass


if os.name == "nt":
    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]


def _win32_assign_job(proc: subprocess.Popen[bytes]) -> int | None:
    """Create and assign a Win32 Job Object so descendants can be terminated atomically."""
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        proc_handle = int(getattr(proc, "_handle", 0))
        if proc_handle and kernel32.AssignProcessToJobObject(job, proc_handle):
            return int(job)
        kernel32.CloseHandle(job)
    except (AttributeError, OSError, ValueError):
        pass
    return None


def _win32_close_job(job_handle: int | None, *, terminate: bool = False) -> None:
    if os.name != "nt" or not job_handle:
        return
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        if terminate:
            kernel32.TerminateJobObject(job_handle, 1)
        kernel32.CloseHandle(job_handle)
    except (AttributeError, OSError):
        pass


def _win32_kill_process_tree(root_pid: int) -> None:
    """Walk Windows Toolhelp32 process snapshot and terminate descendants bottom-up."""
    if os.name != "nt" or root_pid <= 0:
        return
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    children_map: dict[int, list[int]] = {}
    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    invalid_handle = ctypes.c_void_p(-1).value
    if snap and snap != invalid_handle:
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                children_map.setdefault(int(entry.th32ParentProcessID), []).append(
                    int(entry.th32ProcessID)
                )
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)

    order: list[int] = []
    seen: set[int] = set()
    q: deque[int] = deque([root_pid])
    while q:
        pid = q.popleft()
        if pid in seen:
            continue
        seen.add(pid)
        order.append(pid)
        for child_pid in children_map.get(pid, ()):
            if child_pid not in seen:
                q.append(child_pid)

    for pid in reversed(order):
        handle = kernel32.OpenProcess(0x0001, False, pid)
        if handle:
            try:
                kernel32.TerminateProcess(handle, 1)
            finally:
                kernel32.CloseHandle(handle)


def _kill_process_tree(proc: subprocess.Popen[bytes], *, force: bool = False) -> None:
    """Terminate the spawned server and any descendant processes across Windows and POSIX."""
    job_handle = getattr(proc, "_mcp_doctor_job", None)
    if os.name == "nt":
        _win32_kill_process_tree(proc.pid)
        _win32_close_job(job_handle, terminate=True)
        if hasattr(proc, "_mcp_doctor_job"):
            proc._mcp_doctor_job = None  # type: ignore[attr-defined]
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
        return

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        if proc.poll() is None:
            try:
                proc.kill() if force else proc.terminate()
            except OSError:
                pass
    try:
        proc.wait(timeout=0.25 if not force else 0.5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass


def _cleanup_process(
    proc: subprocess.Popen[bytes],
    stdout_thread: threading.Thread,
    stderr_thread: threading.Thread,
    state: _ProbeResourceState,
    *,
    grace_seconds: float = 0.25,
    force: bool = False,
) -> None:
    state.stop_event.set()
    try:
        _close_stream(proc.stdin)
        if proc.poll() is None:
            if not force and grace_seconds > 0:
                try:
                    proc.wait(timeout=grace_seconds)
                except subprocess.TimeoutExpired:
                    _kill_process_tree(proc, force=False)
            else:
                _kill_process_tree(proc, force=force)
        else:
            try:
                proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
    finally:
        job_handle = getattr(proc, "_mcp_doctor_job", None)
        if job_handle is not None:
            _win32_close_job(job_handle, terminate=False)
            proc._mcp_doctor_job = None  # type: ignore[attr-defined]
        _close_stream(proc.stdin)
        _close_stream(proc.stdout)
        _close_stream(proc.stderr)
        stdout_thread.join(timeout=0.5)
        stderr_thread.join(timeout=0.5)


def _spawn_stdio_process(cmd: list[str], env: dict[str, str]) -> subprocess.Popen[bytes]:
    kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": False,
        "env": env,
        "bufsize": 0,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    job = _win32_assign_job(proc)
    if job is not None:
        proc._mcp_doctor_job = job  # type: ignore[attr-defined]
    return proc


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
    sensitive_values: tuple[str, ...] = (),
    protocol_version: str | None = None,
) -> tuple[ProbeResult, list[Finding]]:
    safe_message = _redact_probe_text(message, sensitive_values=sensitive_values)
    safe_error = _redact_probe_text(error, sensitive_values=sensitive_values)
    findings.append(
        Finding(
            code="MCP008",
            severity="error",
            message=safe_message,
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
            error=safe_error,
            protocol_version=protocol_version,
        ),
        findings,
    )


def _perform_handshake(
    proc: subprocess.Popen[bytes],
    stdout_q: queue.Queue[str | None],
    state: _ProbeResourceState,
    *,
    deadline: float,
    seen_response_ids: set[Any],
    server_name: str,
    effective_timeout: float,
) -> tuple[str | None, dict[str, Any], int, int, str | None]:
    """Run ``initialize`` -> ``notifications/initialized`` handshake within ``deadline``.

    Returns ``(protocol_version, capabilities, noisy_stdout, malformed_json, error_text)``.
    """
    if time.perf_counter() >= deadline:
        return None, {}, 0, 0, f"Timed out after {effective_timeout:.1f}s before MCP initialize."

    if not _send_message(proc, _build_initialize_request(1)):
        return None, {}, 0, 0, "Initialize failed: stdin closed before request could be written."

    outcome = _read_jsonrpc_response(stdout_q, 1, deadline, state, seen_response_ids)
    noisy_stdout = outcome.noisy_stdout
    malformed_json = outcome.malformed_json

    limit_name, limit_reason, _ = state.status()
    if limit_name is not None and limit_reason is not None:
        return None, {}, noisy_stdout, malformed_json, f"Resource limit exceeded ({limit_name}): {limit_reason}"

    if outcome.duplicate_id is not None:
        return None, {}, noisy_stdout, malformed_json, f"Duplicate JSON-RPC response id: {outcome.duplicate_id!r}"

    if outcome.unexpected_id_seen:
        return (
            None,
            {},
            noisy_stdout,
            malformed_json,
            f"Unexpected JSON-RPC response id: {outcome.unexpected_id!r} (expected 1)",
        )

    if outcome.timed_out:
        return (
            None,
            {},
            noisy_stdout,
            malformed_json,
            f"Timed out after {effective_timeout:.1f}s waiting for MCP initialize response.",
        )

    init_resp = outcome.response
    if init_resp is None or "error" in init_resp or not isinstance(init_resp.get("result"), dict):
        if malformed_json > 0 and init_resp is None:
            return None, {}, noisy_stdout, malformed_json, "Initialize failed: partial or malformed JSON-RPC response from server."
        exit_code = proc.poll()
        fallback = (
            f"process exited with code {exit_code}"
            if exit_code is not None
            else "missing initialize result"
        )
        err_detail = _extract_rpc_error(init_resp, fallback)
        return None, {}, noisy_stdout, malformed_json, f"Initialize failed: {err_detail}"

    init_result = init_resp["result"]
    proto_ver = init_result.get("protocolVersion")
    if not isinstance(proto_ver, str) or proto_ver not in SUPPORTED_PROTOCOL_VERSIONS:
        ver_display = proto_ver if proto_ver is not None else "<missing>"
        return (
            str(proto_ver) if proto_ver is not None else None,
            {},
            noisy_stdout,
            malformed_json,
            f"Unsupported protocolVersion: {ver_display!r}",
        )

    capabilities = init_result.get("capabilities")
    if not isinstance(capabilities, dict):
        return (
            proto_ver,
            {},
            noisy_stdout,
            malformed_json,
            "Initialize failed: missing or non-object capabilities.",
        )

    if time.perf_counter() >= deadline:
        return (
            proto_ver,
            {},
            noisy_stdout,
            malformed_json,
            f"Timed out after {effective_timeout:.1f}s before notifications/initialized.",
        )

    if not _send_message(proc, _build_initialized_notification()):
        limit_name, limit_reason, _ = state.status()
        if limit_name is not None and limit_reason is not None:
            return proto_ver, {}, noisy_stdout, malformed_json, f"Resource limit exceeded ({limit_name}): {limit_reason}"
        return proto_ver, {}, noisy_stdout, malformed_json, "Server closed stdin before notifications/initialized."

    _ = server_name
    return proto_ver, capabilities, noisy_stdout, malformed_json, None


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
        effective_timeout = max(0.05, self.limits.timeout_seconds)
        t0 = time.perf_counter()
        deadline = t0 + effective_timeout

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
        except Exception:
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
        eff_timeout = max(
            0.05,
            timeout_seconds if timeout_seconds is not None else self.limits.timeout_seconds,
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
        eff_timeout = max(
            0.05,
            timeout_seconds if timeout_seconds is not None else self.limits.timeout_seconds,
        )
        deadline = time.perf_counter() + eff_timeout
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        for _ in range(self.limits.max_pages):
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise ProbeProtocolError(f"Timed out after {eff_timeout:.1f}s during tools/list.")
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            result = self.request("tools/list", params, timeout_seconds=remaining)
            raw_tools = result.get("tools")
            if not isinstance(raw_tools, list):
                raise ProbeProtocolError("Malformed tools/list result: expected 'tools' list.")
            page_tools = [t for t in raw_tools if isinstance(t, dict)]
            if len(tools) + len(page_tools) > self.limits.max_tools:
                raise ProbeProtocolError(
                    f"Resource limit exceeded (max_tools): {len(tools) + len(page_tools)} > {self.limits.max_tools}"
                )
            tools.extend(page_tools)
            next_cursor = result.get("nextCursor")
            if next_cursor is not None and not isinstance(next_cursor, str):
                raise ProbeProtocolError(
                    "Malformed tools/list pagination cursor: "
                    f"expected string or null, got {type(next_cursor).__name__}."
                )
            if isinstance(next_cursor, str) and next_cursor:
                if next_cursor in seen_cursors:
                    raise ProbeProtocolError(f"Duplicate pagination cursor: {next_cursor!r}")
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            else:
                return tools
        raise ProbeProtocolError("Exceeded maximum tools/list pagination pages.")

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
        findings: list[Finding] = []
        return _failure(
            server,
            findings,
            message=(
                f"Server '{server.name}' missing required environment variable(s): {missing_str}."
            ),
            error=f"Missing required environment variable(s): {missing_str}.",
            stderr_count=0,
            t0=time.perf_counter(),
            sensitive_values=sensitive_values,
        )

    effective_timeout = max(0.05, eff_limits.timeout_seconds)
    cmd = [server.command, *server.args]
    t0 = time.perf_counter()
    deadline = t0 + effective_timeout

    try:
        proc = _spawn_stdio_process(cmd, env)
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

    def _emit_stdout_noise_if_needed() -> None:
        if noisy_stdout > 0:
            detail = (
                f" ({malformed_json} malformed/partial JSON-RPC frame(s))"
                if malformed_json
                else ""
            )
            findings.append(
                Finding(
                    code="MCP008",
                    severity="error",
                    message=(
                        f"Server '{server.name}' wrote {noisy_stdout} non-JSON-RPC line(s) to stdout"
                        f"{detail}; stdio MCP servers must write logs to stderr only."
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
        _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.0, force=True)
        _emit_stdout_noise_if_needed()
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

    proto_ver: str | None = None
    tools: list[dict[str, Any]] = []
    seen_tool_names: set[str] = set()
    duplicate_tool_names: list[str] = []

    try:
        # Stage 1 & 2: initialize handshake + notifications/initialized within overall deadline.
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
            _emit_stdout_noise_if_needed()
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

        # Stage 3: request tools/list (paginated) strictly sharing the same overall deadline.
        advertises_tools = "tools" in capabilities
        if advertises_tools:
            cursor: str | None = None
            seen_cursors: set[str] = set()
            req_id = 2
            for _ in range(eff_limits.max_pages):
                if time.perf_counter() >= deadline:
                    _cleanup_process(
                        proc, stdout_thread, stderr_thread, state, grace_seconds=0.0, force=True
                    )
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=(
                            f"Server '{server.name}' exceeded overall probe deadline "
                            f"({effective_timeout}s) during tools/list."
                        ),
                        error=f"Timed out after {effective_timeout:.1f}s during paginated tools/list.",
                        stderr_count=stderr_count,
                        t0=t0,
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )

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
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )

                outcome = _read_jsonrpc_response(
                    stdout_q, req_id, deadline, state, seen_response_ids
                )
                noisy_stdout += outcome.noisy_stdout
                malformed_json += outcome.malformed_json

                limit_fail = _check_limit_failure(proto_ver)
                if limit_fail is not None:
                    return limit_fail

                if outcome.duplicate_id is not None:
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.05)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=(
                            f"Server '{server.name}' emitted duplicate JSON-RPC response id "
                            f"{outcome.duplicate_id!r}."
                        ),
                        error=f"Duplicate JSON-RPC response id: {outcome.duplicate_id!r}",
                        stderr_count=stderr_count,
                        t0=t0,
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )

                if outcome.unexpected_id_seen:
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.05)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=(
                            f"Server '{server.name}' emitted unexpected JSON-RPC response id "
                            f"{outcome.unexpected_id!r} (expected {req_id!r})."
                        ),
                        error=(
                            f"Unexpected JSON-RPC response id: {outcome.unexpected_id!r} "
                            f"(expected {req_id!r})"
                        ),
                        stderr_count=stderr_count,
                        t0=t0,
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )

                if outcome.timed_out:
                    _cleanup_process(
                        proc, stdout_thread, stderr_thread, state, grace_seconds=0.0, force=True
                    )
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=(
                            f"Server '{server.name}' timed out waiting for tools/list "
                            f"({effective_timeout}s)."
                        ),
                        error=f"Timed out after {effective_timeout:.1f}s waiting for tools/list response.",
                        stderr_count=stderr_count,
                        t0=t0,
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )

                tools_resp = outcome.response
                if tools_resp is None:
                    _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    err_text = (
                        "Malformed or partial JSON-RPC tools/list response."
                        if outcome.malformed_json > 0
                        else "Missing tools/list response."
                    )
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' did not return a valid tools/list response.",
                        error=err_text,
                        stderr_count=stderr_count,
                        t0=t0,
                        sensitive_values=sensitive_values,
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
                        sensitive_values=sensitive_values,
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
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )

                page_tools = [t for t in tools_result["tools"] if isinstance(t, dict)]
                if len(tools) + len(page_tools) > eff_limits.max_tools:
                    _cleanup_process(
                        proc, stdout_thread, stderr_thread, state, grace_seconds=0.0, force=True
                    )
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    return _failure(
                        server,
                        findings,
                        message=f"Server '{server.name}' exceeded max_tools ({eff_limits.max_tools}).",
                        error=(
                            f"Resource limit exceeded (max_tools): "
                            f"{len(tools) + len(page_tools)} > {eff_limits.max_tools}"
                        ),
                        stderr_count=stderr_count,
                        t0=t0,
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )
                tools.extend(page_tools)
                for tool_obj in page_tools:
                    tname = tool_obj.get("name")
                    if isinstance(tname, str) and tname:
                        if tname in seen_tool_names and tname not in duplicate_tool_names:
                            duplicate_tool_names.append(tname)
                        seen_tool_names.add(tname)

                next_cursor = tools_result.get("nextCursor")
                if next_cursor is not None and not isinstance(next_cursor, str):
                    _cleanup_process(
                        proc, stdout_thread, stderr_thread, state, grace_seconds=0.1
                    )
                    _emit_stdout_noise_if_needed()
                    _, _, stderr_count = state.status()
                    cursor_type = type(next_cursor).__name__
                    return _failure(
                        server,
                        findings,
                        message=(
                            f"Server '{server.name}' returned a non-string tools/list "
                            f"nextCursor (got {cursor_type}; expected string or null)."
                        ),
                        error=(
                            "Malformed pagination cursor: "
                            f"expected string or null, got {cursor_type}."
                        ),
                        stderr_count=stderr_count,
                        t0=t0,
                        sensitive_values=sensitive_values,
                        protocol_version=proto_ver,
                    )
                if isinstance(next_cursor, str) and next_cursor:
                    if next_cursor in seen_cursors:
                        _cleanup_process(proc, stdout_thread, stderr_thread, state, grace_seconds=0.1)
                        _emit_stdout_noise_if_needed()
                        _, _, stderr_count = state.status()
                        return _failure(
                            server,
                            findings,
                            message=(
                                f"Server '{server.name}' returned duplicate tools/list cursor "
                                f"{next_cursor!r}."
                            ),
                            error=f"Duplicate pagination cursor: {next_cursor!r}",
                            stderr_count=stderr_count,
                            t0=t0,
                            sensitive_values=sensitive_values,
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
                    message=(
                        f"Server '{server.name}' exceeded max tools/list pagination depth "
                        f"({eff_limits.max_pages})."
                    ),
                    error="Exceeded maximum tools/list pagination pages.",
                    stderr_count=stderr_count,
                    t0=t0,
                    sensitive_values=sensitive_values,
                    protocol_version=proto_ver,
                )

        # Signal EOF and allow short clean shutdown so any buffered duplicate responses flush.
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
            _emit_stdout_noise_if_needed()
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
