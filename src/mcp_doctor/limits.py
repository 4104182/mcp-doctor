"""Timeout, environment isolation policy, and resource-budget tracking for MCP probes."""

from __future__ import annotations

import math
import os
import queue
import re
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal

from mcp_doctor.models import ServerSpec

EnvPolicy = Literal["isolated", "inherit"]

_STDOUT_QUEUE_MAXSIZE = 256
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


def _effective_timeout(timeout_seconds: float) -> float:
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
    ):
        raise ValueError(f"timeout_seconds must be a finite number, got {timeout_seconds!r}")
    return max(0.05, float(timeout_seconds))


def _deadline_from(timeout_seconds: float) -> tuple[float, float, float]:
    """Return ``(effective_timeout, start_monotonic, deadline_monotonic)``."""
    eff = _effective_timeout(timeout_seconds)
    t0 = time.perf_counter()
    return eff, t0, t0 + eff


def _build_probe_env(server: ServerSpec, limits: ProbeLimits) -> tuple[dict[str, str], list[str]]:
    """Construct child environment safely under isolated/inherit policy."""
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
