"""Error classification, credential redaction, and diagnostic reporting for MCP probes."""

from __future__ import annotations

import re
import time
from typing import Any

from mcp_doctor.limits import _ENV_PLACEHOLDER_RE
from mcp_doctor.models import Finding, ProbeResult, ServerSpec
from mcp_doctor.rules import _SECRET_RULES, _SENSITIVE_KEY_PARTS

_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([^\s\"',;]+)")
_BEARER_PREFIX_RE = re.compile(r"(?i)^bearer\s+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b((?:password|passwd|secret|token|api_key|apikey|authorization)\s*[=:]\s*)([^\s\"',;&]+)"
)


class ProbeProtocolError(RuntimeError):
    """Raised when a persistent MCP stdio session encounters a protocol or limit failure."""


def _collect_sensitive_values(server: ServerSpec, env: dict[str, str]) -> tuple[str, ...]:
    """Collect literal secret values from server env/headers and probe env so diagnostics can redact them."""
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
    for header, val in server.headers.items():
        if not val:
            continue
        cleaned = _BEARER_PREFIX_RE.sub("", val.strip()).strip()
        if len(cleaned) < 4 or _ENV_PLACEHOLDER_RE.fullmatch(cleaned):
            continue
        upper = header.upper()
        if header.lower() in ("authorization", "x-api-key") or any(
            part in upper for part in _SENSITIVE_KEY_PARTS
        ):
            candidates.add(val)
            candidates.add(cleaned)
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


def _emit_stdout_noise_finding(
    server: ServerSpec,
    findings: list[Finding],
    noisy_stdout: int,
    malformed_json: int,
) -> None:
    if noisy_stdout <= 0:
        return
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
