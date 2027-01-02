"""MCP JSON-RPC message builders, handshake validation, and token estimation."""

from __future__ import annotations

import json
import queue
import subprocess
import time
from typing import Any

from mcp_doctor._version import __version__
from mcp_doctor.diagnostics import _extract_rpc_error
from mcp_doctor.limits import _ProbeResourceState
from mcp_doctor.transport import _read_jsonrpc_response, _send_message

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
)
_CLIENT_PROTOCOL_VERSION = "2024-11-05"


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
    serialized = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return max(1, (len(serialized) + 3) // 4) if payload else 0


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
    """Run ``initialize`` -> ``notifications/initialized`` handshake within ``deadline``."""
    if time.perf_counter() >= deadline:
        return None, {}, 0, 0, f"Timed out after {effective_timeout:.1f}s before MCP initialize."

    if not _send_message(proc, _build_initialize_request(1)):
        limit_name, limit_reason, _ = state.status()
        if limit_name is not None and limit_reason is not None:
            return None, {}, 0, 0, f"Resource limit exceeded ({limit_name}): {limit_reason}"
        return None, {}, 0, 0, "Initialize failed: stdin closed before request could be written."

    outcome = _read_jsonrpc_response(stdout_q, 1, deadline, state, seen_response_ids)
    noisy_stdout = outcome.noisy_stdout
    malformed_json = outcome.malformed_json

    limit_name, limit_reason, _ = state.status()
    if limit_name is not None and limit_reason is not None:
        return (
            None,
            {},
            noisy_stdout,
            malformed_json,
            f"Resource limit exceeded ({limit_name}): {limit_reason}",
        )

    if outcome.duplicate_id is not None:
        return (
            None,
            {},
            noisy_stdout,
            malformed_json,
            f"Duplicate JSON-RPC response id: {outcome.duplicate_id!r}",
        )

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
            return (
                None,
                {},
                noisy_stdout,
                malformed_json,
                "Initialize failed: partial or malformed JSON-RPC response from server.",
            )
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
            return (
                proto_ver,
                {},
                noisy_stdout,
                malformed_json,
                f"Resource limit exceeded ({limit_name}): {limit_reason}",
            )
        return (
            proto_ver,
            {},
            noisy_stdout,
            malformed_json,
            "Server closed stdin before notifications/initialized.",
        )

    _ = server_name
    return proto_ver, capabilities, noisy_stdout, malformed_json, None
