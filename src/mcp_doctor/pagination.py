"""Paginated ``tools/list`` discovery and cursor validation for MCP stdio probes."""

from __future__ import annotations

import queue
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from mcp_doctor.diagnostics import ProbeProtocolError, _extract_rpc_error
from mcp_doctor.limits import ProbeLimits, _ProbeResourceState
from mcp_doctor.protocol import _build_tools_list_request
from mcp_doctor.transport import _read_jsonrpc_response, _send_message


@dataclass(slots=True)
class PaginationOutcome:
    """Result of draining paginated ``tools/list`` pages for a one-shot probe."""

    tools: list[dict[str, Any]]
    duplicate_tool_names: list[str]
    noisy_stdout: int
    malformed_json: int
    error: str | None = None
    message: str | None = None
    force_kill: bool = False
    grace_seconds: float = 0.1
    limit_tripped: bool = False


def collect_tools_paginated_session(
    request_fn: Callable[..., dict[str, Any]],
    limits: ProbeLimits,
    *,
    effective_timeout: float,
) -> list[dict[str, Any]]:
    """Fetch all ``tools/list`` pages on a persistent session with strict cursor checks."""
    deadline = time.perf_counter() + effective_timeout
    tools: list[dict[str, Any]] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    for _ in range(limits.max_pages):
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            raise ProbeProtocolError(f"Timed out after {effective_timeout:.1f}s during tools/list.")
        params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
        result = request_fn("tools/list", params, timeout_seconds=remaining)
        if not isinstance(result, dict):
            raise ProbeProtocolError(
                "Malformed tools/list result: expected object with 'tools' list."
            )
        raw_tools = result.get("tools")
        if not isinstance(raw_tools, list):
            raise ProbeProtocolError("Malformed tools/list result: expected 'tools' list.")
        page_tools = [t for t in raw_tools if isinstance(t, dict)]
        if len(tools) + len(page_tools) > limits.max_tools:
            raise ProbeProtocolError(
                f"Resource limit exceeded (max_tools): {len(tools) + len(page_tools)} > {limits.max_tools}"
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


def collect_tools_paginated_probe(
    proc: subprocess.Popen[bytes],
    stdout_q: queue.Queue[str | None],
    state: _ProbeResourceState,
    *,
    server_name: str,
    limits: ProbeLimits,
    deadline: float,
    effective_timeout: float,
    seen_response_ids: set[Any],
    start_req_id: int = 2,
) -> PaginationOutcome:
    """Drain paginated ``tools/list`` responses within a shared probe deadline."""
    tools: list[dict[str, Any]] = []
    seen_tool_names: set[str] = set()
    duplicate_tool_names: list[str] = []
    noisy_stdout = 0
    malformed_json = 0
    cursor: str | None = None
    seen_cursors: set[str] = set()
    req_id = start_req_id

    for _ in range(limits.max_pages):
        if time.perf_counter() >= deadline:
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=(
                    f"Server '{server_name}' exceeded overall probe deadline "
                    f"({effective_timeout}s) during tools/list."
                ),
                error=f"Timed out after {effective_timeout:.1f}s during paginated tools/list.",
                force_kill=True,
                grace_seconds=0.0,
            )

        if not _send_message(proc, _build_tools_list_request(req_id, cursor)):
            limit_name, limit_reason, _ = state.status()
            if limit_name is not None and limit_reason is not None:
                return PaginationOutcome(
                    tools=tools,
                    duplicate_tool_names=duplicate_tool_names,
                    noisy_stdout=noisy_stdout,
                    malformed_json=malformed_json,
                    limit_tripped=True,
                )
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=f"Server '{server_name}' closed stdin before tools/list request.",
                error="tools/list failed: stdin closed.",
                grace_seconds=0.05,
            )

        outcome = _read_jsonrpc_response(stdout_q, req_id, deadline, state, seen_response_ids)
        noisy_stdout += outcome.noisy_stdout
        malformed_json += outcome.malformed_json

        limit_name, limit_reason, _ = state.status()
        if limit_name is not None and limit_reason is not None:
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                limit_tripped=True,
            )

        if outcome.duplicate_id is not None:
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=(
                    f"Server '{server_name}' emitted duplicate JSON-RPC response id "
                    f"{outcome.duplicate_id!r}."
                ),
                error=f"Duplicate JSON-RPC response id: {outcome.duplicate_id!r}",
                grace_seconds=0.05,
            )

        if outcome.unexpected_id_seen:
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=(
                    f"Server '{server_name}' emitted unexpected JSON-RPC response id "
                    f"{outcome.unexpected_id!r} (expected {req_id!r})."
                ),
                error=(
                    f"Unexpected JSON-RPC response id: {outcome.unexpected_id!r} "
                    f"(expected {req_id!r})"
                ),
                grace_seconds=0.05,
            )

        if outcome.timed_out:
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=(
                    f"Server '{server_name}' timed out waiting for tools/list "
                    f"({effective_timeout}s)."
                ),
                error=f"Timed out after {effective_timeout:.1f}s waiting for tools/list response.",
                force_kill=True,
                grace_seconds=0.0,
            )

        tools_resp = outcome.response
        if tools_resp is None:
            err_text = (
                "Malformed or partial JSON-RPC tools/list response."
                if outcome.malformed_json > 0
                else "Missing tools/list response."
            )
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=f"Server '{server_name}' did not return a valid tools/list response.",
                error=err_text,
            )

        if "error" in tools_resp:
            err_detail = _extract_rpc_error(tools_resp, "JSON-RPC error")
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=f"Server '{server_name}' failed tools/list request ({err_detail}).",
                error=f"tools/list failed: {err_detail}",
            )

        tools_result = tools_resp.get("result")
        if not isinstance(tools_result, dict) or not isinstance(tools_result.get("tools"), list):
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=f"Server '{server_name}' returned malformed tools/list result.",
                error="Malformed tools/list result: expected object with 'tools' list.",
            )

        page_tools = [t for t in tools_result["tools"] if isinstance(t, dict)]
        if len(tools) + len(page_tools) > limits.max_tools:
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=f"Server '{server_name}' exceeded max_tools ({limits.max_tools}).",
                error=(
                    f"Resource limit exceeded (max_tools): "
                    f"{len(tools) + len(page_tools)} > {limits.max_tools}"
                ),
                force_kill=True,
                grace_seconds=0.0,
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
            cursor_type = type(next_cursor).__name__
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
                message=(
                    f"Server '{server_name}' returned a non-string tools/list "
                    f"nextCursor (got {cursor_type}; expected string or null)."
                ),
                error=(
                    "Malformed pagination cursor: "
                    f"expected string or null, got {cursor_type}."
                ),
            )
        if isinstance(next_cursor, str) and next_cursor:
            if next_cursor in seen_cursors:
                return PaginationOutcome(
                    tools=tools,
                    duplicate_tool_names=duplicate_tool_names,
                    noisy_stdout=noisy_stdout,
                    malformed_json=malformed_json,
                    message=(
                        f"Server '{server_name}' returned duplicate tools/list cursor "
                        f"{next_cursor!r}."
                    ),
                    error=f"Duplicate pagination cursor: {next_cursor!r}",
                )
            seen_cursors.add(next_cursor)
            cursor = next_cursor
            req_id += 1
        else:
            return PaginationOutcome(
                tools=tools,
                duplicate_tool_names=duplicate_tool_names,
                noisy_stdout=noisy_stdout,
                malformed_json=malformed_json,
            )

    return PaginationOutcome(
        tools=tools,
        duplicate_tool_names=duplicate_tool_names,
        noisy_stdout=noisy_stdout,
        malformed_json=malformed_json,
        message=(
            f"Server '{server_name}' exceeded max tools/list pagination depth "
            f"({limits.max_pages})."
        ),
        error="Exceeded maximum tools/list pagination pages.",
    )
