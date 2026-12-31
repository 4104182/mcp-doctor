# Changelog

All notable changes to `mcp-doctor` are documented in this file.

## [Unreleased]

## [0.4.0] - 2026-12-31

### Changed
- **Modular probe architecture**: split `probe.py` into single-responsibility modules while preserving the full public API: `limits.py` (deadlines, env policy, byte budgets), `diagnostics.py` (error classification and redaction), `process.py` (child lifecycle and orphan tree cleanup), `transport.py` (stdio queues and JSON-RPC framing), `protocol.py` (handshake and message builders), `pagination.py` (shared paginated `tools/list` cursor checks), and `probe.py` (public orchestration facade).
- **Benchmark terminal-outcome accounting (`benchmarks/run_probe_benchmark.py`)**: every attempted warm request receives exactly one terminal outcome (`successful_requests`, `timeouts`, `process_crashes`, `protocol_errors`, or `incorrect_tool_counts`) with `success_rate` and `latency_ms` (`p50`, `p95`, `p99`), without conflating tool-count mismatches with process crashes or aborting report generation.

### Added
- Unit tests verifying modular boundaries and benchmark outcome accounting (`tests/test_benchmark_and_modules.py`).

### Fixed
- Reject non-string, non-null `tools/list` `nextCursor` values in both persistent sessions and one-shot probes (#5, @drex11137-bot).
- Reject unexpected JSON-RPC response IDs and flag duplicate tool names across paginated results (carried forward from `main` since `v0.3.0`).

## [0.3.0] - 2026-12-29

### Added
- `ProbeLimits` dataclass enforcing `max_output_bytes`, `max_stderr_bytes`, `max_line_bytes`, `max_pages`, and `max_tools` via binary line-bounded reading in `probe_stdio_server` and CLI `--max-*` options.
- `mcp-doctor observatory` (MCP Compatibility Observatory) running 9 local reference protocol/failure profiles with JSON, table, and standalone HTML dashboard export (`docs/observatory.html`), plus offline `mcp-doctor demo`.
- Reproducible probe latency, memory, and orphan-PID benchmark (`benchmarks/run_probe_benchmark.py` -> `0` orphan subprocesses).
- Scheduled weekly and release/tag-gated macOS runs in `.github/workflows/macos-check.yml`, plus architecture/ADR/failure-mode/limitations docs under `docs/`.

### Security
- Default `mask_secret()` output now returns `"[REDACTED]"` instead of partial prefixes/suffixes (opt-in `mode="partial"` retained cleanly).

## [0.2.0] - 2026-12-22

### Added
- Staged MCP stdio lifecycle in `probe_stdio_server`: awaits and validates `initialize` response and negotiated `protocolVersion` before sending `notifications/initialized` and `tools/list`.
- Cursor-based `tools/list` pagination (`nextCursor`) with duplicate-cursor and max-page guards, plus `protocol_version` on `ProbeResult`.
- Recorded stdio handshake round-trip `latency_ms` in `ProbeResult` and JSON probe reports.
- Expanded CI test matrix (`ubuntu-latest`, `windows-latest`, Python `3.10`–`3.13`) on `actions/checkout@v7` and `actions/setup-python@v7`, plus manual `macos-check.yml` workflow.
- Comprehensive probe lifecycle, protocol-version, pagination, child-process cleanup, and static-audit safety tests (`19` unit tests).
- Added MCP compatibility matrix, safe untrusted-config execution guidance, sample JSON report docs, `SECURITY.md`, and `.github/PULL_REQUEST_TEMPLATE.md`.

### Fixed
- Failed or missing `tools/list` responses on tool-advertising servers now explicitly fail the probe (`ok=False` + `MCP008` error) instead of reporting `0` tools as passing.
- Child processes launched by `--probe` are deterministically terminated and reaped on timeout or handshake failure.

## [0.1.0] - 2026-12-17

### Added
- Zero-dependency MCP server config auditor (`MCP001`–`MCP008`), secret masking, client discovery, opt-in stdio `--probe`, token budgeting, pre-commit hook, and composite GitHub Action.
