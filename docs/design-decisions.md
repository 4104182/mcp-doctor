# Design Decisions (ADRs)

## ADR-001: Separate Static Auditing from Opt-In Live Probing

- **Problem:** Running untrusted repository MCP configurations automatically exposes developers and PR CI runners to arbitrary command execution.
- **Decision:** Keep `mcp-doctor check` / `scan` strictly static and read-only; require an explicit `--probe` flag to launch stdio servers.
- **Trade-offs:** Static checks cannot catch broken runtime JSON-RPC handshakes on their own, so teams pair static checks on untrusted PRs with sandboxed `--probe` checks in trusted CI.

## ADR-002: Enforce Binary Line-Bounded Reading via `ProbeLimits`

- **Problem:** `subprocess.Popen(..., text=True)` with `for line in stream:` and an unbounded `queue.Queue()` buffers arbitrarily large lines or floods in memory until the deadline expires.
- **Decision:** Read raw bytes using `stream.readline(limits.max_line_bytes + 1)`, bound stdout queue capacity, accumulate `stdout_bytes` and `stderr_bytes`, cap pages (`max_pages`) and tools (`max_tools`), and terminate + reap child processes immediately on breach.
- **Alternatives Considered:** Relying on timeout alone (fails when a server dumps tens of megabytes in milliseconds).
