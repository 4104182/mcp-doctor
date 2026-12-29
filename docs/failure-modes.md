# Failure Modes & Diagnostics

| Failure Mode | Code / Surface | Expected Behavior |
|---|---|---|
| Stdout log noise before JSON-RPC | `MCP008` error | Probe marks `ok=False` even if `initialize` succeeds. |
| `initialize` JSON-RPC error or bad `protocolVersion` | `MCP008` error | Stops handshake immediately; never sends `notifications/initialized` or `tools/list`. |
| Missing or errored `tools/list` on tool server | `MCP008` error | Explicitly fails probe (`ok=False`) rather than returning `0` tools as passing. |
| Repeated pagination cursor | `MCP008` error | Terminates loop immediately on repeated `nextCursor` and closes child. |
| Stdout/stderr flood or oversized single line | `MCP008` error | Trips `ProbeLimits` (`max_output_bytes`, `max_stderr_bytes`, `max_line_bytes`), kills child, and returns diagnostic. |
| Process hangs after handshake or probe timeout | `MCP008` error | Sends terminate -> kill escalation and joins reader threads (`0` orphan PIDs). |
