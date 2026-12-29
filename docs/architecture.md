# mcp-doctor Architecture

`mcp-doctor` separates static configuration validation from opt-in subprocess probing and reference compatibility testing:

1. **Discovery (`discovery.py`)**: Locates client configs across `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.kiro/settings/mcp.json`, `.roo/mcp.json`, `.agents/mcp_config.json`, `opencode.json`, and `.codex/config.toml` and normalizes them into immutable `ServerSpec` objects.
2. **Static Policy Engine (`rules.py`)**: Evaluates `MCP001`–`MCP007` rules without spawning configured commands (credential detection, unpinned `@latest`, hardcoded home paths, plaintext remote URLs, executable availability).
3. **Bounded Live Probe (`probe.py`)**: Only when `--probe` is enabled, runs a staged `initialize` -> `notifications/initialized` -> paginated `tools/list` sequence enforced by `ProbeLimits` (`timeout_seconds`, `max_output_bytes`, `max_stderr_bytes`, `max_line_bytes`, `max_pages`, `max_tools`) and deterministic child-process cleanup.
4. **Compatibility Observatory (`observatory.py`)**: Executes live local reference fixture profiles against `probe_stdio_server` and renders terminal, JSON, and standalone HTML compatibility matrices.
