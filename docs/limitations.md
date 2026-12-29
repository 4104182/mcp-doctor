# Limitations

- **Transport coverage:** Live `--probe` currently verifies local `stdio` servers launched via `command`; remote HTTP/SSE MCP endpoints undergo static URL/credential checks (`MCP003`, `MCP006`) without live remote probing.
- **Token estimation:** Tool prompt overhead (`estimate_tokens`) uses a deterministic character heuristic (`ceil(len / 4)`) so `mcp-doctor` maintains zero runtime dependencies; treat numbers as comparative budgets rather than exact provider tokenizer billing.
- **Observatory profiles:** The built-in Observatory runs versioned local reference stdio server profiles rather than external third-party SaaS endpoints.
