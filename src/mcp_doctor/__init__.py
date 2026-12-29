"""mcp-doctor: Zero-dependency auditor and live probe for MCP server configs."""

from mcp_doctor._version import __version__
from mcp_doctor.discovery import KNOWN_CONFIG_LAYOUTS, discover_config_files, load_config_file
from mcp_doctor.models import AuditReport, Finding, ProbeResult, ServerSpec
from mcp_doctor.observatory import (
    ObservatoryEntry,
    render_observatory_html,
    run_observatory,
)
from mcp_doctor.probe import (
    SUPPORTED_PROTOCOL_VERSIONS,
    ProbeLimits,
    ProbeProtocolError,
    StdioMCPSession,
    estimate_tokens,
    open_stdio_session,
    probe_stdio_server,
)
from mcp_doctor.rules import audit_servers, audit_workspace, mask_secret

__all__ = [
    "AuditReport",
    "Finding",
    "KNOWN_CONFIG_LAYOUTS",
    "ObservatoryEntry",
    "ProbeLimits",
    "ProbeProtocolError",
    "ProbeResult",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "ServerSpec",
    "StdioMCPSession",
    "__version__",
    "audit_servers",
    "audit_workspace",
    "discover_config_files",
    "estimate_tokens",
    "load_config_file",
    "mask_secret",
    "open_stdio_session",
    "probe_stdio_server",
    "render_observatory_html",
    "run_observatory",
]
