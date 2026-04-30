# Threat Model

## Assets

- Local source code
- Shell and package manager access
- Cloud credentials
- API keys and tokens
- Browser/session state exposed through tools
- MCP server configuration
- Agent audit trail

## Abuse Paths

### Prompt Injection to Tool Abuse

An attacker places instructions in content that the agent reads. The agent then uses an MCP tool with broader permissions than expected.

Controls:

- Scope filesystem servers to project directories.
- Require human approval for command execution.
- Keep secrets out of direct server env where possible.

### Shadow MCP Server Adoption

A new MCP server appears in local config without ownership, review, or version pinning.

Controls:

- Track server owner and justification.
- Pin packages by exact version.
- Review diffs to MCP configs in CI.

### Secret Exfiltration

An agent-facing tool receives secret-bearing environment variables and returns or logs them after a malicious prompt or tool response.

Controls:

- Route secrets through narrow brokers.
- Redact tool outputs.
- Require approval for secret-bearing tools.

### Supply Chain Swap

An unpinned `npx`, `uvx`, or `bunx` launch pulls a changed package version.

Controls:

- Pin exact versions.
- Prefer lockfiles or reviewed package managers.
- Alert when package refs are not pinned.

## Non-Goals

Agent Permission Graph does not run exploit payloads, execute tools, sandbox processes, or prove runtime behavior. It is a static permission and readiness map.

