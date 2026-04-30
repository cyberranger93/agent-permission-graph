# Agent Permission Graph

[![CI](https://github.com/cyberranger93/agent-permission-graph/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberranger93/agent-permission-graph/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20.11-339933.svg)](package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Map, score, and explain what local AI agents and MCP servers are allowed to touch.**

Agent Permission Graph turns agent/MCP configuration into a security graph: servers, commands, filesystem scopes, secret-like environment keys, package scripts, policies, and findings. It is built for developers and security teams who need to understand an agent's blast radius before it runs.

It is the visibility layer for the local AI security stack:

- [MCP Guardian](https://github.com/cyberranger93/mcp-guardian): scanner, firewall, audit layer, and CI guardrail.
- [MCP Threat Lab](https://github.com/cyberranger93/mcp-threat-lab): safe attack cards and readiness reports.
- Agent Permission Graph: permission topology, risk graph, Mermaid diagrams, and SARIF.

## Why This Exists

AI agents are moving from chat boxes into developer machines. They can read repositories, call tools, run package scripts, reach local MCP servers, and inherit environment variables. The hard question is no longer "does the agent work?" It is:

- What can this agent reach?
- Which server gives it that capability?
- Which env keys or filesystem scopes are exposed?
- Which paths create command execution or supply-chain risk?
- What should fail CI before the config reaches a teammate?

Agent Permission Graph answers those questions without executing the tools.

## Install

```bash
npm install -g @cyberranger/agent-permission-graph
```

Or run from source:

```bash
npm install
npm run build
node dist/cli.js --help
```

## Quick Start

```bash
# Create a starter config
agent-permission-graph init --profile starter

# Scan the current project
agent-permission-graph scan

# Generate a Markdown report with a Mermaid graph
agent-permission-graph scan --format markdown --output permissions.md

# Emit SARIF for code scanning pipelines
agent-permission-graph scan --format sarif --output apg.sarif --fail-on high
```

Short alias:

```bash
apg scan --config examples/risky-mcp.json --format markdown --output risky-report.md
```

## Supported Inputs

The scanner looks for common local agent/MCP files:

- `.agent-permission-graph.json`
- `.mcp.json`
- `mcp.json`
- `.cursor/mcp.json`
- `.vscode/mcp.json`
- `.claude/mcp.json`
- `claude_desktop_config.json`
- `package.json` scripts related to agents, MCP, dev servers, or tooling
- `.env`, `.env.local`, `.env.example` key names only

It supports object-shaped MCP configs:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"],
      "env": {}
    }
  }
}
```

And optional local policy hints:

```json
{
  "policies": {
    "allowedCommands": ["npx"],
    "allowedPaths": ["./workspace"],
    "requireHumanApprovalFor": ["filesystem", "command-execution", "secrets"],
    "blockedCommands": ["powershell", "bash", "curl | sh"]
  }
}
```

## Rules

| Rule | Severity | Category | What it catches |
| --- | --- | --- | --- |
| APG001 | high | secrets | Secret-like env keys injected into agent tools |
| APG002 | critical | command-execution | Shell/runtime execution exposed to an agent |
| APG003 | critical | least-privilege | Home, root, parent, or out-of-policy filesystem scopes |
| APG004 | medium | supply-chain | Unpinned network-installed MCP packages |
| APG005 | high | automation | Dangerous package scripts |
| APG006 | high | governance | Sensitive capabilities without approval policy coverage |
| APG007 | low | inventory | Missing owner or justification metadata |

## Commands

```bash
agent-permission-graph init [--profile starter|hardened] [--output .agent-permission-graph.json] [--force]
agent-permission-graph rules
agent-permission-graph scan [--root .] [--config path] [--format text|json|markdown|mermaid|sarif]
                            [--output report.md] [--fail-on low|medium|high|critical]
                            [--no-package-scripts]
```

## Example

```bash
agent-permission-graph scan --config examples/risky-mcp.json --format text
```

Example findings:

```text
[HIGH] APG001 Secret-bearing environment variable reaches an agent tool
  Evidence: filesystem-home receives GITHUB_TOKEN, OPENAI_API_KEY

[CRITICAL] APG002 Shell-capable command is exposed to an agent
  Evidence: shell-helper launches powershell -NoProfile -Command Write-Output ready
```

Generate a graph:

```bash
agent-permission-graph scan --config examples/risky-mcp.json --format mermaid
```

## Development

```bash
npm install
npm run build
npm test
npm run check
```

## Safety

Agent Permission Graph is static by design. It does not execute MCP servers, package scripts, shell commands, or network calls. Secret values are not printed; only secret-like key names are reported.

