# Launch Playbook

## Positioning

Agent Permission Graph maps the blast radius of local AI agents before they are trusted with files, shells, APIs, and credentials.

Use this message:

> I built a local permission graph for AI agents and MCP servers. It shows which tools an agent can call, which files it can touch, which env keys it receives, and which unsafe chains need review before the agent runs.

## Demo Flow

1. Run the risky example:

```bash
agent-permission-graph scan --config examples/risky-mcp.json --format markdown --output risky-report.md
```

2. Show the Mermaid graph inside the Markdown report.
3. Run the hardened example:

```bash
agent-permission-graph scan --config examples/hardened-mcp.json --fail-on low
```

4. Explain how this fits with MCP Guardian and MCP Threat Lab:

- MCP Guardian protects and audits MCP usage.
- MCP Threat Lab tests whether controls stop known attack patterns.
- Agent Permission Graph shows what the agent is allowed to reach before runtime.

## GitHub Topics

Use:

- `agent-security`
- `ai-security`
- `mcp`
- `model-context-protocol`
- `permission-graph`
- `prompt-injection`
- `developer-tools`
- `sarif`
- `github-actions`

