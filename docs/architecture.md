# Architecture

Agent Permission Graph is a local static analyzer for AI agent capability surfaces.

It does not execute MCP servers, package scripts, shell commands, or network requests. It reads configuration files, creates an inventory, builds a graph, and applies deterministic risk rules.

## Pipeline

1. Discovery reads MCP-style config files, package scripts, and environment file keys.
2. Inventory normalizes servers, commands, args, env key names, package scripts, and local policy hints.
3. Risk rules flag unsafe permission patterns.
4. Graph building links the local agent to servers, commands, filesystem scopes, secret-like env keys, scripts, policies, and findings.
5. Reporters emit text, JSON, Markdown, Mermaid, or SARIF.

## Config Shapes

The scanner supports object-shaped MCP configs:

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

It also supports array-shaped `servers` entries for projects that keep agent tooling in a generic inventory file.

## Policy Hints

Policy hints are optional. They make the graph more useful by documenting what the local agent should be allowed to touch:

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

## Safety Model

The scanner is intentionally static. It only reads file contents from the selected project root or an explicitly provided config path. Secret values are not printed; only secret-like key names are reported.

