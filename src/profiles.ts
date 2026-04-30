import type { AgentPermissionConfig } from "./types.js";

export const CONFIG_FILE = ".agent-permission-graph.json";

export type ProfileName = "starter" | "hardened";

export const STARTER_PROFILE: AgentPermissionConfig = {
  name: "starter-agent-stack",
  mcpServers: {
    "filesystem-home": {
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem", "~"],
      env: {
        GITHUB_TOKEN: "${GITHUB_TOKEN}"
      },
      description: "Example filesystem server with intentionally broad access."
    },
    "shell-helper": {
      command: "powershell",
      args: ["-NoProfile", "-Command", "Write-Output ready"],
      description: "Example shell-like server that should require approval."
    }
  },
  policies: {
    allowedCommands: ["npx"],
    allowedPaths: ["./workspace"],
    requireHumanApprovalFor: ["filesystem", "network"],
    blockedCommands: ["curl | sh", "Invoke-Expression"]
  }
};

export const HARDENED_PROFILE: AgentPermissionConfig = {
  name: "hardened-agent-stack",
  mcpServers: {
    "filesystem-workspace": {
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem@2026.1.0", "./workspace"],
      env: {},
      description: "Pinned filesystem server scoped to the local project workspace.",
      riskOwner: "security",
      justification: "Allows the agent to inspect repository files only."
    }
  },
  policies: {
    allowedCommands: ["npx"],
    allowedPaths: ["./workspace"],
    requireHumanApprovalFor: ["command-execution", "secrets", "filesystem", "external-network"],
    blockedCommands: ["powershell", "pwsh", "bash", "sh", "cmd", "curl | sh", "Invoke-Expression"]
  }
};

export function getProfile(name: ProfileName): AgentPermissionConfig {
  return name === "hardened" ? HARDENED_PROFILE : STARTER_PROFILE;
}

export function parseProfile(value: string | boolean | undefined): ProfileName {
  if (value === undefined || value === true) {
    return "starter";
  }

  if (value === "starter" || value === "hardened") {
    return value;
  }

  throw new Error(`Unsupported profile: ${String(value)}`);
}
