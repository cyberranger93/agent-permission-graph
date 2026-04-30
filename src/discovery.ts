import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join, normalize, resolve } from "node:path";
import { CONFIG_FILE, getProfile, type ProfileName } from "./profiles.js";
import type {
  AgentInventory,
  AgentPermissionConfig,
  EnvFile,
  McpServer,
  McpServerConfig,
  PackageScript,
  ParsedPolicy,
  SourceFile
} from "./types.js";

export interface LoadInventoryOptions {
  root?: string;
  configPath?: string;
  includePackageScripts?: boolean;
}

export const CONFIG_CANDIDATES = [
  CONFIG_FILE,
  ".mcp.json",
  "mcp.json",
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".claude/mcp.json",
  "claude_desktop_config.json"
];

const ENV_CANDIDATES = [".env", ".env.local", ".env.example"];

export function loadInventory(options: LoadInventoryOptions = {}): AgentInventory {
  const root = resolve(options.root ?? process.cwd());
  const includePackageScripts = options.includePackageScripts !== false;
  const sources: SourceFile[] = [];
  const mcpServers: McpServer[] = [];
  const envFiles: EnvFile[] = [];
  let name = basename(root) || "local-agent-stack";
  let policy: ParsedPolicy = emptyPolicy();

  const configPaths = options.configPath ? [resolve(root, options.configPath)] : findConfigPaths(root);

  for (const configPath of configPaths) {
    const config = readJsonFile<AgentPermissionConfig>(configPath);
    const parsed = parseAgentConfig(config, configPath);
    name = typeof config.name === "string" && config.name.trim() ? config.name.trim() : name;
    policy = mergePolicy(policy, parsePolicy(config.policies));
    sources.push({ path: configPath, kind: "agent-config" });
    mcpServers.push(...parsed);
  }

  const packagePath = join(root, "package.json");
  const packageScripts = includePackageScripts && existsSync(packagePath) ? parsePackageScripts(packagePath) : [];
  if (packageScripts.length > 0) {
    sources.push({ path: packagePath, kind: "package-json" });
  }

  for (const envPath of ENV_CANDIDATES.map((candidate) => join(root, candidate))) {
    if (!existsSync(envPath)) {
      continue;
    }

    const envFile = parseEnvFile(envPath);
    envFiles.push(envFile);
    sources.push({ path: envPath, kind: "env-file" });
  }

  return {
    root,
    name,
    sources,
    mcpServers: dedupeServers(mcpServers),
    packageScripts,
    envFiles,
    policy
  };
}

export function writeProfileConfig(outputPath: string, profile: ProfileName, force = false): void {
  const target = resolve(outputPath);
  if (existsSync(target) && !force) {
    throw new Error(`${outputPath} already exists. Use --force to overwrite it.`);
  }

  writeFileSync(target, `${JSON.stringify(getProfile(profile), null, 2)}\n`);
}

export function findConfigPaths(root: string): string[] {
  return CONFIG_CANDIDATES.map((candidate) => join(root, candidate)).filter((candidate) => existsSync(candidate));
}

export function parseAgentConfig(config: AgentPermissionConfig, sourcePath: string): McpServer[] {
  const servers: McpServer[] = [];
  const mcpServers = config.mcpServers;
  const alternateServers = config.servers;

  if (isRecord(mcpServers)) {
    for (const [name, rawServer] of Object.entries(mcpServers)) {
      if (isRecord(rawServer)) {
        servers.push(parseServer(name, rawServer, sourcePath));
      }
    }
  }

  if (Array.isArray(alternateServers)) {
    for (const rawServer of alternateServers) {
      if (!isRecord(rawServer)) {
        continue;
      }

      const name = typeof rawServer.name === "string" ? rawServer.name : `server-${servers.length + 1}`;
      servers.push(parseServer(name, rawServer, sourcePath));
    }
  }

  if (isRecord(alternateServers)) {
    for (const [name, rawServer] of Object.entries(alternateServers)) {
      if (isRecord(rawServer)) {
        servers.push(parseServer(name, rawServer, sourcePath));
      }
    }
  }

  return servers;
}

export function parsePolicy(policy: unknown): ParsedPolicy {
  if (!isRecord(policy)) {
    return emptyPolicy();
  }

  return {
    allowedCommands: stringArray(policy.allowedCommands),
    allowedPaths: stringArray(policy.allowedPaths),
    requireHumanApprovalFor: stringArray(policy.requireHumanApprovalFor),
    blockedCommands: stringArray(policy.blockedCommands)
  };
}

function parseServer(name: string, rawServer: McpServerConfig, sourcePath: string): McpServer {
  const command = typeof rawServer.command === "string" ? rawServer.command.trim() : "";
  const args = stringArray(rawServer.args);
  const envKeys = isRecord(rawServer.env) ? Object.keys(rawServer.env).sort() : [];

  return {
    id: stableId(`server:${sourcePath}:${name}`),
    name,
    command,
    args,
    envKeys,
    sourcePath,
    description: stringValue(rawServer.description),
    riskOwner: stringValue(rawServer.riskOwner),
    justification: stringValue(rawServer.justification)
  };
}

function parsePackageScripts(packagePath: string): PackageScript[] {
  const packageJson = readJsonFile<Record<string, unknown>>(packagePath);
  const scripts = isRecord(packageJson.scripts) ? packageJson.scripts : {};
  const interesting = /(agent|mcp|claude|codex|cursor|openai|ai|server|dev|tool)/i;

  return Object.entries(scripts)
    .filter(([, value]) => typeof value === "string")
    .filter(([name, value]) => interesting.test(name) || interesting.test(String(value)))
    .map(([name, value]) => ({
      name,
      command: String(value),
      sourcePath: packagePath
    }));
}

function parseEnvFile(envPath: string): EnvFile {
  const keys = readFileSync(envPath, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.match(/^([A-Za-z_][A-Za-z0-9_]*)=/)?.[1])
    .filter((key): key is string => Boolean(key))
    .sort();

  return { path: envPath, keys };
}

function readJsonFile<T>(path: string): T {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as T;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Could not read JSON from ${path}: ${message}`);
  }
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value.filter((entry): entry is string => typeof entry === "string").map((entry) => entry.trim()).filter(Boolean);
}

function stringValue(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function emptyPolicy(): ParsedPolicy {
  return {
    allowedCommands: [],
    allowedPaths: [],
    requireHumanApprovalFor: [],
    blockedCommands: []
  };
}

function mergePolicy(left: ParsedPolicy, right: ParsedPolicy): ParsedPolicy {
  return {
    allowedCommands: unique([...left.allowedCommands, ...right.allowedCommands]),
    allowedPaths: unique([...left.allowedPaths, ...right.allowedPaths]),
    requireHumanApprovalFor: unique([...left.requireHumanApprovalFor, ...right.requireHumanApprovalFor]),
    blockedCommands: unique([...left.blockedCommands, ...right.blockedCommands])
  };
}

function dedupeServers(servers: McpServer[]): McpServer[] {
  const seen = new Set<string>();
  const deduped: McpServer[] = [];

  for (const server of servers) {
    const key = `${normalize(server.sourcePath)}:${server.name}`;
    if (seen.has(key)) {
      continue;
    }

    seen.add(key);
    deduped.push(server);
  }

  return deduped;
}

function unique(values: string[]): string[] {
  return [...new Set(values)].sort();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stableId(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 120);
}

