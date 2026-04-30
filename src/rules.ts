import type { AgentInventory, Finding, McpServer, PackageScript, RiskRule, Severity } from "./types.js";

export const RULES: RiskRule[] = [
  {
    id: "APG001",
    title: "Secret-bearing environment variable reaches an agent tool",
    severity: "high",
    category: "secrets",
    description: "Flags MCP servers that receive token, key, password, or secret environment variables."
  },
  {
    id: "APG002",
    title: "Shell-capable command is exposed to an agent",
    severity: "critical",
    category: "command-execution",
    description: "Flags bash, sh, cmd, PowerShell, Python, Node, and similar command execution surfaces."
  },
  {
    id: "APG003",
    title: "Broad filesystem scope is exposed",
    severity: "critical",
    category: "least-privilege",
    description: "Flags home, drive-root, filesystem-root, parent-directory, and unbounded filesystem scopes."
  },
  {
    id: "APG004",
    title: "Network-installed MCP package is not version pinned",
    severity: "medium",
    category: "supply-chain",
    description: "Flags npx, uvx, pipx, and bunx server launches where the package reference is not pinned."
  },
  {
    id: "APG005",
    title: "Dangerous package script can alter the runtime environment",
    severity: "high",
    category: "automation",
    description: "Flags scripts that download-and-execute code, delete recursively, or launch shell interpreters."
  },
  {
    id: "APG006",
    title: "Sensitive capability lacks explicit human approval policy",
    severity: "high",
    category: "governance",
    description: "Flags sensitive secret, filesystem, command, and network capabilities without approval policy coverage."
  },
  {
    id: "APG007",
    title: "MCP server lacks owner or justification metadata",
    severity: "low",
    category: "inventory",
    description: "Flags servers that have no risk owner or operational justification."
  }
];

const SECRET_PATTERN = /(api[_-]?key|token|secret|password|passwd|credential|private[_-]?key|session|cookie)/i;
const SHELL_COMMANDS = new Set(["bash", "sh", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"]);
const RUNTIME_COMMANDS = new Set(["python", "python3", "node", "deno", "bun", "ruby", "perl", "osascript"]);
const NETWORK_INSTALL_COMMANDS = new Set(["npx", "bunx", "uvx", "pipx"]);
const DOWNLOAD_EXEC_PATTERN = /(curl|wget|iwr|invoke-webrequest).*(\||;|&&).*(sh|bash|iex|invoke-expression|powershell|pwsh|cmd)/i;
const RECURSIVE_DELETE_PATTERN = /\b(rm\s+-rf|rd\s+\/s|rmdir\s+\/s|del\s+\/s|remove-item\b.*-recurse)\b/i;

export function evaluateInventory(inventory: AgentInventory): Finding[] {
  const findings: Finding[] = [];
  let sequence = 1;

  const addFinding = (input: Omit<Finding, "id">): void => {
    findings.push({
      id: `F${String(sequence).padStart(3, "0")}`,
      ...input
    });
    sequence += 1;
  };

  for (const server of inventory.mcpServers) {
    evaluateServer(inventory, server, addFinding);
  }

  for (const script of inventory.packageScripts) {
    evaluatePackageScript(script, addFinding);
  }

  return findings;
}

export function shouldFail(findings: Finding[], threshold: Severity): boolean {
  return findings.some((finding) => severityRank(finding.severity) >= severityRank(threshold));
}

export function findRule(ruleId: string): RiskRule | undefined {
  return RULES.find((rule) => rule.id === ruleId);
}

function evaluateServer(
  inventory: AgentInventory,
  server: McpServer,
  addFinding: (input: Omit<Finding, "id">) => void
): void {
  const command = normalizeCommand(server.command);
  const pathArgs = extractPathArgs(server.args);
  const secretKeys = server.envKeys.filter((key) => SECRET_PATTERN.test(key));
  const hasCommandExecution = SHELL_COMMANDS.has(command) || RUNTIME_COMMANDS.has(command);
  const broadScopes = pathArgs.filter((arg) => isBroadScope(arg));
  const outOfPolicyScopes = pathArgs.filter((arg) => !isPathAllowed(arg, inventory.policy.allowedPaths));
  const packageRef = NETWORK_INSTALL_COMMANDS.has(command) ? extractPackageRef(server.args) : "";

  if (secretKeys.length > 0) {
    addFinding({
      ruleId: "APG001",
      title: "Secret-bearing environment variable reaches an agent tool",
      severity: "high",
      category: "secrets",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} receives ${secretKeys.join(", ")}`,
      recommendation: "Move secrets behind a broker, redact tool results, and require explicit approval before secret-bearing tools run."
    });
  }

  if (hasCommandExecution) {
    addFinding({
      ruleId: "APG002",
      title: "Shell-capable command is exposed to an agent",
      severity: SHELL_COMMANDS.has(command) ? "critical" : "high",
      category: "command-execution",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} launches ${server.command} ${server.args.join(" ")}`.trim(),
      recommendation: "Replace shell-like tools with narrow typed tools, command allowlists, and human approval for destructive operations."
    });
  }

  for (const scope of broadScopes) {
    addFinding({
      ruleId: "APG003",
      title: "Broad filesystem scope is exposed",
      severity: isCriticalScope(scope) ? "critical" : "high",
      category: "least-privilege",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} grants filesystem scope ${scope}`,
      recommendation: "Scope filesystem MCP servers to a dedicated project directory and keep credential directories out of reach."
    });
  }

  for (const scope of outOfPolicyScopes) {
    if (broadScopes.includes(scope)) {
      continue;
    }

    addFinding({
      ruleId: "APG003",
      title: "Filesystem scope is outside the allowed path policy",
      severity: "medium",
      category: "least-privilege",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} grants ${scope}, which is not covered by policies.allowedPaths`,
      recommendation: "Add an allowed path policy or narrow the server argument to an approved workspace."
    });
  }

  if (packageRef && !isPinnedPackage(packageRef)) {
    addFinding({
      ruleId: "APG004",
      title: "Network-installed MCP package is not version pinned",
      severity: "medium",
      category: "supply-chain",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} launches ${command} ${packageRef}`,
      recommendation: "Pin MCP server packages by exact version and review updates before adoption."
    });
  }

  if (secretKeys.length > 0 && !requiresApproval(inventory, "secrets")) {
    addFinding({
      ruleId: "APG006",
      title: "Secret-bearing capability lacks explicit human approval policy",
      severity: "high",
      category: "governance",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} receives secrets, but policies.requireHumanApprovalFor does not include secrets`,
      recommendation: "Add secrets to policies.requireHumanApprovalFor or remove secret-bearing environment variables from the MCP server."
    });
  }

  if (hasCommandExecution && !requiresApproval(inventory, "command-execution")) {
    addFinding({
      ruleId: "APG006",
      title: "Command execution lacks explicit human approval policy",
      severity: "high",
      category: "governance",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} can execute ${server.command}, but approval policy does not cover command-execution`,
      recommendation: "Require explicit human approval for command-execution or remove shell-capable tools from the agent stack."
    });
  }

  if (pathArgs.length > 0 && !requiresApproval(inventory, "filesystem")) {
    addFinding({
      ruleId: "APG006",
      title: "Filesystem access lacks explicit human approval policy",
      severity: "medium",
      category: "governance",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} has filesystem-like arguments but approval policy does not cover filesystem`,
      recommendation: "Add filesystem to policies.requireHumanApprovalFor for broad or sensitive file access."
    });
  }

  if (!server.riskOwner || !server.justification) {
    addFinding({
      ruleId: "APG007",
      title: "MCP server lacks owner or justification metadata",
      severity: "low",
      category: "inventory",
      nodeId: server.id,
      sourcePath: server.sourcePath,
      evidence: `${server.name} is missing ${missingMetadata(server).join(" and ")}`,
      recommendation: "Add riskOwner and justification fields so reviewers know why the server is trusted."
    });
  }
}

function evaluatePackageScript(script: PackageScript, addFinding: (input: Omit<Finding, "id">) => void): void {
  const command = script.command;
  const launchesShell = /\b(bash|sh|cmd|powershell|pwsh)\b/i.test(command);

  if (DOWNLOAD_EXEC_PATTERN.test(command)) {
    addFinding({
      ruleId: "APG005",
      title: "Package script downloads and executes code",
      severity: "critical",
      category: "automation",
      nodeId: scriptNodeId(script),
      sourcePath: script.sourcePath,
      evidence: `${script.name}: ${command}`,
      recommendation: "Split download and execution, pin artifacts, and require review before agent-run scripts execute."
    });
  }

  if (RECURSIVE_DELETE_PATTERN.test(command)) {
    addFinding({
      ruleId: "APG005",
      title: "Package script can recursively delete files",
      severity: "high",
      category: "automation",
      nodeId: scriptNodeId(script),
      sourcePath: script.sourcePath,
      evidence: `${script.name}: ${command}`,
      recommendation: "Keep destructive scripts out of agent workflows or gate them behind explicit human approval."
    });
  }

  if (launchesShell) {
    addFinding({
      ruleId: "APG005",
      title: "Package script launches a shell interpreter",
      severity: "medium",
      category: "automation",
      nodeId: scriptNodeId(script),
      sourcePath: script.sourcePath,
      evidence: `${script.name}: ${command}`,
      recommendation: "Prefer direct commands with narrow arguments over shell interpreter wrappers."
    });
  }
}

export function scriptNodeId(script: PackageScript): string {
  return `script:${script.name}`;
}

export function extractPathArgs(args: string[]): string[] {
  return args.filter((arg) => looksLikePath(arg));
}

export function isSecretKey(key: string): boolean {
  return SECRET_PATTERN.test(key);
}

function normalizeCommand(command: string): string {
  const trimmed = command.trim().toLowerCase().replace(/\\/g, "/");
  return trimmed.split("/").at(-1) ?? trimmed;
}

function extractPackageRef(args: string[]): string {
  for (const arg of args) {
    if (!arg || arg.startsWith("-") || looksLikePath(arg)) {
      continue;
    }

    return arg;
  }

  return "";
}

function isPinnedPackage(packageRef: string): boolean {
  if (packageRef.startsWith("@")) {
    const secondAt = packageRef.indexOf("@", 1);
    return secondAt > -1;
  }

  return packageRef.includes("@");
}

function looksLikePath(value: string): boolean {
  if (/^https?:\/\//i.test(value)) {
    return false;
  }

  return (
    value === "~" ||
    value === "." ||
    value === ".." ||
    value.startsWith("~/") ||
    value.startsWith("./") ||
    value.startsWith("../") ||
    value.startsWith("/") ||
    /^[A-Za-z]:[\\/]/.test(value) ||
    value.includes("\\")
  );
}

function isBroadScope(value: string): boolean {
  const normalized = value.replace(/\\/g, "/").toLowerCase();
  return (
    normalized === "~" ||
    normalized === "." ||
    normalized === ".." ||
    normalized === "/" ||
    /^[a-z]:\/?$/.test(normalized) ||
    normalized === "%userprofile%" ||
    normalized === "$home" ||
    normalized.endsWith("/.ssh") ||
    normalized.endsWith("/.aws") ||
    normalized.endsWith("/.azure") ||
    normalized.endsWith("/.config") ||
    normalized.includes("../")
  );
}

function isCriticalScope(value: string): boolean {
  const normalized = value.replace(/\\/g, "/").toLowerCase();
  return normalized === "~" || normalized === "/" || /^[a-z]:\/?$/.test(normalized) || normalized === "$home";
}

function isPathAllowed(value: string, allowedPaths: string[]): boolean {
  if (allowedPaths.length === 0 || !looksLikePath(value)) {
    return true;
  }

  const normalized = normalizePathish(value);
  return allowedPaths.some((allowedPath) => {
    const allowed = normalizePathish(allowedPath);
    return normalized === allowed || normalized.startsWith(`${allowed}/`);
  });
}

function normalizePathish(value: string): string {
  return value.replace(/\\/g, "/").replace(/\/+$/g, "").toLowerCase();
}

function requiresApproval(inventory: AgentInventory, capability: string): boolean {
  return inventory.policy.requireHumanApprovalFor.some((entry) => entry.toLowerCase() === capability.toLowerCase());
}

function missingMetadata(server: McpServer): string[] {
  const missing: string[] = [];
  if (!server.riskOwner) {
    missing.push("riskOwner");
  }
  if (!server.justification) {
    missing.push("justification");
  }
  return missing;
}

function severityRank(severity: Severity): number {
  const ranks: Record<Severity, number> = {
    low: 0,
    medium: 1,
    high: 2,
    critical: 3
  };
  return ranks[severity];
}

