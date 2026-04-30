export type Severity = "low" | "medium" | "high" | "critical";

export type GraphNodeType =
  | "agent"
  | "server"
  | "command"
  | "scope"
  | "secret"
  | "script"
  | "policy"
  | "finding";

export interface McpServerConfig {
  command?: unknown;
  args?: unknown;
  env?: unknown;
  description?: unknown;
  riskOwner?: unknown;
  justification?: unknown;
  [key: string]: unknown;
}

export interface PolicyConfig {
  allowedCommands?: unknown;
  allowedPaths?: unknown;
  requireHumanApprovalFor?: unknown;
  blockedCommands?: unknown;
  [key: string]: unknown;
}

export interface AgentPermissionConfig {
  name?: unknown;
  mcpServers?: unknown;
  servers?: unknown;
  policies?: PolicyConfig;
  [key: string]: unknown;
}

export interface SourceFile {
  path: string;
  kind: "agent-config" | "package-json" | "env-file";
}

export interface McpServer {
  id: string;
  name: string;
  command: string;
  args: string[];
  envKeys: string[];
  sourcePath: string;
  description?: string;
  riskOwner?: string;
  justification?: string;
}

export interface PackageScript {
  name: string;
  command: string;
  sourcePath: string;
}

export interface EnvFile {
  path: string;
  keys: string[];
}

export interface ParsedPolicy {
  allowedCommands: string[];
  allowedPaths: string[];
  requireHumanApprovalFor: string[];
  blockedCommands: string[];
}

export interface AgentInventory {
  root: string;
  name: string;
  sources: SourceFile[];
  mcpServers: McpServer[];
  packageScripts: PackageScript[];
  envFiles: EnvFile[];
  policy: ParsedPolicy;
}

export interface PermissionNode {
  id: string;
  type: GraphNodeType;
  label: string;
  metadata?: Record<string, unknown>;
}

export interface PermissionEdge {
  from: string;
  to: string;
  label: string;
  severity?: Severity;
}

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  category: string;
  nodeId: string;
  sourcePath?: string;
  evidence: string;
  recommendation: string;
}

export interface RiskRule {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
}

export interface GraphSummary {
  servers: number;
  sources: number;
  secrets: number;
  scopes: number;
  findings: number;
  riskScore: number;
  highestSeverity: Severity | "none";
  bySeverity: Record<Severity, number>;
}

export interface PermissionGraph {
  inventory: AgentInventory;
  nodes: PermissionNode[];
  edges: PermissionEdge[];
  findings: Finding[];
  summary: GraphSummary;
}

