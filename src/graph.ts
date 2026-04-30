import { evaluateInventory, extractPathArgs, isSecretKey, scriptNodeId } from "./rules.js";
import { highestSeverity, SEVERITY_SCORE } from "./severity.js";
import type {
  AgentInventory,
  Finding,
  GraphSummary,
  PermissionEdge,
  PermissionGraph,
  PermissionNode,
  Severity
} from "./types.js";

export function buildPermissionGraph(inventory: AgentInventory): PermissionGraph {
  const nodes = new Map<string, PermissionNode>();
  const edges: PermissionEdge[] = [];
  const findings = evaluateInventory(inventory);
  const agentId = "agent:local";

  addNode(nodes, {
    id: agentId,
    type: "agent",
    label: inventory.name,
    metadata: {
      root: inventory.root
    }
  });

  if (hasPolicy(inventory)) {
    addNode(nodes, {
      id: "policy:local",
      type: "policy",
      label: "local policy",
      metadata: { ...inventory.policy }
    });
    edges.push({ from: agentId, to: "policy:local", label: "constrained by" });
  }

  for (const server of inventory.mcpServers) {
    addNode(nodes, {
      id: server.id,
      type: "server",
      label: server.name,
      metadata: {
        sourcePath: server.sourcePath,
        description: server.description,
        riskOwner: server.riskOwner,
        justification: server.justification
      }
    });
    edges.push({ from: agentId, to: server.id, label: "uses" });

    if (server.command) {
      const commandId = `command:${server.command.toLowerCase()}`;
      addNode(nodes, {
        id: commandId,
        type: "command",
        label: server.command,
        metadata: {
          args: server.args
        }
      });
      edges.push({ from: server.id, to: commandId, label: "executes" });
    }

    for (const scope of extractPathArgs(server.args)) {
      const scopeId = stableNodeId(`scope:${scope}`);
      addNode(nodes, {
        id: scopeId,
        type: "scope",
        label: scope
      });
      edges.push({ from: server.id, to: scopeId, label: "can access" });
    }

    for (const envKey of server.envKeys) {
      const secretId = stableNodeId(`secret:${envKey}`);
      addNode(nodes, {
        id: secretId,
        type: "secret",
        label: isSecretKey(envKey) ? `${envKey} (secret-like)` : envKey
      });
      edges.push({ from: server.id, to: secretId, label: "receives env", severity: isSecretKey(envKey) ? "high" : undefined });
    }
  }

  for (const script of inventory.packageScripts) {
    const scriptId = scriptNodeId(script);
    addNode(nodes, {
      id: scriptId,
      type: "script",
      label: `npm run ${script.name}`,
      metadata: {
        command: script.command,
        sourcePath: script.sourcePath
      }
    });
    edges.push({ from: agentId, to: scriptId, label: "can invoke" });
  }

  for (const finding of findings) {
    const findingId = `finding:${finding.id}`;
    addNode(nodes, {
      id: findingId,
      type: "finding",
      label: `${finding.severity}: ${finding.title}`,
      metadata: { ...finding }
    });

    if (nodes.has(finding.nodeId)) {
      edges.push({ from: finding.nodeId, to: findingId, label: "triggers", severity: finding.severity });
    } else {
      edges.push({ from: agentId, to: findingId, label: "triggers", severity: finding.severity });
    }
  }

  return {
    inventory,
    nodes: [...nodes.values()],
    edges,
    findings,
    summary: summarizeGraph(inventory, [...nodes.values()], findings)
  };
}

export function summarizeGraph(inventory: AgentInventory, nodes: PermissionNode[], findings: Finding[]): GraphSummary {
  const bySeverity: Record<Severity, number> = {
    low: 0,
    medium: 0,
    high: 0,
    critical: 0
  };
  let riskScore = 0;

  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    riskScore += SEVERITY_SCORE[finding.severity];
  }

  return {
    servers: inventory.mcpServers.length,
    sources: inventory.sources.length,
    secrets: nodes.filter((node) => node.type === "secret").length,
    scopes: nodes.filter((node) => node.type === "scope").length,
    findings: findings.length,
    riskScore,
    highestSeverity: highestSeverity(findings.map((finding) => finding.severity)),
    bySeverity
  };
}

function addNode(nodes: Map<string, PermissionNode>, node: PermissionNode): void {
  if (!nodes.has(node.id)) {
    nodes.set(node.id, node);
  }
}

function hasPolicy(inventory: AgentInventory): boolean {
  return (
    inventory.policy.allowedCommands.length > 0 ||
    inventory.policy.allowedPaths.length > 0 ||
    inventory.policy.requireHumanApprovalFor.length > 0 ||
    inventory.policy.blockedCommands.length > 0
  );
}

function stableNodeId(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9:._-]+/g, "-").replace(/-+$/g, "");
}
