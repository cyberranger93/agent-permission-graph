import { RULES } from "./rules.js";
import type { Finding, PermissionGraph, PermissionNode, Severity } from "./types.js";

export type ReportFormat = "text" | "json" | "markdown" | "mermaid" | "sarif";

export function renderReport(graph: PermissionGraph, format: ReportFormat): string {
  if (format === "json") {
    return JSON.stringify(graph, null, 2);
  }

  if (format === "markdown") {
    return renderMarkdown(graph);
  }

  if (format === "mermaid") {
    return renderMermaid(graph);
  }

  if (format === "sarif") {
    return renderSarif(graph);
  }

  return renderText(graph);
}

function renderText(graph: PermissionGraph): string {
  const lines = [
    `Agent Permission Graph scanned ${graph.summary.sources} source files.`,
    `Inventory: servers=${graph.summary.servers}, scopes=${graph.summary.scopes}, secrets=${graph.summary.secrets}`,
    `Findings: total=${graph.summary.findings}, critical=${graph.summary.bySeverity.critical}, high=${graph.summary.bySeverity.high}, medium=${graph.summary.bySeverity.medium}, low=${graph.summary.bySeverity.low}, riskScore=${graph.summary.riskScore}`,
    ""
  ];

  if (graph.findings.length === 0) {
    lines.push("No findings.");
    return lines.join("\n");
  }

  for (const finding of graph.findings) {
    lines.push(`[${finding.severity.toUpperCase()}] ${finding.ruleId} ${finding.title}`);
    lines.push(`  Evidence: ${finding.evidence}`);
    lines.push(`  Fix: ${finding.recommendation}`);
    lines.push("");
  }

  return lines.join("\n").trimEnd();
}

function renderMarkdown(graph: PermissionGraph): string {
  const lines = [
    "# Agent Permission Graph Report",
    "",
    `Scanned root: \`${graph.inventory.root}\``,
    "",
    "## Summary",
    "",
    `- Sources: ${graph.summary.sources}`,
    `- MCP servers: ${graph.summary.servers}`,
    `- Permission scopes: ${graph.summary.scopes}`,
    `- Secret-like env keys: ${graph.summary.secrets}`,
    `- Findings: ${graph.summary.findings}`,
    `- Highest severity: ${graph.summary.highestSeverity}`,
    `- Risk score: ${graph.summary.riskScore}`,
    "",
    "## Findings",
    "",
    "| Severity | Rule | Category | Evidence | Recommendation |",
    "| --- | --- | --- | --- | --- |"
  ];

  if (graph.findings.length === 0) {
    lines.push("| none | none | none | No findings. | No action required. |");
  }

  for (const finding of graph.findings) {
    lines.push(
      `| ${finding.severity} | ${finding.ruleId} | ${finding.category} | ${escapeMarkdown(finding.evidence)} | ${escapeMarkdown(
        finding.recommendation
      )} |`
    );
  }

  lines.push("", "## Permission Graph", "", "```mermaid", renderMermaid(graph), "```", "");
  return lines.join("\n");
}

function renderMermaid(graph: PermissionGraph): string {
  const idMap = new Map<string, string>();
  const lines = ["flowchart LR"];

  graph.nodes.forEach((node, index) => {
    const mermaidId = `n${index + 1}`;
    idMap.set(node.id, mermaidId);
    lines.push(`  ${mermaidId}["${escapeMermaid(labelForNode(node))}"]:::${classForNode(node)}`);
  });

  for (const edge of graph.edges) {
    const from = idMap.get(edge.from);
    const to = idMap.get(edge.to);
    if (!from || !to) {
      continue;
    }

    lines.push(`  ${from} -->|"${escapeMermaid(edge.label)}"| ${to}`);
  }

  lines.push(
    "  classDef agent fill:#e0f2fe,stroke:#0369a1,color:#0f172a",
    "  classDef server fill:#fef3c7,stroke:#b45309,color:#0f172a",
    "  classDef command fill:#fee2e2,stroke:#b91c1c,color:#0f172a",
    "  classDef scope fill:#dcfce7,stroke:#15803d,color:#0f172a",
    "  classDef secret fill:#ffe4e6,stroke:#be123c,color:#0f172a",
    "  classDef script fill:#ede9fe,stroke:#6d28d9,color:#0f172a",
    "  classDef policy fill:#f1f5f9,stroke:#475569,color:#0f172a",
    "  classDef finding fill:#fecaca,stroke:#991b1b,color:#0f172a"
  );

  return lines.join("\n");
}

function renderSarif(graph: PermissionGraph): string {
  const sarif = {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "agent-permission-graph",
            informationUri: "https://github.com/cyberranger93/agent-permission-graph",
            rules: RULES.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              defaultConfiguration: {
                level: sarifLevel(rule.severity)
              },
              properties: {
                category: rule.category,
                severity: rule.severity
              }
            }))
          }
        },
        results: graph.findings.map((finding) => findingToSarif(finding))
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}

function findingToSarif(finding: Finding): Record<string, unknown> {
  return {
    ruleId: finding.ruleId,
    level: sarifLevel(finding.severity),
    message: {
      text: `${finding.title}: ${finding.evidence}`
    },
    locations: finding.sourcePath
      ? [
          {
            physicalLocation: {
              artifactLocation: {
                uri: finding.sourcePath
              }
            }
          }
        ]
      : [],
    properties: {
      severity: finding.severity,
      category: finding.category,
      recommendation: finding.recommendation
    }
  };
}

function sarifLevel(severity: Severity): "note" | "warning" | "error" {
  if (severity === "critical" || severity === "high") {
    return "error";
  }

  if (severity === "medium") {
    return "warning";
  }

  return "note";
}

function labelForNode(node: PermissionNode): string {
  return `${node.type}: ${node.label}`;
}

function classForNode(node: PermissionNode): string {
  return node.type;
}

function escapeMarkdown(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function escapeMermaid(value: string): string {
  return value.replace(/"/g, "'").replace(/\r?\n/g, " ");
}

