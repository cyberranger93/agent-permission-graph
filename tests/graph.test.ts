import { describe, expect, it } from "vitest";
import { loadInventory } from "../src/discovery.js";
import { buildPermissionGraph } from "../src/graph.js";

describe("graph", () => {
  it("builds a clean graph for the hardened example", () => {
    const inventory = loadInventory({
      root: process.cwd(),
      configPath: "examples/hardened-mcp.json",
      includePackageScripts: false
    });
    const graph = buildPermissionGraph(inventory);

    expect(graph.summary.servers).toBe(1);
    expect(graph.summary.findings).toBe(0);
    expect(graph.nodes.some((node) => node.type === "server")).toBe(true);
  });

  it("finds critical and high risk in the risky example", () => {
    const inventory = loadInventory({
      root: process.cwd(),
      configPath: "examples/risky-mcp.json",
      includePackageScripts: false
    });
    const graph = buildPermissionGraph(inventory);

    expect(graph.summary.bySeverity.critical).toBeGreaterThan(0);
    expect(graph.summary.bySeverity.high).toBeGreaterThan(0);
    expect(graph.findings.map((finding) => finding.ruleId)).toContain("APG001");
    expect(graph.findings.map((finding) => finding.ruleId)).toContain("APG002");
  });
});

