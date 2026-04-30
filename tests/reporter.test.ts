import { describe, expect, it } from "vitest";
import { loadInventory } from "../src/discovery.js";
import { buildPermissionGraph } from "../src/graph.js";
import { renderReport } from "../src/reporter.js";

describe("reporter", () => {
  const graph = buildPermissionGraph(
    loadInventory({
      root: process.cwd(),
      configPath: "examples/risky-mcp.json",
      includePackageScripts: false
    })
  );

  it("renders markdown with a mermaid graph", () => {
    const markdown = renderReport(graph, "markdown");

    expect(markdown).toContain("# Agent Permission Graph Report");
    expect(markdown).toContain("```mermaid");
    expect(markdown).toContain("| Severity | Rule | Category | Evidence | Recommendation |");
  });

  it("renders parseable SARIF", () => {
    const sarif = JSON.parse(renderReport(graph, "sarif"));

    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
  });

  it("renders mermaid output directly", () => {
    const mermaid = renderReport(graph, "mermaid");

    expect(mermaid).toContain("flowchart LR");
    expect(mermaid).toContain("classDef finding");
  });
});

