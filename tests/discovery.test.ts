import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadInventory, parseAgentConfig } from "../src/discovery.js";

describe("discovery", () => {
  it("parses object-shaped mcpServers", () => {
    const servers = parseAgentConfig(
      {
        mcpServers: {
          filesystem: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"],
            env: {
              GITHUB_TOKEN: "redacted"
            },
            riskOwner: "security",
            justification: "test"
          }
        }
      },
      "mcp.json"
    );

    expect(servers).toHaveLength(1);
    expect(servers[0]?.name).toBe("filesystem");
    expect(servers[0]?.envKeys).toEqual(["GITHUB_TOKEN"]);
  });

  it("discovers local configs, env keys, and package scripts", () => {
    const root = mkdtempSync(join(tmpdir(), "apg-"));
    writeFileSync(
      join(root, ".agent-permission-graph.json"),
      JSON.stringify({
        name: "test-stack",
        mcpServers: {
          fs: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"]
          }
        }
      })
    );
    writeFileSync(join(root, ".env.example"), "OPENAI_API_KEY=\nSAFE_FLAG=true\n");
    writeFileSync(join(root, "package.json"), JSON.stringify({ scripts: { "agent:dev": "node agent.js" } }));

    const inventory = loadInventory({ root });

    expect(inventory.name).toBe("test-stack");
    expect(inventory.mcpServers).toHaveLength(1);
    expect(inventory.envFiles[0]?.keys).toContain("OPENAI_API_KEY");
    expect(inventory.packageScripts[0]?.name).toBe("agent:dev");
  });
});

