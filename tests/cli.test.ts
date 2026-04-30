import { describe, expect, it } from "vitest";
import { parseArgs, VERSION } from "../src/cli.js";

describe("cli", () => {
  it("exports the package version", () => {
    expect(VERSION).toBe("0.1.0");
  });

  it("parses command flags and positionals", () => {
    const parsed = parseArgs(["scan", "--format", "json", "--config=example.json", "extra"]);

    expect(parsed.command).toBe("scan");
    expect(parsed.flags.format).toBe("json");
    expect(parsed.flags.config).toBe("example.json");
    expect(parsed.positionals).toEqual(["extra"]);
  });

  it("supports top-level flags without a command", () => {
    const parsed = parseArgs(["--version"]);

    expect(parsed.command).toBe("");
    expect(parsed.flags.version).toBe(true);
  });
});

