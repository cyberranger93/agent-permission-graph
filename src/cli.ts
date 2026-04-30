#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { loadInventory, writeProfileConfig } from "./discovery.js";
import { buildPermissionGraph } from "./graph.js";
import { CONFIG_FILE, parseProfile } from "./profiles.js";
import { RULES, shouldFail } from "./rules.js";
import { renderReport, type ReportFormat } from "./reporter.js";
import { parseSeverity } from "./severity.js";

export const VERSION = "0.1.0";

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

export async function main(argv = process.argv.slice(2)): Promise<void> {
  const parsed = parseArgs(argv);

  if (parsed.flags.version || parsed.command === "version") {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  if (parsed.flags.help || parsed.command === "help" || parsed.command === "") {
    process.stdout.write(`${helpText()}\n`);
    return;
  }

  if (parsed.command === "init") {
    const output = String(parsed.flags.output ?? CONFIG_FILE);
    const profile = parseProfile(parsed.flags.profile);
    writeProfileConfig(output, profile, parsed.flags.force === true);
    process.stdout.write(`Wrote ${output} using ${profile} profile.\n`);
    return;
  }

  if (parsed.command === "rules") {
    for (const rule of RULES) {
      process.stdout.write(`${rule.id}\t${rule.severity}\t${rule.category}\t${rule.title}\n`);
    }
    return;
  }

  if (parsed.command === "scan") {
    const exitCode = runScan(parsed);
    process.exitCode = exitCode;
    return;
  }

  throw new Error(`Unknown command: ${parsed.command}`);
}

export function parseArgs(argv: string[]): ParsedArgs {
  const [first = "", ...remaining] = argv;
  const command = first.startsWith("--") ? "" : first;
  const rest = first.startsWith("--") ? argv : remaining;
  const flags: ParsedArgs["flags"] = {};
  const positionals: string[] = [];

  for (let index = 0; index < rest.length; index += 1) {
    const token = rest[index] ?? "";

    if (!token.startsWith("--")) {
      positionals.push(token);
      continue;
    }

    const [rawKey, inlineValue] = token.slice(2).split("=", 2);
    const key = rawKey.trim();

    if (inlineValue !== undefined) {
      flags[key] = inlineValue;
      continue;
    }

    const next = rest[index + 1];
    if (next && !next.startsWith("--")) {
      flags[key] = next;
      index += 1;
    } else {
      flags[key] = true;
    }
  }

  return { command, positionals, flags };
}

function runScan(parsed: ParsedArgs): number {
  const root = String(parsed.flags.root ?? process.cwd());
  const configPath = typeof parsed.flags.config === "string" ? parsed.flags.config : undefined;
  const format = parseFormat(parsed.flags.format);
  const failOn = parseSeverity(parsed.flags["fail-on"], "critical");
  const inventory = loadInventory({
    root,
    configPath,
    includePackageScripts: parsed.flags["no-package-scripts"] !== true
  });
  const graph = buildPermissionGraph(inventory);
  const report = renderReport(graph, format);

  if (parsed.flags.output) {
    writeFileSync(String(parsed.flags.output), `${report}\n`);
  } else {
    process.stdout.write(`${report}\n`);
  }

  return shouldFail(graph.findings, failOn) ? 1 : 0;
}

function parseFormat(value: string | boolean | undefined): ReportFormat {
  if (
    value === "json" ||
    value === "markdown" ||
    value === "text" ||
    value === "mermaid" ||
    value === "sarif" ||
    value === undefined ||
    value === true
  ) {
    return value === true || value === undefined ? "text" : value;
  }

  throw new Error(`Unsupported format: ${String(value)}`);
}

function helpText(): string {
  return `agent-permission-graph ${VERSION}

Map, score, and explain what local AI agents and MCP servers are allowed to touch.

Usage:
  agent-permission-graph init [--profile starter|hardened] [--output .agent-permission-graph.json] [--force]
  agent-permission-graph rules
  agent-permission-graph scan [--root .] [--config path] [--format text|json|markdown|mermaid|sarif]
                              [--output report.md] [--fail-on low|medium|high|critical]
                              [--no-package-scripts]

Examples:
  agent-permission-graph init --profile starter
  agent-permission-graph scan --format markdown --output permissions.md
  agent-permission-graph scan --format sarif --output apg.sarif --fail-on high
  apg scan --config examples/hardened-mcp.json --format mermaid`;
}

const entrypoint = process.argv[1] ? resolve(process.argv[1]) : "";
if (entrypoint === fileURLToPath(import.meta.url)) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`agent-permission-graph: ${message}\n`);
    process.exitCode = 1;
  });
}

