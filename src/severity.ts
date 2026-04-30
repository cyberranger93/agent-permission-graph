import type { Severity } from "./types.js";

export const SEVERITY_ORDER: Severity[] = ["low", "medium", "high", "critical"];

export const SEVERITY_SCORE: Record<Severity, number> = {
  low: 1,
  medium: 3,
  high: 7,
  critical: 12
};

export function severityAtLeast(actual: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER.indexOf(actual) >= SEVERITY_ORDER.indexOf(threshold);
}

export function highestSeverity(values: Severity[]): Severity | "none" {
  let highest: Severity | "none" = "none";

  for (const value of values) {
    if (highest === "none" || severityAtLeast(value, highest)) {
      highest = value;
    }
  }

  return highest;
}

export function parseSeverity(value: string | boolean | undefined, fallback: Severity): Severity {
  if (value === undefined || value === true) {
    return fallback;
  }

  if (SEVERITY_ORDER.includes(value as Severity)) {
    return value as Severity;
  }

  throw new Error(`Unsupported severity: ${String(value)}`);
}

