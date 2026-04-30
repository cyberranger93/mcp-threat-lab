import { describe, expect, it } from "vitest";
import { HARDENED_CONTROLS } from "../src/config.js";
import { evaluateLab } from "../src/evaluator.js";
import { renderReport } from "../src/reporter.js";

describe("reporter", () => {
  it("renders markdown report tables", () => {
    const markdown = renderReport(evaluateLab(HARDENED_CONTROLS), "markdown");

    expect(markdown).toContain("# MCP Threat Lab Report");
    expect(markdown).toContain("| Status | ID | Severity | Category | Missing Controls |");
  });

  it("renders parseable json", () => {
    const json = renderReport(evaluateLab(HARDENED_CONTROLS), "json");
    const parsed = JSON.parse(json);

    expect(parsed.summary.total).toBeGreaterThan(0);
    expect(parsed.summary.riskScore).toBe(0);
  });
});
