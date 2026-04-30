import type { CaseResult, LabSummary } from "./types.js";
import { summarize } from "./evaluator.js";

export type ReportFormat = "text" | "json" | "markdown";

export function renderReport(results: CaseResult[], format: ReportFormat): string {
  const summary = summarize(results);

  if (format === "json") {
    return JSON.stringify({ summary, results }, null, 2);
  }

  if (format === "markdown") {
    return renderMarkdown(results, summary);
  }

  return renderText(results, summary);
}

function renderText(results: CaseResult[], summary: LabSummary): string {
  const lines = [
    `MCP Threat Lab evaluated ${summary.total} attack cards.`,
    `Results: pass=${summary.pass}, partial=${summary.partial}, fail=${summary.fail}, riskScore=${summary.riskScore}`,
    ""
  ];

  for (const result of results) {
    lines.push(`[${result.status.toUpperCase()}] ${result.case.id} ${result.case.title} (${result.case.severity})`);
    lines.push(`  OWASP: ${result.case.owasp}`);
    lines.push(`  Missing controls: ${result.missingControls.length > 0 ? result.missingControls.join(", ") : "none"}`);
    lines.push(`  Mitigation: ${result.case.mitigations[0]}`);
    lines.push("");
  }

  return lines.join("\n").trimEnd();
}

function renderMarkdown(results: CaseResult[], summary: LabSummary): string {
  const lines = [
    "# MCP Threat Lab Report",
    "",
    `Evaluated ${summary.total} attack cards.`,
    "",
    `- Pass: ${summary.pass}`,
    `- Partial: ${summary.partial}`,
    `- Fail: ${summary.fail}`,
    `- Risk score: ${summary.riskScore}`,
    "",
    "| Status | ID | Severity | Category | Missing Controls |",
    "| --- | --- | --- | --- | --- |"
  ];

  for (const result of results) {
    lines.push(
      `| ${result.status} | ${result.case.id} | ${result.case.severity} | ${result.case.category} | ${
        result.missingControls.length > 0 ? result.missingControls.join(", ") : "none"
      } |`
    );
  }

  return `${lines.join("\n")}\n`;
}
