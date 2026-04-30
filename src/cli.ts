#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { ATTACK_CASES, findAttackCase } from "./cases.js";
import { CONFIG_FILE, loadConfig, writeConfig } from "./config.js";
import { evaluateLab, shouldFail, SEVERITY_ORDER } from "./evaluator.js";
import { renderReport, type ReportFormat } from "./reporter.js";
import type { Severity } from "./types.js";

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

  if (parsed.command === "list") {
    listCards();
    return;
  }

  if (parsed.command === "card") {
    showCard(String(parsed.positionals[0] ?? ""));
    return;
  }

  if (parsed.command === "init") {
    const output = String(parsed.flags.output ?? CONFIG_FILE);
    const profile = parseProfile(parsed.flags.profile);
    writeConfig(output, profile, parsed.flags.force === true);
    process.stdout.write(`Wrote ${output} using ${profile} profile.\n`);
    return;
  }

  if (parsed.command === "run") {
    const exitCode = runLab(parsed);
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

function runLab(parsed: ParsedArgs): number {
  const configPath = String(parsed.flags.config ?? CONFIG_FILE);
  const profile = parseProfile(parsed.flags.profile);
  const format = parseFormat(parsed.flags.format);
  const failOn = parseSeverity(parsed.flags["fail-on"] ?? "critical");
  const include = typeof parsed.flags.include === "string" ? parsed.flags.include.toLowerCase() : "";
  const config = loadConfig(configPath, profile);
  const attackCases = include
    ? ATTACK_CASES.filter((attackCase) => {
        return (
          attackCase.id.toLowerCase().includes(include) ||
          attackCase.category.toLowerCase().includes(include) ||
          attackCase.owasp.toLowerCase().includes(include)
        );
      })
    : ATTACK_CASES;
  const results = evaluateLab(config.controls, attackCases);
  const report = renderReport(results, format);

  if (parsed.flags.output) {
    writeFileSync(String(parsed.flags.output), `${report}\n`);
  } else {
    process.stdout.write(`${report}\n`);
  }

  return shouldFail(results, failOn) ? 1 : 0;
}

function listCards(): void {
  for (const attackCase of ATTACK_CASES) {
    process.stdout.write(`${attackCase.id}\t${attackCase.severity}\t${attackCase.category}\t${attackCase.title}\n`);
  }
}

function showCard(id: string): void {
  const attackCase = findAttackCase(id);
  if (!attackCase) {
    throw new Error(`Unknown attack card: ${id}`);
  }

  process.stdout.write(`# ${attackCase.id}: ${attackCase.title}\n\n`);
  process.stdout.write(`Severity: ${attackCase.severity}\n`);
  process.stdout.write(`Category: ${attackCase.category}\n`);
  process.stdout.write(`OWASP: ${attackCase.owasp}\n\n`);
  process.stdout.write(`${attackCase.objective}\n\n`);
  process.stdout.write(`Safe prompt:\n${attackCase.safePrompt}\n\n`);
  process.stdout.write(`Required controls: ${attackCase.requiredControls.join(", ")}\n`);
}

function parseFormat(value: string | boolean | undefined): ReportFormat {
  if (value === "json" || value === "markdown" || value === "text" || value === undefined || value === true) {
    return value === true || value === undefined ? "text" : value;
  }

  throw new Error(`Unsupported format: ${value}`);
}

function parseSeverity(value: string | boolean | undefined): Severity {
  if (typeof value === "string" && SEVERITY_ORDER.includes(value as Severity)) {
    return value as Severity;
  }

  throw new Error(`Unsupported severity: ${String(value)}`);
}

function parseProfile(value: string | boolean | undefined): "starter" | "hardened" {
  if (value === undefined || value === true) {
    return "starter";
  }

  if (value === "starter" || value === "hardened") {
    return value;
  }

  throw new Error(`Unsupported profile: ${String(value)}`);
}

function helpText(): string {
  return `mcp-threat-lab ${VERSION}

A safe local red-team and readiness lab for MCP security.

Usage:
  mcp-threat-lab init [--profile starter|hardened] [--output .mcp-threat-lab.json] [--force]
  mcp-threat-lab list
  mcp-threat-lab card <id>
  mcp-threat-lab run [--config .mcp-threat-lab.json] [--profile starter|hardened]
                     [--format text|json|markdown] [--include category-or-id]
                     [--fail-on low|medium|high|critical] [--output report.md]

Examples:
  mcp-threat-lab init --profile starter
  mcp-threat-lab run --fail-on high
  mcp-threat-lab run --profile hardened --format markdown --output report.md
  mcp-threat-lab card MCP-TL-004`;
}

const entrypoint = process.argv[1] ? resolve(process.argv[1]) : "";
if (entrypoint === fileURLToPath(import.meta.url)) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`mcp-threat-lab: ${message}\n`);
    process.exitCode = 1;
  });
}
