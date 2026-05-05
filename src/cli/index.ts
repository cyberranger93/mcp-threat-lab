#!/usr/bin/env node
import { readFileSync } from 'fs';
import { resolve } from 'path';
import { Command } from 'commander';
import chalk from 'chalk';
import ora from 'ora';
import { runChecks, loadConfig } from '../checker/index.js';
import {
  allAttacks,
  filterAttacks,
  getAttackById,
  sortBySeverity,
} from '../attacks/index.js';
import type { AttackCategory, CheckResult, Severity } from '../types.js';

const program = new Command();

// ── Severity colouring ──────────────────────────────────────────────────────

function colourSeverity(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return chalk.bgRed.white.bold(` ${severity.toUpperCase()} `);
    case 'high':
      return chalk.red.bold(severity.toUpperCase());
    case 'medium':
      return chalk.yellow.bold(severity.toUpperCase());
    case 'low':
      return chalk.blue(severity.toUpperCase());
  }
}

function colourPass(passed: boolean): string {
  return passed ? chalk.green('PASS') : chalk.red('FAIL');
}

// ── ASCII table helpers ──────────────────────────────────────────────────────

function padEnd(str: string, len: number): string {
  const stripped = str.replace(/\x1b\[[0-9;]*m/g, '');
  const pad = Math.max(0, len - stripped.length);
  return str + ' '.repeat(pad);
}

function printCheckTable(results: CheckResult[]): void {
  const colWidths = { id: 8, status: 6, severity: 10, name: 50 };
  const divider =
    '+' +
    '-'.repeat(colWidths.id + 2) +
    '+' +
    '-'.repeat(colWidths.status + 2) +
    '+' +
    '-'.repeat(colWidths.severity + 2) +
    '+' +
    '-'.repeat(colWidths.name + 2) +
    '+';

  console.log(divider);
  console.log(
    `| ${padEnd(chalk.bold('ID'), colWidths.id)} | ${padEnd(chalk.bold('STATUS'), colWidths.status)} | ${padEnd(chalk.bold('SEVERITY'), colWidths.severity)} | ${padEnd(chalk.bold('CHECK'), colWidths.name)} |`,
  );
  console.log(divider);

  for (const r of results) {
    const id = padEnd(r.id, colWidths.id);
    const status = padEnd(colourPass(r.passed), colWidths.status);
    const sev = padEnd(colourSeverity(r.severity), colWidths.severity);
    const name = padEnd(r.name.slice(0, colWidths.name), colWidths.name);
    console.log(`| ${id} | ${status} | ${sev} | ${name} |`);

    if (!r.passed) {
      const msg = padEnd(
        chalk.dim('  ' + r.message.slice(0, colWidths.name + colWidths.severity + colWidths.status + 8)),
        colWidths.id + colWidths.status + colWidths.severity + colWidths.name + 8,
      );
      console.log(`| ${msg} |`);
    }
  }

  console.log(divider);
}

// ── CLI root ─────────────────────────────────────────────────────────────────

program
  .name('mcp-threat-lab')
  .description(
    'Red-team attack lab for MCP (Model Context Protocol) server security',
  )
  .version('0.1.0');

// ── check <config.json> ──────────────────────────────────────────────────────

program
  .command('check <config>')
  .description(
    'Run security readiness checks against an MCP server configuration file',
  )
  .option('--json', 'Output results as JSON', false)
  .action((configPath: string, opts: { json: boolean }) => {
    const spinner = ora('Loading MCP server configuration…').start();

    let raw: unknown;
    try {
      const content = readFileSync(resolve(configPath), 'utf-8');
      raw = JSON.parse(content);
    } catch (err) {
      spinner.fail(
        `Failed to read config: ${err instanceof Error ? err.message : String(err)}`,
      );
      process.exit(2);
    }

    let config;
    try {
      config = loadConfig(raw);
    } catch (err) {
      spinner.fail(
        `Invalid config format: ${err instanceof Error ? err.message : String(err)}`,
      );
      process.exit(2);
    }

    spinner.succeed('Configuration loaded. Running checks…\n');

    const report = runChecks(config, configPath);

    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
      process.exit(report.exitCode);
    }

    // Header
    console.log(chalk.bold.cyan('\n  MCP Threat Lab — Readiness Check Report'));
    console.log(chalk.dim(`  Target : ${report.target}`));
    console.log(chalk.dim(`  Run at : ${report.timestamp}`));
    console.log();

    printCheckTable(report.results);

    console.log();
    const summaryLine =
      `  ${chalk.green(`${report.passed} passed`)}  ` +
      `${chalk.red(`${report.failed} failed`)}  ` +
      `out of ${report.results.length} checks`;
    console.log(summaryLine);

    const exitLabel: Record<number, string> = {
      0: chalk.green.bold('SECURE'),
      1: chalk.yellow.bold('WARNINGS'),
      2: chalk.red.bold('CRITICAL FAILURES — DO NOT SHIP'),
    };
    console.log(`  Overall: ${exitLabel[report.exitCode] ?? 'UNKNOWN'}\n`);

    process.exit(report.exitCode);
  });

// ── list ─────────────────────────────────────────────────────────────────────

program
  .command('list')
  .description('List attack cards, optionally filtered by category or severity')
  .option(
    '--category <cat>',
    'Filter by category: tool-poisoning | data-exfil | privilege-escalation | indirect-injection',
  )
  .option(
    '--severity <sev>',
    'Filter by severity: critical | high | medium | low',
  )
  .option('--json', 'Output as JSON', false)
  .action(
    (opts: {
      category?: string;
      severity?: string;
      json: boolean;
    }) => {
      const attacks = sortBySeverity(
        filterAttacks({
          category: opts.category as AttackCategory | undefined,
          severity: opts.severity as Severity | undefined,
        }),
      );

      if (opts.json) {
        console.log(JSON.stringify(attacks, null, 2));
        return;
      }

      console.log(chalk.bold.cyan(`\n  MCP Threat Lab — Attack Card Index`));
      console.log(chalk.dim(`  ${attacks.length} cards\n`));

      const colWidths = { id: 8, severity: 10, category: 26, title: 46 };
      const divider =
        '+' +
        '-'.repeat(colWidths.id + 2) +
        '+' +
        '-'.repeat(colWidths.severity + 2) +
        '+' +
        '-'.repeat(colWidths.category + 2) +
        '+' +
        '-'.repeat(colWidths.title + 2) +
        '+';

      console.log(divider);
      console.log(
        `| ${padEnd(chalk.bold('ID'), colWidths.id)} | ${padEnd(chalk.bold('SEVERITY'), colWidths.severity)} | ${padEnd(chalk.bold('CATEGORY'), colWidths.category)} | ${padEnd(chalk.bold('TITLE'), colWidths.title)} |`,
      );
      console.log(divider);

      for (const a of attacks) {
        const id = padEnd(chalk.cyan(a.id), colWidths.id);
        const sev = padEnd(colourSeverity(a.severity), colWidths.severity);
        const cat = padEnd(a.category, colWidths.category);
        const title = padEnd(a.title.slice(0, colWidths.title), colWidths.title);
        console.log(`| ${id} | ${sev} | ${cat} | ${title} |`);
      }

      console.log(divider);
      console.log();
    },
  );

// ── simulate <attack-id> ──────────────────────────────────────────────────────

program
  .command('simulate <id>')
  .description('Show a full attack simulation for a specific attack card')
  .action((id: string) => {
    const attack = getAttackById(id);

    if (!attack) {
      console.error(
        chalk.red(`\n  Error: Attack card "${id}" not found.\n`) +
          chalk.dim(
            '  Run `mcp-threat-lab list` to see all available attack IDs.\n',
          ),
      );
      process.exit(1);
    }

    console.log(chalk.bold.cyan(`\n  MCP Threat Lab — Attack Simulation`));
    console.log(chalk.dim('  ' + '─'.repeat(60)));
    console.log();

    const idLine = chalk.cyan.bold(attack.id) + '  ' + chalk.bold(attack.title);
    console.log(`  ${idLine}`);
    console.log(
      `  ${colourSeverity(attack.severity)}  ` +
        chalk.dim(`CVSS ${attack.cvss}`) +
        '  ' +
        chalk.dim(attack.category),
    );
    console.log();

    console.log(chalk.bold('  DESCRIPTION'));
    console.log(wordWrap(attack.description, 2, 76));
    console.log();

    console.log(chalk.bold('  ATTACK VECTOR'));
    console.log(wordWrap(attack.vector, 2, 76));
    console.log();

    console.log(chalk.bold('  EXAMPLE'));
    const exampleLines = attack.example.split('\n');
    for (const line of exampleLines) {
      console.log('  ' + chalk.yellow(line));
    }
    console.log();

    console.log(chalk.bold('  DETECTION'));
    console.log(wordWrap(attack.detection, 2, 76));
    console.log();

    console.log(chalk.bold('  MITIGATION'));
    console.log(wordWrap(attack.mitigation, 2, 76));
    console.log();
  });

function wordWrap(text: string, indent: number, width: number): string {
  const prefix = ' '.repeat(indent);
  const words = text.split(' ');
  const lines: string[] = [];
  let current = prefix;

  for (const word of words) {
    if (current.length + word.length + 1 > width && current.trim().length > 0) {
      lines.push(current.trimEnd());
      current = prefix + word + ' ';
    } else {
      current += word + ' ';
    }
  }
  if (current.trim().length > 0) lines.push(current.trimEnd());
  return lines.join('\n');
}

program.parse(process.argv);
