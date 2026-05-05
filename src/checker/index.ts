import type {
  CheckReport,
  CheckResult,
  McpServerConfig,
  Severity,
} from '../types.js';
import { allChecks } from './checks.js';

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 3,
  high: 2,
  medium: 1,
  low: 0,
};

function computeExitCode(results: CheckResult[]): 0 | 1 | 2 {
  const failures = results.filter((r) => !r.passed);
  if (failures.length === 0) return 0;
  const maxWeight = Math.max(
    ...failures.map((r) => SEVERITY_WEIGHT[r.severity]),
  );
  return maxWeight >= SEVERITY_WEIGHT['high'] ? 2 : 1;
}

export function runChecks(
  config: McpServerConfig,
  target: string,
): CheckReport {
  const results: CheckResult[] = allChecks.map((check) => check(config));
  const passed = results.filter((r) => r.passed).length;
  const failed = results.filter((r) => !r.passed).length;
  const exitCode = computeExitCode(results);

  return {
    target,
    timestamp: new Date().toISOString(),
    passed,
    failed,
    results,
    exitCode,
  };
}

export function loadConfig(raw: unknown): McpServerConfig {
  if (typeof raw !== 'object' || raw === null) {
    throw new TypeError('MCP server config must be a JSON object.');
  }

  const config = raw as Record<string, unknown>;

  if ('tools' in config && !Array.isArray(config['tools'])) {
    throw new TypeError('Config "tools" field must be an array.');
  }

  return config as McpServerConfig;
}
