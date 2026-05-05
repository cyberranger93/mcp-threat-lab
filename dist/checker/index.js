import { allChecks } from './checks.js';
const SEVERITY_WEIGHT = {
    critical: 3,
    high: 2,
    medium: 1,
    low: 0,
};
function computeExitCode(results) {
    const failures = results.filter((r) => !r.passed);
    if (failures.length === 0)
        return 0;
    const maxWeight = Math.max(...failures.map((r) => SEVERITY_WEIGHT[r.severity]));
    return maxWeight >= SEVERITY_WEIGHT['high'] ? 2 : 1;
}
export function runChecks(config, target) {
    const results = allChecks.map((check) => check(config));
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
export function loadConfig(raw) {
    if (typeof raw !== 'object' || raw === null) {
        throw new TypeError('MCP server config must be a JSON object.');
    }
    const config = raw;
    if ('tools' in config && !Array.isArray(config['tools'])) {
        throw new TypeError('Config "tools" field must be an array.');
    }
    return config;
}
//# sourceMappingURL=index.js.map