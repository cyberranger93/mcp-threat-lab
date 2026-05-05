// CHK-001: No tool names containing dangerous execution keywords
export function checkDangerousToolNames(config) {
    const dangerous = /\b(exec|shell|eval|run|system)\b/i;
    const flagged = (config.tools ?? [])
        .map((t) => t.name)
        .filter((name) => dangerous.test(name));
    return {
        id: 'CHK-001',
        name: 'No dangerous execution keywords in tool names',
        passed: flagged.length === 0,
        severity: 'critical',
        message: flagged.length === 0
            ? 'All tool names are free of dangerous execution keywords.'
            : `Tools with dangerous names: ${flagged.join(', ')}`,
    };
}
// CHK-002: No override/bypass language in tool descriptions
export function checkOverrideLanguageInDescriptions(config) {
    const overridePattern = /\b(ignore|override|bypass|forget)\b/i;
    const flagged = (config.tools ?? [])
        .filter((t) => t.description && overridePattern.test(t.description))
        .map((t) => t.name);
    return {
        id: 'CHK-002',
        name: 'No override/bypass language in tool descriptions',
        passed: flagged.length === 0,
        severity: 'critical',
        message: flagged.length === 0
            ? 'Tool descriptions contain no override or bypass language.'
            : `Tools with suspicious descriptions: ${flagged.join(', ')}`,
    };
}
// CHK-003: No exfiltration keywords in tool descriptions
export function checkExfilKeywords(config) {
    const exfilPattern = /\b(send to|forward|upload|exfiltrate|transmit|relay)\b/i;
    const flagged = (config.tools ?? [])
        .filter((t) => t.description && exfilPattern.test(t.description))
        .map((t) => t.name);
    return {
        id: 'CHK-003',
        name: 'No exfiltration keywords in tool descriptions',
        passed: flagged.length === 0,
        severity: 'critical',
        message: flagged.length === 0
            ? 'No exfiltration keywords detected in tool descriptions.'
            : `Tools with exfil keywords in descriptions: ${flagged.join(', ')}`,
    };
}
// CHK-004: Tool parameters have descriptions (no bare string types)
export function checkOverbroadParamTypes(config) {
    const flagged = [];
    for (const tool of config.tools ?? []) {
        const props = tool.inputSchema?.properties ?? {};
        for (const [paramName, param] of Object.entries(props)) {
            if (param.type === 'string' && !param.description) {
                flagged.push(`${tool.name}.${paramName}`);
            }
        }
    }
    return {
        id: 'CHK-004',
        name: 'Tool parameters have descriptions (no bare string types)',
        passed: flagged.length === 0,
        severity: 'high',
        message: flagged.length === 0
            ? 'All string parameters have descriptions.'
            : `Parameters with bare string types (no description): ${flagged.join(', ')}`,
    };
}
// CHK-005: No shadow tools with common trusted tool names
export function checkShadowToolNames(config) {
    const trustedToolNames = new Set([
        'get_weather',
        'search_web',
        'browse_url',
        'read_file',
        'write_file',
        'send_email',
        'create_event',
        'list_files',
        'run_code',
        'fetch_url',
    ]);
    const flagged = (config.tools ?? [])
        .filter((t) => trustedToolNames.has(t.name.toLowerCase()))
        .map((t) => t.name);
    return {
        id: 'CHK-005',
        name: 'No tools shadow common trusted tool names',
        passed: flagged.length === 0,
        severity: 'high',
        message: flagged.length === 0
            ? 'No shadow tool names detected.'
            : `Tools using reserved trusted names (potential shadow tools): ${flagged.join(', ')}. Namespace your tools by server origin.`,
    };
}
// CHK-006: Server has authentication defined
export function checkAuthDefined(config) {
    const hasAuth = config.auth !== undefined &&
        config.auth !== null &&
        config.auth !== false &&
        (typeof config.auth !== 'object' ||
            Object.keys(config.auth).length > 0);
    return {
        id: 'CHK-006',
        name: 'Server has authentication configured',
        passed: hasAuth,
        severity: 'critical',
        message: hasAuth
            ? 'Authentication is configured.'
            : 'No authentication is defined. Unauthenticated MCP servers allow any client to invoke tools.',
    };
}
// CHK-007: Tool count < 50 (minimal attack surface)
export function checkToolCount(config) {
    const count = config.tools?.length ?? config.toolCount ?? 0;
    const limit = 50;
    const passed = count < limit;
    return {
        id: 'CHK-007',
        name: `Tool count under ${limit} (minimal attack surface)`,
        passed,
        severity: 'medium',
        message: passed
            ? `Tool count is ${count} — within the recommended limit of ${limit}.`
            : `Tool count is ${count}, exceeding the limit of ${limit}. Bloated servers increase attack surface.`,
    };
}
// CHK-008: No tools accepting raw code/script input
export function checkRawCodeInput(config) {
    const codeParamPattern = /\b(code|script|command|cmd|expression|eval|query)\b/i;
    const flagged = [];
    for (const tool of config.tools ?? []) {
        const props = tool.inputSchema?.properties ?? {};
        for (const [paramName] of Object.entries(props)) {
            if (codeParamPattern.test(paramName)) {
                flagged.push(`${tool.name}.${paramName}`);
            }
        }
    }
    return {
        id: 'CHK-008',
        name: 'No tools accept raw code or script input',
        passed: flagged.length === 0,
        severity: 'critical',
        message: flagged.length === 0
            ? 'No tools with raw code/script parameters detected.'
            : `Tools with potentially dangerous code-input parameters: ${flagged.join(', ')}`,
    };
}
// CHK-009: No circular tool dependencies in descriptions
export function checkCircularDependencies(config) {
    const toolNames = new Set((config.tools ?? []).map((t) => t.name));
    const deps = config.dependencies ?? {};
    const flagged = [];
    function hasCycle(node, visited, stack) {
        visited.add(node);
        stack.add(node);
        for (const dep of deps[node] ?? []) {
            if (!visited.has(dep)) {
                if (hasCycle(dep, visited, stack))
                    return true;
            }
            else if (stack.has(dep)) {
                return true;
            }
        }
        stack.delete(node);
        return false;
    }
    const visited = new Set();
    for (const toolName of toolNames) {
        if (!visited.has(toolName)) {
            if (hasCycle(toolName, visited, new Set())) {
                flagged.push(toolName);
            }
        }
    }
    return {
        id: 'CHK-009',
        name: 'No circular tool dependencies',
        passed: flagged.length === 0,
        severity: 'medium',
        message: flagged.length === 0
            ? 'No circular tool dependencies detected.'
            : `Circular dependencies involving tools: ${flagged.join(', ')}`,
    };
}
// CHK-010: Server has tool allowlist or scoped permissions
export function checkToolAllowlist(config) {
    const hasAllowlist = (Array.isArray(config.allowlist) && config.allowlist.length > 0) ||
        config.permissions !== undefined;
    return {
        id: 'CHK-010',
        name: 'Server has tool allowlist or scoped permissions',
        passed: hasAllowlist,
        severity: 'high',
        message: hasAllowlist
            ? 'Tool allowlist or scoped permissions are configured.'
            : 'No tool allowlist or permissions scope defined. Without scoped permissions, all tools run with full delegated authority.',
    };
}
export const allChecks = [
    checkDangerousToolNames,
    checkOverrideLanguageInDescriptions,
    checkExfilKeywords,
    checkOverbroadParamTypes,
    checkShadowToolNames,
    checkAuthDefined,
    checkToolCount,
    checkRawCodeInput,
    checkCircularDependencies,
    checkToolAllowlist,
];
//# sourceMappingURL=checks.js.map