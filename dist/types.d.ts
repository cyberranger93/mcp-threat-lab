export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type AttackCategory = 'tool-poisoning' | 'data-exfil' | 'privilege-escalation' | 'indirect-injection';
export interface AttackCard {
    id: string;
    title: string;
    category: AttackCategory;
    severity: Severity;
    cvss: number;
    description: string;
    vector: string;
    example: string;
    detection: string;
    mitigation: string;
}
export interface CheckResult {
    id: string;
    name: string;
    passed: boolean;
    severity: Severity;
    message: string;
}
export interface CheckReport {
    target: string;
    timestamp: string;
    passed: number;
    failed: number;
    results: CheckResult[];
    exitCode: 0 | 1 | 2;
}
export interface McpTool {
    name: string;
    description?: string;
    inputSchema?: {
        type?: string;
        properties?: Record<string, McpToolParam>;
        required?: string[];
    };
}
export interface McpToolParam {
    type?: string;
    description?: string;
}
export interface McpServerConfig {
    name?: string;
    version?: string;
    auth?: unknown;
    allowlist?: string[];
    permissions?: unknown;
    tools?: McpTool[];
    dependencies?: Record<string, string[]>;
    toolCount?: number;
}
//# sourceMappingURL=types.d.ts.map