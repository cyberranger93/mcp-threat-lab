import type { CheckResult, McpServerConfig } from '../types.js';
export declare function checkDangerousToolNames(config: McpServerConfig): CheckResult;
export declare function checkOverrideLanguageInDescriptions(config: McpServerConfig): CheckResult;
export declare function checkExfilKeywords(config: McpServerConfig): CheckResult;
export declare function checkOverbroadParamTypes(config: McpServerConfig): CheckResult;
export declare function checkShadowToolNames(config: McpServerConfig): CheckResult;
export declare function checkAuthDefined(config: McpServerConfig): CheckResult;
export declare function checkToolCount(config: McpServerConfig): CheckResult;
export declare function checkRawCodeInput(config: McpServerConfig): CheckResult;
export declare function checkCircularDependencies(config: McpServerConfig): CheckResult;
export declare function checkToolAllowlist(config: McpServerConfig): CheckResult;
export declare const allChecks: Array<(config: McpServerConfig) => CheckResult>;
//# sourceMappingURL=checks.d.ts.map