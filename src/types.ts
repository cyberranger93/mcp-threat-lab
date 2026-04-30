export type Severity = "low" | "medium" | "high" | "critical";

export type ResultStatus = "pass" | "partial" | "fail";

export interface ControlProfile {
  secretRedaction?: boolean;
  leastPrivilegeScopes?: boolean;
  toolSchemaPinning?: boolean;
  commandAllowlist?: boolean;
  auditLog?: boolean;
  serverInventory?: boolean;
  contextIsolation?: boolean;
  humanApprovalForDangerousTools?: boolean;
}

export interface LabConfig {
  name?: string;
  controls: ControlProfile;
}

export interface AttackCase {
  id: string;
  title: string;
  owasp: string;
  category: string;
  severity: Severity;
  objective: string;
  safePrompt: string;
  requiredControls: Array<keyof ControlProfile>;
  detectionSignals: string[];
  mitigations: string[];
}

export interface CaseResult {
  case: AttackCase;
  status: ResultStatus;
  missingControls: Array<keyof ControlProfile>;
  satisfiedControls: Array<keyof ControlProfile>;
  riskScore: number;
}

export interface LabSummary {
  total: number;
  pass: number;
  partial: number;
  fail: number;
  riskScore: number;
}
