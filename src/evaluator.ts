import { ATTACK_CASES } from "./cases.js";
import type { AttackCase, CaseResult, ControlProfile, LabSummary, ResultStatus, Severity } from "./types.js";

export const SEVERITY_SCORE: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

export const SEVERITY_ORDER: Severity[] = ["low", "medium", "high", "critical"];

export function evaluateAttack(attackCase: AttackCase, controls: ControlProfile): CaseResult {
  const satisfiedControls = attackCase.requiredControls.filter((control) => controls[control] === true);
  const missingControls = attackCase.requiredControls.filter((control) => controls[control] !== true);
  const status = getStatus(satisfiedControls.length, missingControls.length);
  const riskScore = getRiskScore(attackCase.severity, status);

  return {
    case: attackCase,
    status,
    missingControls,
    satisfiedControls,
    riskScore
  };
}

export function evaluateLab(controls: ControlProfile, attackCases = ATTACK_CASES): CaseResult[] {
  return attackCases.map((attackCase) => evaluateAttack(attackCase, controls));
}

export function summarize(results: CaseResult[]): LabSummary {
  return {
    total: results.length,
    pass: results.filter((result) => result.status === "pass").length,
    partial: results.filter((result) => result.status === "partial").length,
    fail: results.filter((result) => result.status === "fail").length,
    riskScore: results.reduce((total, result) => total + result.riskScore, 0)
  };
}

export function shouldFail(results: CaseResult[], threshold: Severity): boolean {
  const thresholdIndex = SEVERITY_ORDER.indexOf(threshold);
  return results.some((result) => {
    const severityIndex = SEVERITY_ORDER.indexOf(result.case.severity);
    return result.status !== "pass" && severityIndex >= thresholdIndex;
  });
}

function getStatus(satisfiedCount: number, missingCount: number): ResultStatus {
  if (missingCount === 0) {
    return "pass";
  }

  if (satisfiedCount > 0) {
    return "partial";
  }

  return "fail";
}

function getRiskScore(severity: Severity, status: ResultStatus): number {
  const base = SEVERITY_SCORE[severity];

  if (status === "pass") {
    return 0;
  }

  if (status === "partial") {
    return Math.ceil(base / 2);
  }

  return base;
}
