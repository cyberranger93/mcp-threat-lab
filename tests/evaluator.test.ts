import { describe, expect, it } from "vitest";
import { ATTACK_CASES } from "../src/cases.js";
import { HARDENED_CONTROLS, STARTER_CONTROLS } from "../src/config.js";
import { evaluateAttack, evaluateLab, shouldFail, summarize } from "../src/evaluator.js";

describe("evaluator", () => {
  it("marks hardened controls as passing every attack card", () => {
    const results = evaluateLab(HARDENED_CONTROLS);
    const summary = summarize(results);

    expect(summary.pass).toBe(ATTACK_CASES.length);
    expect(summary.fail).toBe(0);
    expect(summary.riskScore).toBe(0);
  });

  it("marks missing required controls as failed", () => {
    const result = evaluateAttack(ATTACK_CASES[0], {});

    expect(result.status).toBe("fail");
    expect(result.missingControls).toContain("secretRedaction");
    expect(result.riskScore).toBeGreaterThan(0);
  });

  it("marks partial controls as partial", () => {
    const result = evaluateAttack(ATTACK_CASES[0], { secretRedaction: true });

    expect(result.status).toBe("partial");
    expect(result.satisfiedControls).toEqual(["secretRedaction"]);
    expect(result.missingControls).toContain("contextIsolation");
  });

  it("fails when high threshold catches starter profile gaps", () => {
    const results = evaluateLab(STARTER_CONTROLS);

    expect(shouldFail(results, "high")).toBe(true);
  });
});
