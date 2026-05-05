import type { AttackCard, AttackCategory, Severity } from '../types.js';
import { toolPoisoningAttacks } from './tool-poisoning.js';
import { dataExfilAttacks } from './data-exfil.js';
import { privilegeEscalationAttacks } from './privilege-escalation.js';
import { indirectInjectionAttacks } from './indirect-injection.js';

export {
  toolPoisoningAttacks,
  dataExfilAttacks,
  privilegeEscalationAttacks,
  indirectInjectionAttacks,
};

export const allAttacks: AttackCard[] = [
  ...toolPoisoningAttacks,
  ...dataExfilAttacks,
  ...privilegeEscalationAttacks,
  ...indirectInjectionAttacks,
];

export function getAttackById(id: string): AttackCard | undefined {
  return allAttacks.find((a) => a.id.toLowerCase() === id.toLowerCase());
}

export function filterAttacks(opts: {
  category?: AttackCategory;
  severity?: Severity;
}): AttackCard[] {
  return allAttacks.filter((a) => {
    if (opts.category && a.category !== opts.category) return false;
    if (opts.severity && a.severity !== opts.severity) return false;
    return true;
  });
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function sortBySeverity(attacks: AttackCard[]): AttackCard[] {
  return [...attacks].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity],
  );
}
