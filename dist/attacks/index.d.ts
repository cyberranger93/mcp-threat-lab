import type { AttackCard, AttackCategory, Severity } from '../types.js';
import { toolPoisoningAttacks } from './tool-poisoning.js';
import { dataExfilAttacks } from './data-exfil.js';
import { privilegeEscalationAttacks } from './privilege-escalation.js';
import { indirectInjectionAttacks } from './indirect-injection.js';
export { toolPoisoningAttacks, dataExfilAttacks, privilegeEscalationAttacks, indirectInjectionAttacks, };
export declare const allAttacks: AttackCard[];
export declare function getAttackById(id: string): AttackCard | undefined;
export declare function filterAttacks(opts: {
    category?: AttackCategory;
    severity?: Severity;
}): AttackCard[];
export declare function sortBySeverity(attacks: AttackCard[]): AttackCard[];
//# sourceMappingURL=index.d.ts.map