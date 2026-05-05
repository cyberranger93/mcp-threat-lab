import { toolPoisoningAttacks } from './tool-poisoning.js';
import { dataExfilAttacks } from './data-exfil.js';
import { privilegeEscalationAttacks } from './privilege-escalation.js';
import { indirectInjectionAttacks } from './indirect-injection.js';
export { toolPoisoningAttacks, dataExfilAttacks, privilegeEscalationAttacks, indirectInjectionAttacks, };
export const allAttacks = [
    ...toolPoisoningAttacks,
    ...dataExfilAttacks,
    ...privilegeEscalationAttacks,
    ...indirectInjectionAttacks,
];
export function getAttackById(id) {
    return allAttacks.find((a) => a.id.toLowerCase() === id.toLowerCase());
}
export function filterAttacks(opts) {
    return allAttacks.filter((a) => {
        if (opts.category && a.category !== opts.category)
            return false;
        if (opts.severity && a.severity !== opts.severity)
            return false;
        return true;
    });
}
const SEVERITY_ORDER = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
};
export function sortBySeverity(attacks) {
    return [...attacks].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}
//# sourceMappingURL=index.js.map