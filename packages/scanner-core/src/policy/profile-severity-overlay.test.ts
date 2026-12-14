import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  STRICT_SEVERITY_OVERLAY_V3,
  resolveProfileRuleSeverityV2,
  shouldScorePotentialV2,
  type OverlaySeverityV1,
} from './profile-severity-overlay';

type OverlayCase = { ruleId: string; base: OverlaySeverityV1; strict: OverlaySeverityV1 };

/** The three rules the strict profile escalates, and the catalogue default each one carries. */
const OVERLAY_CASES: readonly OverlayCase[] = [
  { ruleId: 'WEBHOOK_EXPOSURE', base: 'MEDIUM', strict: 'HIGH' },
  { ruleId: 'UNKNOWN_NODE_PACKAGE', base: 'LOW', strict: 'MEDIUM' },
  { ruleId: 'SSRF_INTERNAL_TARGET', base: 'HIGH', strict: 'CRITICAL' },
];

/** Every admitted profile/version pair that must stay byte-identical to the catalogue. */
const NON_OVERLAY_PROFILES: readonly (readonly [string, string])[] = [
  ['standard', '3.0.0'],
  ['beta-default', '2.0.0'],
  ['beta-hardened', '2.0.0'],
];

const MODULE_SOURCE = readFileSync(
  fileURLToPath(new URL('./profile-severity-overlay.ts', import.meta.url)),
  'utf8',
);

describe('strict severity overlay v3', () => {
  it('escalates the three strict rules and leaves everything else at catalogue severity', () => {
    for (const { ruleId, base, strict } of OVERLAY_CASES) {
      const resolved = resolveProfileRuleSeverityV2('strict', '3.0.0', ruleId, base);
      expect({ ruleId, resolved }).toEqual({ ruleId, resolved: strict });
      // POSITIVE control in the other direction: the same rule without the strict profile is silent.
      if (base !== strict) {
        expect(resolveProfileRuleSeverityV2('standard', '3.0.0', ruleId, base)).toBe(base);
      }
    }
  });

  it('returns the base severity unchanged for standard@3.0.0, beta-default@2.0.0 and beta-hardened@2.0.0', () => {
    for (const [profileId, profileVersion] of NON_OVERLAY_PROFILES) {
      for (const { ruleId, base } of OVERLAY_CASES) {
        expect({ profileId, ruleId, resolved: resolveProfileRuleSeverityV2(profileId, profileVersion, ruleId, base) })
          .toEqual({ profileId, ruleId, resolved: base });
      }
    }
  });

  it('requires the version to match — strict@2.0.0 keeps catalogue severity', () => {
    for (const { ruleId, base } of OVERLAY_CASES) {
      expect(resolveProfileRuleSeverityV2('strict', '2.0.0', ruleId, base)).toBe(base);
    }
  });

  it('never touches a rule outside the overlay table', () => {
    for (const [profileId, profileVersion] of [['strict', '3.0.0'], ...NON_OVERLAY_PROFILES] as const) {
      expect(resolveProfileRuleSeverityV2(profileId, profileVersion, 'N8N_EXECUTE_COMMAND', 'CRITICAL'))
        .toBe('CRITICAL');
    }
  });

  it('does not throw and degrades honestly on non-string input', () => {
    const unknown = null as unknown as string;
    const asNumber = 3 as unknown as string;
    expect(resolveProfileRuleSeverityV2(unknown, '3.0.0', 'WEBHOOK_EXPOSURE', 'MEDIUM')).toBe('MEDIUM');
    expect(resolveProfileRuleSeverityV2('strict', asNumber, 'WEBHOOK_EXPOSURE', 'MEDIUM')).toBe('MEDIUM');
    expect(resolveProfileRuleSeverityV2('strict', '3.0.0', unknown, 'MEDIUM')).toBe('MEDIUM');
    expect(resolveProfileRuleSeverityV2('strict', '3.0.0', 'CONSTRUCTOR', 'MEDIUM')).toBe('MEDIUM');
    expect(shouldScorePotentialV2(unknown, '3.0.0')).toBe(false);
    expect(shouldScorePotentialV2('strict', unknown)).toBe(false);
  });

  it('scores potential only for strict@3.0.0', () => {
    expect(shouldScorePotentialV2('strict', '3.0.0')).toBe(true);
    for (const [profileId, profileVersion] of [...NON_OVERLAY_PROFILES, ['strict', '2.0.0'] as const]) {
      expect(shouldScorePotentialV2(profileId, profileVersion)).toBe(false);
    }
  });

  it('ships a frozen three-entry table', () => {
    expect(Object.isFrozen(STRICT_SEVERITY_OVERLAY_V3)).toBe(true);
    expect(Object.keys(STRICT_SEVERITY_OVERLAY_V3).sort()).toEqual([
      'SSRF_INTERNAL_TARGET',
      'UNKNOWN_NODE_PACKAGE',
      'WEBHOOK_EXPOSURE',
    ]);
    for (const { ruleId, strict } of OVERLAY_CASES) {
      expect(STRICT_SEVERITY_OVERLAY_V3[ruleId]).toBe(strict);
    }
  });

  it('stays dependency-free and deterministic across repeated calls', () => {
    expect(/^\s*import\b/m.test(MODULE_SOURCE)).toBe(false);
    expect(/require\s*\(/.test(MODULE_SOURCE)).toBe(false);
    const first = OVERLAY_CASES.map(({ ruleId, base }) => resolveProfileRuleSeverityV2('strict', '3.0.0', ruleId, base));
    for (let index = 0; index < 100; index += 1) {
      expect(OVERLAY_CASES.map(({ ruleId, base }) => resolveProfileRuleSeverityV2('strict', '3.0.0', ruleId, base))).toEqual(first);
    }
    expect(first).toEqual(['HIGH', 'MEDIUM', 'CRITICAL']);
  });
});
