import { describe, expect, it } from 'vitest';
import type { FindingV2 } from '../../../../contracts/scanner-v2-evidence';
import { recomputeAssessmentFromFindingsV2 } from './scoring';
import { scoreFindingsV2, type AssessmentV2 } from './scoring';

const digest = (hex: string): string => hex.repeat(64);
const base = (id: string, overrides: Partial<FindingV2> = {}): FindingV2 => ({
  findingId: digest(id), ruleId: 'RULE', ruleRevision: '1', effect: 'SCORING', severity: 'LOW', confidence: 'HIGH',
  evidenceClass: 'CAPABILITY', conclusion: 'OBSERVED', applicability: 'APPLICABLE', subject: { kind: 'WORKFLOW' },
  factRefs: [], traceRefs: [], remediationId: 'remediation', ...overrides,
});
const recompute = (findings: readonly FindingV2[], complexity: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW'): AssessmentV2 =>
  recomputeAssessmentFromFindingsV2(findings, complexity);

describe('recomputeAssessmentFromFindingsV2', () => {
  it('returns exactly the assessment scoreFindingsV2 produces for the same input', () => {
    const findings = [
      base('a', { ruleId: 'RULE_A', severity: 'CRITICAL' }),
      base('b', { ruleId: 'RULE_B', severity: 'MEDIUM' }),
      base('c', { ruleId: 'RULE_A', severity: 'MEDIUM' }),
      base('d', { ruleId: 'RULE_C', severity: 'INFO', effect: 'REPORT_ONLY' }),
      base('e', { ruleId: 'RULE_D', severity: 'HIGH', conclusion: 'POTENTIAL' }),
    ];
    for (const complexity of ['LOW', 'MEDIUM', 'HIGH'] as const) {
      expect(recompute(findings, complexity)).toEqual(scoreFindingsV2(findings, complexity));
    }
    // Canonical order is severity, then ruleId, then subject, then findingId: CRITICAL RULE_A 'a',
    // then MEDIUM RULE_A 'c' before MEDIUM RULE_B 'b'.
    expect(recompute(findings, 'LOW').basisFindingIds).toEqual([digest('a'), digest('c'), digest('b')]);
  });

  it('scores an empty finding list at the LOW floor, not as a special case', () => {
    const empty = recompute([]);
    expect(empty).toEqual(scoreFindingsV2([], 'LOW'));
    expect(empty.score).toBe(0);
    expect(empty.grade).toBe('LOW');
    expect(empty.basisFindingIds).toEqual([]);
    expect(empty.unknownEvidenceCount).toBe(0);
  });

  it('never lowers a HIGH grade when a CRITICAL finding is added', () => {
    const highList = [
      base('a', { ruleId: 'RULE_A', severity: 'HIGH' }),
      base('b', { ruleId: 'RULE_B', severity: 'MEDIUM' }),
      base('c', { ruleId: 'RULE_C', severity: 'INFO' }),
    ];
    const before = recompute(highList, 'LOW');
    expect(before.grade).toBe('HIGH');
    const after = recompute([...highList, base('d', { ruleId: 'RULE_D', severity: 'CRITICAL' })], 'LOW');
    expect(after.grade).toBe('CRITICAL');
    expect(after.score).toBeGreaterThanOrEqual(before.score);
  });

  it('applies diminishing returns for a repeated rule instead of a full second weight', () => {
    const single = recompute([base('a', { ruleId: 'REPEATED' })]);
    const pair = recompute([base('a', { ruleId: 'REPEATED' }), base('b', { ruleId: 'REPEATED' })]);
    const fullWeight = single.score;
    const marginal = pair.score - single.score;

    expect(fullWeight).toBeGreaterThan(0);
    expect(pair.basisFindingIds).toHaveLength(2);
    expect(marginal).toBeGreaterThan(0);
    expect(marginal).toBeLessThan(fullWeight);
    expect(marginal).toBe(Math.round(fullWeight * 0.25));
  });
});
