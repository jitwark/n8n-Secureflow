import { CANONICAL_RULE_METADATA_V2, ruleMetadataV2 } from '@hub/scanner-core/policy/rule-metadata';

export type RuleProseV3 = Readonly<{
  ruleId: string;
  title: string;
  whyItMatters: string;
  remediation: string;
  remediationSteps: readonly string[];
}>;

const FALLBACK_REMEDIATION_STEPS: readonly string[] = Object.freeze([
  'Inspect the flagged node parameters and restrict untrusted inputs or privileges.',
]);

/**
 * Prose projected from the canonical metadata authority. This module used to restate the four v3
 * rules locally; the projection keeps one wording for the CLI, the MCP surface and SARIF.
 */
export const RULE_PROSE_V3: Readonly<Record<string, RuleProseV3>> = Object.freeze(
  Object.fromEntries(CANONICAL_RULE_METADATA_V2.map((entry): readonly [string, RuleProseV3] => [
    entry.id,
    Object.freeze({
      ruleId: entry.id,
      title: entry.title,
      whyItMatters: entry.why,
      remediation: entry.remediation,
      remediationSteps: entry.remediationSteps,
    }),
  ])),
);

/** Unknown rules still get a usable shape, which is what a caller with an unrecognised id needs. */
export function getRuleProseV3(ruleId: string): RuleProseV3 {
  const known = ruleMetadataV2(ruleId);
  if (known !== undefined) {
    return Object.freeze({
      ruleId,
      title: known.title,
      whyItMatters: known.why,
      remediation: known.remediation,
      remediationSteps: known.remediationSteps,
    });
  }
  return Object.freeze({
    ruleId,
    title: ruleId,
    whyItMatters: 'This rule flagged a potential security or configuration risk in the workflow.',
    remediation: 'Review the flagged node configuration and execution path before deploying to production.',
    remediationSteps: FALLBACK_REMEDIATION_STEPS,
  });
}
