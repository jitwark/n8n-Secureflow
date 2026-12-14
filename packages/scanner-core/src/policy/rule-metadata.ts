import { V1_RULE_TEMPLATES } from '../compat/v1-registry';
import { sarifHelpUriFor } from '../report/sarif-tags';
import { betaHardenedRuleCatalog, type RuleCatalogEntry } from './rule-catalog';
import { SECURITY_SEVERITY, V3_EXTRA_PROSE } from './rule-metadata-records';

/**
 * The single source of rule prose, taxonomy, and reporting metadata for every admitted rule.
 *
 * Before this module the same rule id carried its title in one of six places and its severity
 * score in none, so a browser report and a CLI SARIF file could disagree about the same finding.
 * Everything here is derived mechanically from the admitted catalogue plus the two prose
 * authorities that already existed, and every record is frozen: a consumer that needs a different
 * wording is changing policy, not formatting.
 *
 * The literal bodies live in `rule-metadata-records.ts`; this module owns the invariant.
 */
export type CanonicalRuleMetadataV2 = Readonly<{
  id: string;
  title: string;
  /** SARIF `descriptor.shortDescription.text`. Carries the rule headline, which is what the
   *  emitter publishes today (`report/sarif-v2/output.ts`); the separate field exists so the
   *  descriptor can be retargeted without editing titles. */
  shortDescription: string;
  /** SARIF result `message.text` template — one line, present tense, no evidence. */
  messageTemplate: string;
  /** What the analyzer detected. A paragraph, deliberately longer than `messageTemplate`. */
  explanation: string;
  /** Why the finding matters in principle. */
  why: string;
  /** What an attacker could do if the finding is real. */
  possibleImpact: string;
  remediation: string;
  remediationSteps: readonly string[];
  cweIds: readonly string[];
  owaspAgentic: readonly string[];
  /** Decimal string, exactly one decimal place. Fixed table, not a computed score. */
  securitySeverity: string;
  precision: 'very-high' | 'high' | 'medium' | 'low';
  defaultLevel: 'error' | 'warning' | 'note';
  helpUri: string;
}>;

const PRECISION_BY_CATALOG: Readonly<Record<RuleCatalogEntry['precision'], CanonicalRuleMetadataV2['precision']>> =
  Object.freeze({ HIGH: 'high', MEDIUM: 'medium', LOW: 'low' });

/** `INFO` is unused by the admitted catalogue today; it maps to `note` so the table stays total. */
const LEVEL_BY_SEVERITY: Readonly<Record<RuleCatalogEntry['defaultSeverity'], CanonicalRuleMetadataV2['defaultLevel']>> =
  Object.freeze({ CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note', INFO: 'note' });

/** Unknown and degraded rules report as `warning`, never `error`: absence of metadata is not a verdict. */
const UNKNOWN_LEVEL: CanonicalRuleMetadataV2['defaultLevel'] = 'warning';
const UNKNOWN_SECURITY_SEVERITY = '0.0';

type ProseSource = Readonly<{
  title: string;
  message: string;
  explanation: string;
  why: string;
  possibleImpact: string;
  remediation: string;
  remediationSteps: readonly string[];
}>;

const proseById: ReadonlyMap<string, ProseSource> = new Map<string, ProseSource>([
  ...V1_RULE_TEMPLATES.map((template): readonly [string, ProseSource] => [template.ruleId, Object.freeze({
    title: template.title,
    message: template.message,
    explanation: template.explanation,
    why: template.whyItMatters,
    possibleImpact: template.possibleImpact,
    remediation: template.remediation,
    remediationSteps: template.remediationSteps,
  })]),
  ...V3_EXTRA_PROSE.map((entry): readonly [string, ProseSource] => [entry.id, entry]),
]);

/**
 * A duplicate id between the v1 templates and the v3 extras would be silently shadowed by the
 * spread order, so it is a build-time invariant instead of a last-writer-wins surprise.
 */
if (proseById.size !== V1_RULE_TEMPLATES.length + V3_EXTRA_PROSE.length) {
  throw new Error('Duplicate rule prose id between the v1 templates and the v3 extras');
}

const record = (entry: RuleCatalogEntry): CanonicalRuleMetadataV2 => {
  const prose = proseById.get(entry.policyId);
  const securitySeverity = SECURITY_SEVERITY[entry.policyId];
  if (!prose) throw new Error(`Missing prose for admitted rule ${entry.policyId}`);
  if (!securitySeverity) throw new Error(`Missing security severity for admitted rule ${entry.policyId}`);
  return Object.freeze({
    id: entry.policyId,
    title: prose.title,
    shortDescription: prose.title,
    messageTemplate: prose.message,
    explanation: prose.explanation,
    why: prose.why,
    possibleImpact: prose.possibleImpact,
    remediation: prose.remediation,
    remediationSteps: Object.freeze([...prose.remediationSteps]),
    cweIds: Object.freeze([...entry.cweIds]),
    owaspAgentic: Object.freeze([...(entry.owaspAgenticIds ?? [])]),
    securitySeverity,
    precision: PRECISION_BY_CATALOG[entry.precision],
    defaultLevel: LEVEL_BY_SEVERITY[entry.defaultSeverity],
    helpUri: sarifHelpUriFor(entry.policyId),
  });
};

/** Ordered exactly as `betaHardenedRuleCatalog`, so a published rule list never reshuffles. */
export const CANONICAL_RULE_METADATA_V2: readonly CanonicalRuleMetadataV2[] = Object.freeze(
  betaHardenedRuleCatalog.map(record),
);

const metadataById: ReadonlyMap<string, CanonicalRuleMetadataV2> = new Map(
  CANONICAL_RULE_METADATA_V2.map((entry) => [entry.id, entry]),
);

/** Exact, case-sensitive lookup. There is no fuzzy or normalised fallback on purpose. */
export function ruleMetadataV2(id: string): CanonicalRuleMetadataV2 | undefined {
  return metadataById.get(id);
}

export function sarifLevelForRuleV2(id: string): CanonicalRuleMetadataV2['defaultLevel'] {
  return metadataById.get(id)?.defaultLevel ?? UNKNOWN_LEVEL;
}

export function securitySeverityForRuleV2(id: string): string {
  return metadataById.get(id)?.securitySeverity ?? UNKNOWN_SECURITY_SEVERITY;
}
