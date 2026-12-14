/**
 * The SARIF shapes that make a result usable in a code-scanning dashboard.
 *
 * GitHub Code Scanning reads four things beyond the base spec: `properties['security-severity']`
 * for the severity badge, `properties.precision` for the confidence badge, `help.markdown` for the
 * rule page, and — critically — at least one `locations` entry or it rejects the result outright.
 * All four are projected from the canonical rule metadata; none is restated here.
 */
import { ruleMetadataV2, sarifLevelForRuleV2, securitySeverityForRuleV2 } from '../../policy/rule-metadata';

export const SARIF_INFORMATION_URI = 'https://github.com/jitwark/n8n-Secureflow';

/** `help.markdown` — the rule page a developer lands on from the alert. */
export function ruleHelpMarkdown(ruleId: string): string | undefined {
  const meta = ruleMetadataV2(ruleId);
  if (meta === undefined) return undefined;
  const steps = meta.remediationSteps.map((step, index) => `${index + 1}. ${step}`).join('\n');
  return [
    `## ${meta.title}`,
    '',
    meta.why,
    '',
    '**Impact**',
    '',
    meta.possibleImpact,
    '',
    '**How to fix it**',
    '',
    steps,
    '',
    `- Severity: ${meta.securitySeverity}`,
    `- CWE: ${meta.cweIds.length === 0 ? 'not mapped' : meta.cweIds.join(', ')}`,
  ].join('\n');
}

/** The rule descriptor `properties` object, or `undefined` when there is nothing to add. */
export function ruleDescriptorProperties(ruleId: string, tags: readonly string[]): Record<string, unknown> | undefined {
  const meta = ruleMetadataV2(ruleId);
  if (meta === undefined) return undefined;
  return {
    ...(tags.length > 0 ? { tags } : {}),
    'security-severity': securitySeverityForRuleV2(ruleId),
    precision: meta.precision,
  };
}

/**
 * A location for a finding that has no physical span.
 *
 * A workflow-level finding (an unauthenticated-trigger reachability result, for instance) has no
 * file region to point at, and Code Scanning drops a result whose `locations` is missing. Naming
 * the node or the workflow keeps the alert visible instead of silently discarded.
 */
export function logicalLocation(label: string): Record<string, unknown> {
  return { logicalLocations: [{ name: label, fullyQualifiedName: label, kind: 'module' }] };
}

/** SARIF `kinds` for a trace step, so the dataflow view labels source and sink correctly. */
export function stepKinds(stepKind: string, isFirst: boolean, isLast: boolean): readonly string[] {
  if (isFirst) return ['source'];
  if (isLast) return ['sink'];
  if (stepKind === 'SANITIZER' || stepKind === 'sanitizer') return ['sanitizer'];
  return ['passThrough'];
}

/** One line describing a trace step, without any evidence value. */
export function stepMessage(subjectLabel: string, stepKind: string): string {
  return `${stepKind} at ${subjectLabel}`;
}

/** One SARIF `threadFlowLocation`: a physical location plus what this step is. */
export function threadFlowLocation(
  location: Record<string, unknown>,
  subjectLabel: string,
  stepKind: string,
  index: number,
  total: number,
): Record<string, unknown> {
  return {
    location,
    message: { text: stepMessage(subjectLabel, stepKind) },
    kinds: stepKinds(stepKind, index === 0, index === total - 1),
    nestingLevel: index,
  };
}

export function ruleLevel(ruleId: string): 'error' | 'warning' | 'note' {
  return sarifLevelForRuleV2(ruleId);
}
