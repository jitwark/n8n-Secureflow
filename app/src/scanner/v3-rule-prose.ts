import {
  V1_EVIDENCE_PROJECTIONS,
  type V1EvidenceProperty,
} from '@hub/scanner-core/compat/v1-registry';
import { CANONICAL_RULE_METADATA_V2 } from '@hub/scanner-core/policy/rule-metadata';

export type RuleProseV3 = Readonly<{
  title: string;
  message: string;
  explanation: string;
  whyItMatters: string;
  possibleImpact: string;
  remediation: string;
  remediationSteps: readonly string[];
}>;

const CODE_INDICATOR_PROPS: readonly V1EvidenceProperty[] = Object.freeze([
  Object.freeze({ v1Key: 'indicator', factKind: 'code.indicator.v2', factProperty: 'indicator', required: true }),
  Object.freeze({ v1Key: 'member', factKind: 'code.indicator.v2', factProperty: 'member', required: false }),
  Object.freeze({ v1Key: 'start', factKind: 'code.indicator.v2', factProperty: 'start', required: true }),
  Object.freeze({ v1Key: 'end', factKind: 'code.indicator.v2', factProperty: 'end', required: true }),
]);

const EXTRA_EVIDENCE_PROJECTIONS: ReadonlyArray<readonly [string, readonly V1EvidenceProperty[]]> = [
  ['EXPRESSION_SANDBOX_ESCAPE', CODE_INDICATOR_PROPS],
  ['EXPRESSION_ENV_EXPOSURE', CODE_INDICATOR_PROPS],
  [
    'AGENT_EGRESS_UNRESTRICTED',
    Object.freeze([
      Object.freeze({ v1Key: 'capabilities', factKind: 'node.capability.v2', factProperty: 'capabilities', required: false }),
      Object.freeze({ v1Key: 'toolCount', factKind: 'node.capability.v2', factProperty: 'toolCount', required: false }),
      Object.freeze({ v1Key: 'contextCount', factKind: 'node.capability.v2', factProperty: 'contextCount', required: false }),
    ]),
  ],
  [
    'UNAUTHENTICATED_TRIGGER_TO_SINK',
    Object.freeze([
      Object.freeze({ v1Key: 'flowKind', factKind: 'dataflow.summary.v2', factProperty: 'flowKind', required: false }),
      Object.freeze({ v1Key: 'sink', factKind: 'dataflow.summary.v2', factProperty: 'sink', required: false }),
      Object.freeze({ v1Key: 'sourceNodeId', factKind: 'dataflow.summary.v2', factProperty: 'sourceNodeId', required: false }),
      Object.freeze({ v1Key: 'sourceNodeName', factKind: 'dataflow.summary.v2', factProperty: 'sourceNodeName', required: false }),
      Object.freeze({ v1Key: 'taintLabels', factKind: 'dataflow.summary.v2', factProperty: 'taintLabels', required: false }),
      Object.freeze({ v1Key: 'humanGatePresent', factKind: 'dataflow.summary.v2', factProperty: 'humanGatePresent', required: false }),
      Object.freeze({ v1Key: 'humanGateDominates', factKind: 'dataflow.summary.v2', factProperty: 'humanGateDominates', required: false }),
    ]),
  ],
  [
    'SSRF_INTERNAL_TARGET',
    Object.freeze([
      Object.freeze({ v1Key: 'parameterPath', factKind: 'destination.v2', factProperty: 'parameterPath', required: true }),
      Object.freeze({ v1Key: 'hostname', factKind: 'destination.v2', factProperty: 'hostname', required: true }),
      Object.freeze({ v1Key: 'scheme', factKind: 'destination.v2', factProperty: 'scheme', required: true }),
    ]),
  ],
  [
    'AI_FROM_AI_INJECTION',
    Object.freeze([
      Object.freeze({ v1Key: 'parameterPath', factKind: 'dataflow.summary.v2', factProperty: 'parameterPath', required: true }),
      Object.freeze({ v1Key: 'sink', factKind: 'dataflow.summary.v2', factProperty: 'sink', required: true }),
      Object.freeze({ v1Key: 'taintLabels', factKind: 'dataflow.summary.v2', factProperty: 'taintLabels', required: true }),
    ]),
  ],
  [
    'MCP_SECURITY_RISK',
    Object.freeze([
      Object.freeze({ v1Key: 'authentication', factKind: 'ingress.v2', factProperty: 'authentication', required: true }),
      Object.freeze({ v1Key: 'authenticationState', factKind: 'ingress.v2', factProperty: 'authenticationState', required: true }),
    ]),
  ],
];

export const RULE_EVIDENCE_PROJECTION_V3: ReadonlyMap<string, readonly V1EvidenceProperty[]> = new Map([
  ...V1_EVIDENCE_PROJECTIONS.map((entry): readonly [string, readonly V1EvidenceProperty[]] => [
    entry.ruleId,
    entry.properties,
  ]),
  ...EXTRA_EVIDENCE_PROJECTIONS,
]);
/**
 * Prose projected from the canonical metadata authority in `@hub/scanner-core`. The four v3 rules
 * used to be restated here; the projection is what keeps the browser report and the CLI report
 * describing the same finding the same way.
 */
export const RULE_PROSE_V3: ReadonlyMap<string, RuleProseV3> = new Map(
  CANONICAL_RULE_METADATA_V2.map((entry): readonly [string, RuleProseV3] => [
    entry.id,
    Object.freeze({
      title: entry.title,
      message: entry.messageTemplate,
      explanation: entry.explanation,
      whyItMatters: entry.why,
      possibleImpact: entry.possibleImpact,
      remediation: entry.remediation,
      remediationSteps: entry.remediationSteps,
    }),
  ]),
);
