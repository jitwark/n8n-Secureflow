import type { ScanFinding } from '../policy/policy';
import type { SecurityNodeV2 } from '../workflow-v2/security-workflow';
import type { SubjectV2 } from './scheduler';

/**
 * SafeFact projections for the three v0.4.1 rules.
 *
 * Kept out of `adapter-evidence.ts` so that module stays inside the 250-line ceiling. Every kind
 * here is already admitted: `SSRF_INTERNAL_TARGET` reuses `destination.v2` (the same shape
 * `UNAPPROVED_DOMAIN` emits), `AI_FROM_AI_INJECTION` reuses `dataflow.summary.v2`, and
 * `MCP_SECURITY_RISK` reuses `ingress.v2` (the same shape `WEBHOOK_EXPOSURE` emits). No closed
 * SafeFact schema had to be admitted for this wave.
 */

type FactValue = string | number | boolean | null | readonly (string | number | boolean | null)[];
export type FactPropertiesV3 = Record<string, FactValue>;
export type FactAdderV3 = (kind: string, properties: FactPropertiesV3, subject?: SubjectV2) => string;

/** The v3 rules are the only ones whose evidence path arrives dotted rather than as a pointer. */
const toPointer = (value: unknown): string => {
  if (typeof value !== 'string' || value === '') return '';
  const escaped = value.split('.').filter((part) => part.length > 0)
    .map((part) => part.replaceAll('~', '~0').replaceAll('/', '~1'));
  return escaped.length === 0 ? '' : `/${escaped.join('/')}`;
};

const safeText = (value: unknown): string => (typeof value === 'string' ? value : '');

/** `SAFE_FACT_ENUMS_V2.sink` has no `URL` member; a tool URL is an SSRF sink. */
const sinkFor = (value: unknown): string => (value === 'URL' ? 'SSRF' : safeText(value));

const authenticationFor = (value: unknown): string | null =>
  typeof value === 'string' && value.length > 0 ? value : null;

/**
 * Returns the fact references for a v0.4.1 finding, or `undefined` for any other rule so the caller
 * keeps its existing dispatch.
 */
export function v3FindingFactRefs(finding: ScanFinding, node: SecurityNodeV2, add: FactAdderV3): string[] | undefined {
  const evidence = finding.evidence;
  const source: SubjectV2 = { kind: 'SOURCE', source: node.ref.source };
  if (finding.policyId === 'SSRF_INTERNAL_TARGET') {
    return [add('destination.v2', {
      parameterPath: toPointer(evidence.parameterPath),
      scheme: evidence.scheme === 'HTTPS' ? 'HTTPS' : 'HTTP',
      hostname: safeText(evidence.hostname),
      authorityState: 'KNOWN',
      valueMode: 'LITERAL',
    }, source)];
  }
  if (finding.policyId === 'AI_FROM_AI_INJECTION') {
    return [add('dataflow.summary.v2', {
      flowKind: 'AGENT_INFLUENCE',
      sink: sinkFor(evidence.sinkKind),
      parameterPath: toPointer(evidence.parameterPath),
      propertyPathComplete: true,
      humanGatePresent: false,
      humanGateDominates: false,
      taintLabels: ['AI_MODEL_OUTPUT'],
    }, source)];
  }
  if (finding.policyId === 'MCP_SECURITY_RISK') {
    const authentication = authenticationFor(evidence.authentication);
    const trigger = evidence.riskKind === 'UNAUTHENTICATED_MCP_TRIGGER';
    return [add('ingress.v2', {
      authentication,
      authenticationState: trigger ? (authentication === 'none' ? 'NONE' : 'MISSING') : 'UNKNOWN',
      legacyAuthenticated: false,
    }, { kind: 'NODE', node: node.ref })];
  }
  return undefined;
}

/** The evidence class each v0.4.1 rule reports, matching `SAFE_FACT_EVIDENCE_MAPPINGS_V2`. */
export function v3EvidenceClass(ruleId: string): 'CONFIGURATION' | 'POTENTIAL_DATAFLOW' | undefined {
  if (ruleId === 'SSRF_INTERNAL_TARGET' || ruleId === 'MCP_SECURITY_RISK') return 'CONFIGURATION';
  if (ruleId === 'AI_FROM_AI_INJECTION') return 'POTENTIAL_DATAFLOW';
  return undefined;
}
