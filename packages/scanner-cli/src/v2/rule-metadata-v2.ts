import { FIELD_FLOW_REQUIRED_PROPERTIES_V1 } from '@hub/contracts/scanner-v2-field-flow';
import { CANONICAL_RULE_METADATA_V2 } from '@hub/scanner-core/policy/rule-metadata';

export type ProseV2 = Readonly<{
  title: string;
  message: string;
  explanation: string;
  whyItMatters: string;
  possibleImpact: string;
  remediation: string;
  remediationSteps: readonly string[];
}>;

const CODE_EVIDENCE = Object.freeze(['indicator', 'member', 'start', 'end']);
const TAINT_EVIDENCE = Object.freeze([...FIELD_FLOW_REQUIRED_PROPERTIES_V1['dataflow.summary.v3'], 'propertyPath']);

export const RULE_EVIDENCE_V2: Readonly<Record<string, readonly string[]>> = Object.freeze({
  N8N_EXECUTE_COMMAND: Object.freeze(['nodeType']),
  N8N_CODE_NODE: Object.freeze(['nodeType']),
  RAW_AUTH_HEADER: Object.freeze(['header', 'literalValue']),
  RAW_SECRET_INDICATOR: Object.freeze(['parameterPath', 'secretKind', 'indicator', 'hasLiteralValue']),
  UNAPPROVED_DOMAIN: Object.freeze(['hostname']),
  UNKNOWN_NODE_PACKAGE: Object.freeze(['nodeType', 'nodePackage']),
  WEBHOOK_EXPOSURE: Object.freeze(['authentication']),
  JAVASCRIPT_DYNAMIC_EXECUTION: CODE_EVIDENCE,
  PYTHON_DYNAMIC_EXECUTION: CODE_EVIDENCE,
  TAINTED_COMMAND: TAINT_EVIDENCE,
  TAINTED_SQL_QUERY: TAINT_EVIDENCE,
  TAINTED_REQUEST_URL: TAINT_EVIDENCE,
  TAINTED_FILE_PATH: TAINT_EVIDENCE,
  TAINTED_CODE_INPUT: TAINT_EVIDENCE,
  TAINTED_REQUEST_HEADER: TAINT_EVIDENCE,
  TAINTED_AI_PROMPT: TAINT_EVIDENCE,
  AI_AGENT_UNGATED_TOOL: Object.freeze(['toolCount', 'contextCount', 'taintLabels', 'humanGatePresent', 'humanGateDominates']),
  EXPRESSION_SANDBOX_ESCAPE: CODE_EVIDENCE,
  EXPRESSION_ENV_EXPOSURE: CODE_EVIDENCE,
  AGENT_EGRESS_UNRESTRICTED: Object.freeze(['capabilities', 'toolCount', 'contextCount']),
  UNAUTHENTICATED_TRIGGER_TO_SINK: Object.freeze([
    'flowKind',
    'sink',
    'sourceNodeId',
    'sourceNodeName',
    'taintLabels',
    'humanGatePresent',
    'humanGateDominates',
  ]),
  // v0.4.1. The evidence keys the collectors publish on the finding itself, in report order.
  SSRF_INTERNAL_TARGET: Object.freeze(['parameterPath', 'targetClass', 'hostname', 'approved', 'scheme']),
  AI_FROM_AI_INJECTION: Object.freeze(['parameterPath', 'sinkKind', 'expression']),
  MCP_SECURITY_RISK: Object.freeze(['riskKind', 'parameterPath', 'authentication']),
});

/**
 * Prose projected from the canonical metadata authority in `@hub/scanner-core`. The four v3 rules
 * used to be restated here, so the CLI report and the browser report could disagree about the same
 * finding while both claimed to describe the same rule.
 */
export const RULE_PROSE_V2: Readonly<Record<string, ProseV2>> = Object.freeze(
  Object.fromEntries(CANONICAL_RULE_METADATA_V2.map((entry): readonly [string, ProseV2] => [
    entry.id,
    Object.freeze({
      title: entry.title,
      message: entry.messageTemplate,
      explanation: entry.explanation,
      whyItMatters: entry.why,
      possibleImpact: entry.possibleImpact,
      remediation: entry.remediation,
      remediationSteps: Object.freeze([...entry.remediationSteps]),
    }),
  ])),
);
