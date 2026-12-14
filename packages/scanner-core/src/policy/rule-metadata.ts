import { V1_RULE_TEMPLATES } from '../compat/v1-registry';
import { sarifHelpUriFor } from '../report/sarif-tags';
import { betaHardenedRuleCatalog, type RuleCatalogEntry } from './rule-catalog';

/**
 * The single source of rule prose, taxonomy, and reporting metadata for every admitted rule.
 *
 * Before this module the same rule id carried its title in one of six places and its severity
 * score in none, so a browser report and a CLI SARIF file could disagree about the same finding.
 * Everything here is derived mechanically from the admitted catalogue plus the two prose
 * authorities that already existed, and every record is frozen: a consumer that needs a different
 * wording is changing policy, not formatting.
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

/**
 * Prose for the four v3 report-only rules, which have no v1 template.
 *
 * Copied verbatim from the CLI's former `EXTRA_PROSE` when packet 1A created this module. Packet 1D
 * then deleted that CLI copy, so these literals are now the only transcription of the four v3
 * bodies; `rule-metadata.test.ts` pins them against a written-out oracle so a slip cannot ship.
 */
type ExtraProseV3 = Readonly<{
  id: string;
  title: string;
  shortDescription: string;
  message: string;
  explanation: string;
  why: string;
  possibleImpact: string;
  remediation: string;
  remediationSteps: readonly string[];
}>;

const V3_EXTRA_PROSE: readonly ExtraProseV3[] = [
  {
    id: 'EXPRESSION_SANDBOX_ESCAPE',
    title: 'Expression attempts to escape the n8n sandbox',
    shortDescription: 'Expression attempts to escape the n8n sandbox',
    message: 'This expression references code evaluation, constructor chains, or Node runtime internals.',
    explanation:
      'The expression analyzer detected dynamic evaluation, prototype or constructor-chain traversal, or module and process access inside an n8n expression parameter.',
    why: 'Dynamic evaluation, constructor-chain access, or Node module and process references inside n8n expressions can break out of expression evaluation into arbitrary host or worker code execution.',
    possibleImpact:
      'A crafted workflow expression or upstream payload may execute arbitrary JavaScript in the n8n worker process outside normal expression sandboxing.',
    remediation: 'Remove dynamic evaluation, constructor escapes, and process or module access from n8n expressions.',
    remediationSteps: [
      'Remove eval(), Function(), constructor-chain calls, require(), and process references from {{ ... }} expressions.',
      'Use declarative n8n nodes (Edit Fields, Set, Item Lists) or reviewed Code nodes instead.',
    ],
  },
  {
    id: 'EXPRESSION_ENV_EXPOSURE',
    title: 'Expression accesses environment variables or runtime secrets',
    shortDescription: 'Expression accesses environment variables or runtime secrets',
    message: 'This expression reads $env, $secrets, or process environment variables directly.',
    explanation:
      'The expression analyzer found direct reads of $env, $secrets, or process.env inside an n8n expression parameter rather than managed credential references.',
    why: 'Reading $env, $secrets, or process.env directly inside expressions can expose runtime credentials or environment configuration through node outputs, logs, or outbound requests.',
    possibleImpact:
      'Runtime environment secrets may leak into execution history, HTTP payloads, logs, or downstream integrations.',
    remediation: 'Use managed n8n credentials instead of reading $env, $secrets, or process.env in expressions.',
    remediationSteps: [
      'Move credentials into n8n managed credential entries rather than referencing $env or $secrets in parameters.',
      'Ensure outbound requests and logs cannot reflect environment values.',
    ],
  },
  {
    id: 'AGENT_EGRESS_UNRESTRICTED',
    title: 'AI agent has unrestricted external egress capability',
    shortDescription: 'AI agent has unrestricted external egress capability',
    message: 'This AI agent holds unconstrained HTTP or execution tools without strict egress bounds.',
    explanation:
      'The agentic-control analyzer determined that an autonomous AI agent is connected to external request or execution tools whose destinations are not restricted or human-gated.',
    why: 'Prompt injection or untrusted input can steer an autonomous agent to exfiltrate workflow data or trigger arbitrary outbound requests when tool destinations are unconstrained.',
    possibleImpact:
      'An attacker influencing model context or tool arguments could exfiltrate data or probe internal services through agent-invoked tools.',
    remediation:
      'Restrict agent HTTP tool URLs to an approved domain allowlist or add a human approval gate on every path.',
    remediationSteps: [
      'Constrain HTTP tool destinations to static URLs within an approved domain allowlist.',
      'Place a Wait (form) or sendAndWait human approval gate on every execution path into the agent.',
      'Remove arbitrary code, SSH, or command execution tools from autonomous agents where not strictly required.',
    ],
  },
  {
    id: 'UNAUTHENTICATED_TRIGGER_TO_SINK',
    title: 'Unauthenticated external trigger reaches a privileged sink',
    shortDescription: 'Unauthenticated external trigger reaches a privileged sink',
    message: 'An unauthenticated inbound trigger reaches a privileged sink without a human gate.',
    explanation:
      'Graph reachability analysis found an execution path from an unauthenticated webhook, form, or chat trigger to a command, SQL, file, code, agent, or HTTP sink with no dominating approval gate.',
    why: 'External callers can invoke high-privilege command, code, SQL, file-write, agent, or dynamic HTTP operations directly without authentication or human review.',
    possibleImpact:
      'Unauthenticated external callers may trigger sensitive side effects, execute privileged operations, or manipulate downstream services.',
    remediation:
      'Require authentication on the external trigger or enforce a human-approval gate on every path before the sink.',
    remediationSteps: [
      'Enable authentication (headerAuth, basicAuth, jwtAuth, or n8nUserAuth) on the external webhook, form, or chat trigger.',
      'Or place a Wait (form) or sendAndWait approval node on every execution path reaching the privileged sink.',
      'Restrict privileged sinks or replace dynamic expressions with validated allowlists.',
    ],
  },
];

/**
 * Fixed CVSS-style base scores. Deliberately a hand-set table, not a computation: a derived
 * number would drift silently whenever a severity band moved, and these strings are published in
 * machine-readable output where a change is a contract change.
 */
const SECURITY_SEVERITY: Readonly<Record<string, string>> = Object.freeze({
  N8N_EXECUTE_COMMAND: '9.8',
  N8N_CODE_NODE: '5.3',
  RAW_AUTH_HEADER: '8.1',
  RAW_SECRET_INDICATOR: '9.1',
  UNAPPROVED_DOMAIN: '4.3',
  UNKNOWN_NODE_PACKAGE: '3.1',
  WEBHOOK_EXPOSURE: '7.5',
  JAVASCRIPT_DYNAMIC_EXECUTION: '8.8',
  PYTHON_DYNAMIC_EXECUTION: '8.8',
  EXPRESSION_SANDBOX_ESCAPE: '9.9',
  EXPRESSION_ENV_EXPOSURE: '7.5',
  UNAUTHENTICATED_TRIGGER_TO_SINK: '9.8',
  TAINTED_COMMAND: '9.8',
  TAINTED_SQL_QUERY: '9.1',
  TAINTED_REQUEST_URL: '8.6',
  TAINTED_FILE_PATH: '7.5',
  TAINTED_CODE_INPUT: '9.1',
  TAINTED_REQUEST_HEADER: '6.1',
  TAINTED_AI_PROMPT: '6.5',
  AI_AGENT_UNGATED_TOOL: '7.1',
  AGENT_EGRESS_UNRESTRICTED: '8.2',
});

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
