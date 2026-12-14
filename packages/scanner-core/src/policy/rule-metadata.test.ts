import { describe, expect, it } from 'vitest';
import { getSarifRuleMeta } from '../report/sarif-v2/rule-authority-v2';
import { betaHardenedRuleCatalog } from './rule-catalog';
import {
  CANONICAL_RULE_METADATA_V2,
  ruleMetadataV2,
  sarifLevelForRuleV2,
  securitySeverityForRuleV2,
} from './rule-metadata';

/** The admitted hardened profile order, written out so a silent reorder fails loudly. */
const EXPECTED_IDS = [
  'N8N_EXECUTE_COMMAND',
  'N8N_CODE_NODE',
  'RAW_AUTH_HEADER',
  'RAW_SECRET_INDICATOR',
  'UNAPPROVED_DOMAIN',
  'UNKNOWN_NODE_PACKAGE',
  'WEBHOOK_EXPOSURE',
  'JAVASCRIPT_DYNAMIC_EXECUTION',
  'PYTHON_DYNAMIC_EXECUTION',
  'TAINTED_COMMAND',
  'TAINTED_SQL_QUERY',
  'TAINTED_REQUEST_URL',
  'TAINTED_FILE_PATH',
  'TAINTED_CODE_INPUT',
  'TAINTED_REQUEST_HEADER',
  'TAINTED_AI_PROMPT',
  'AI_AGENT_UNGATED_TOOL',
  'EXPRESSION_SANDBOX_ESCAPE',
  'EXPRESSION_ENV_EXPOSURE',
  'AGENT_EGRESS_UNRESTRICTED',
  'UNAUTHENTICATED_TRIGGER_TO_SINK',
  'SSRF_INTERNAL_TARGET',
  'AI_FROM_AI_INJECTION',
  'MCP_SECURITY_RISK',
] as const;

const SECURITY_SEVERITY_PATTERN = /^(?:10\.0|[0-9]\.[0-9])$/;
const LEVELS = ['error', 'warning', 'note'];
const PRECISIONS = ['very-high', 'high', 'medium', 'low'];

describe('CANONICAL_RULE_METADATA_V2 coverage', () => {
  it('covers every admitted hardened rule id and invents none', () => {
    const catalogIds = betaHardenedRuleCatalog.map((rule) => rule.policyId);
    const metadataIds = CANONICAL_RULE_METADATA_V2.map((rule) => rule.id);

    expect(CANONICAL_RULE_METADATA_V2).toHaveLength(24);
    expect({
      missing: catalogIds.filter((id) => !metadataIds.includes(id)),
      orphans: metadataIds.filter((id) => !catalogIds.includes(id)),
      duplicates: metadataIds.filter((id, index) => metadataIds.indexOf(id) !== index),
    }).toEqual({ missing: [], orphans: [], duplicates: [] });
    expect([...metadataIds].sort()).toEqual([...catalogIds].sort());
  });

  it('preserves the catalogue order exactly', () => {
    expect(CANONICAL_RULE_METADATA_V2.map((rule) => rule.id)).toEqual([...EXPECTED_IDS]);
  });
});

describe('CANONICAL_RULE_METADATA_V2 record shape', () => {
  it('gives every rule a well-formed, non-empty record', () => {
    for (const rule of CANONICAL_RULE_METADATA_V2) {
      const label = rule.id;
      expect(rule.securitySeverity, `${label} securitySeverity is not X.Y`).toMatch(SECURITY_SEVERITY_PATTERN);
      const score = Number(rule.securitySeverity);
      expect(Number.isFinite(score), `${label} securitySeverity is not numeric`).toBe(true);
      expect(score, `${label} securitySeverity is outside 0..10`).toBeGreaterThanOrEqual(0);
      expect(score, `${label} securitySeverity is outside 0..10`).toBeLessThanOrEqual(10);

      expect(rule.title.trim().length, `${label} title is empty`).toBeGreaterThan(0);
      expect(rule.shortDescription.trim().length, `${label} shortDescription is empty`).toBeGreaterThan(0);
      expect(rule.messageTemplate.trim().length, `${label} messageTemplate is empty`).toBeGreaterThan(0);
      expect(rule.explanation.trim().length, `${label} explanation is empty`).toBeGreaterThan(0);
      expect(rule.why.trim().length, `${label} why is empty`).toBeGreaterThan(0);
      expect(rule.possibleImpact.trim().length, `${label} possibleImpact is empty`).toBeGreaterThan(0);
      expect(rule.remediation.trim().length, `${label} remediation is empty`).toBeGreaterThan(0);
      // A one-line message and a paragraph explanation are different registers; equal lengths
      // would mean one was copy-pasted into the other's slot.
      expect(
        rule.explanation.length,
        `${label} explanation is not longer than messageTemplate`,
      ).toBeGreaterThan(rule.messageTemplate.length);
      expect(
        rule.possibleImpact,
        `${label} possibleImpact repeats the message`,
      ).not.toBe(rule.messageTemplate);

      expect(rule.remediationSteps.length, `${label} has no remediation steps`).toBeGreaterThanOrEqual(1);
      for (const step of rule.remediationSteps) {
        expect(step.trim().length, `${label} has an empty remediation step`).toBeGreaterThan(0);
      }

      expect(LEVELS, `${label} defaultLevel is not a SARIF level`).toContain(rule.defaultLevel);
      expect(PRECISIONS, `${label} precision is not a known value`).toContain(rule.precision);
      expect(rule.precision, `${label} claims very-high precision with no measurement`).not.toBe('very-high');
      expect(rule.helpUri.startsWith('https://'), `${label} helpUri is not an https URL`).toBe(true);
    }
  });

  it('freezes the array, every record, and every nested list', () => {
    expect(Object.isFrozen(CANONICAL_RULE_METADATA_V2)).toBe(true);
    for (const rule of CANONICAL_RULE_METADATA_V2) {
      expect(Object.isFrozen(rule), `${rule.id} record is mutable`).toBe(true);
      expect(Object.isFrozen(rule.remediationSteps), `${rule.id} remediationSteps is mutable`).toBe(true);
      expect(Object.isFrozen(rule.cweIds), `${rule.id} cweIds is mutable`).toBe(true);
      expect(Object.isFrozen(rule.owaspAgentic), `${rule.id} owaspAgentic is mutable`).toBe(true);
    }
  });
});

describe('CANONICAL_RULE_METADATA_V2 taxonomy', () => {
  it('carries a CWE for every rule except the reviewed UNAPPROVED_DOMAIN exception', () => {
    for (const rule of CANONICAL_RULE_METADATA_V2) {
      if (rule.id === 'UNAPPROVED_DOMAIN') {
        expect(rule.cweIds, 'UNAPPROVED_DOMAIN must stay unmapped').toEqual([]);
        continue;
      }
      expect(rule.cweIds.length, `${rule.id} has no CWE mapping`).toBeGreaterThan(0);
      for (const cweId of rule.cweIds) expect(cweId, `${rule.id} has a malformed CWE id`).toMatch(/^CWE-\d+$/);
    }
  });

  it('carries an OWASP Agentic tag only for the three agentic rules', () => {
    const agentic = CANONICAL_RULE_METADATA_V2.filter((rule) => rule.owaspAgentic.length > 0).map((rule) => rule.id);
    expect(agentic).toEqual(['TAINTED_AI_PROMPT', 'AI_AGENT_UNGATED_TOOL', 'AGENT_EGRESS_UNRESTRICTED', 'AI_FROM_AI_INJECTION', 'MCP_SECURITY_RISK']);
  });
});

describe('rule metadata lookup', () => {
  it('returns undefined for an unknown id or a differently-cased id', () => {
    expect(ruleMetadataV2('NOT_A_RULE')).toBeUndefined();
    expect(ruleMetadataV2('n8n_execute_command')).toBeUndefined();
    expect(ruleMetadataV2('')).toBeUndefined();
  });

  it('resolves a known id to the same frozen record', () => {
    const rule = ruleMetadataV2('N8N_EXECUTE_COMMAND');
    expect(rule).toBe(CANONICAL_RULE_METADATA_V2[0]);
    expect(rule?.title.length).toBeGreaterThan(0);
  });
});

describe('SARIF level and security severity projection', () => {
  it('derives the SARIF level from catalogue severity', () => {
    expect(sarifLevelForRuleV2('N8N_EXECUTE_COMMAND')).toBe('error');
    expect(sarifLevelForRuleV2('N8N_CODE_NODE')).toBe('note');
    expect(sarifLevelForRuleV2('WEBHOOK_EXPOSURE')).toBe('warning');
  });

  it('reports the fixed security severity score', () => {
    expect(securitySeverityForRuleV2('EXPRESSION_SANDBOX_ESCAPE')).toBe('9.9');
    expect(securitySeverityForRuleV2('UNKNOWN_NODE_PACKAGE')).toBe('3.1');
  });

  it('degrades unknown rules to warning and 0.0, never error', () => {
    expect(sarifLevelForRuleV2('NOT_A_RULE')).toBe('warning');
    expect(securitySeverityForRuleV2('NOT_A_RULE')).toBe('0.0');
    expect(sarifLevelForRuleV2('')).toBe('warning');
    expect(securitySeverityForRuleV2('')).toBe('0.0');
  });
});

describe('determinism', () => {
  it('serializes identically across evaluations without clock or randomness', () => {
    const first = JSON.stringify(CANONICAL_RULE_METADATA_V2);
    const second = JSON.stringify([...CANONICAL_RULE_METADATA_V2]);
    expect(second).toBe(first);
    expect(first).toBe(JSON.stringify(CANONICAL_RULE_METADATA_V2));
    expect(first.includes('undefined')).toBe(false);
  });
});

describe('v3 prose is pinned to a literal oracle', () => {
  // The oracle is written out here on purpose. Every consumer now projects from
  // `CANONICAL_RULE_METADATA_V2`, so comparing the table with a consumer proves only that the
  // projection runs. These literals are the transcription record for the four v3 rules.
  const V3_LITERALS = [
    {
      id: 'EXPRESSION_SANDBOX_ESCAPE',
      title: 'Expression attempts to escape the n8n sandbox',
      messageTemplate: 'This expression references code evaluation, constructor chains, or Node runtime internals.',
      explanation: 'The expression analyzer detected dynamic evaluation, prototype or constructor-chain traversal, or module and process access inside an n8n expression parameter.',
      why: 'Dynamic evaluation, constructor-chain access, or Node module and process references inside n8n expressions can break out of expression evaluation into arbitrary host or worker code execution.',
      possibleImpact: 'A crafted workflow expression or upstream payload may execute arbitrary JavaScript in the n8n worker process outside normal expression sandboxing.',
      remediation: 'Remove dynamic evaluation, constructor escapes, and process or module access from n8n expressions.',
      remediationSteps: [
        'Remove eval(), Function(), constructor-chain calls, require(), and process references from {{ ... }} expressions.',
        'Use declarative n8n nodes (Edit Fields, Set, Item Lists) or reviewed Code nodes instead.',
      ],
      securitySeverity: '9.9',
      defaultLevel: 'error' as const,
    },
    {
      id: 'EXPRESSION_ENV_EXPOSURE',
      title: 'Expression accesses environment variables or runtime secrets',
      messageTemplate: 'This expression reads $env, $secrets, or process environment variables directly.',
      explanation: 'The expression analyzer found direct reads of $env, $secrets, or process.env inside an n8n expression parameter rather than managed credential references.',
      why: 'Reading $env, $secrets, or process.env directly inside expressions can expose runtime credentials or environment configuration through node outputs, logs, or outbound requests.',
      possibleImpact: 'Runtime environment secrets may leak into execution history, HTTP payloads, logs, or downstream integrations.',
      remediation: 'Use managed n8n credentials instead of reading $env, $secrets, or process.env in expressions.',
      remediationSteps: [
        'Move credentials into n8n managed credential entries rather than referencing $env or $secrets in parameters.',
        'Ensure outbound requests and logs cannot reflect environment values.',
      ],
      securitySeverity: '7.5',
      defaultLevel: 'error' as const,
    },
    {
      id: 'AGENT_EGRESS_UNRESTRICTED',
      title: 'AI agent has unrestricted external egress capability',
      messageTemplate: 'This AI agent holds unconstrained HTTP or execution tools without strict egress bounds.',
      explanation: 'The agentic-control analyzer determined that an autonomous AI agent is connected to external request or execution tools whose destinations are not restricted or human-gated.',
      why: 'Prompt injection or untrusted input can steer an autonomous agent to exfiltrate workflow data or trigger arbitrary outbound requests when tool destinations are unconstrained.',
      possibleImpact: 'An attacker influencing model context or tool arguments could exfiltrate data or probe internal services through agent-invoked tools.',
      remediation: 'Restrict agent HTTP tool URLs to an approved domain allowlist or add a human approval gate on every path.',
      remediationSteps: [
        'Constrain HTTP tool destinations to static URLs within an approved domain allowlist.',
        'Place a Wait (form) or sendAndWait human approval gate on every execution path into the agent.',
        'Remove arbitrary code, SSH, or command execution tools from autonomous agents where not strictly required.',
      ],
      securitySeverity: '8.2',
      defaultLevel: 'error' as const,
    },
    {
      id: 'UNAUTHENTICATED_TRIGGER_TO_SINK',
      title: 'Unauthenticated external trigger reaches a privileged sink',
      messageTemplate: 'An unauthenticated inbound trigger reaches a privileged sink without a human gate.',
      explanation: 'Graph reachability analysis found an execution path from an unauthenticated webhook, form, or chat trigger to a command, SQL, file, code, agent, or HTTP sink with no dominating approval gate.',
      why: 'External callers can invoke high-privilege command, code, SQL, file-write, agent, or dynamic HTTP operations directly without authentication or human review.',
      possibleImpact: 'Unauthenticated external callers may trigger sensitive side effects, execute privileged operations, or manipulate downstream services.',
      remediation: 'Require authentication on the external trigger or enforce a human-approval gate on every path before the sink.',
      remediationSteps: [
        'Enable authentication (headerAuth, basicAuth, jwtAuth, or n8nUserAuth) on the external webhook, form, or chat trigger.',
        'Or place a Wait (form) or sendAndWait approval node on every execution path reaching the privileged sink.',
        'Restrict privileged sinks or replace dynamic expressions with validated allowlists.',
      ],
      securitySeverity: '9.8',
      defaultLevel: 'error' as const,
    },
    {
      id: 'SSRF_INTERNAL_TARGET',
      title: 'Static destination points at an internal or metadata address',
      messageTemplate: 'A configured URL targets a cloud metadata, loopback, or private-network address.',
      explanation: 'A statically configured HTTP or MCP destination resolves to a cloud instance-metadata endpoint, a loopback address, or a private address range, including IPv4-mapped IPv6 and alternate numeric encodings of the same address.',
      why: 'Requests to instance metadata or internal services bypass the network boundary the workflow runs behind, and the response typically carries credentials or internal data that the workflow then handles as ordinary output.',
      possibleImpact: 'Anyone able to influence that parameter, or any upstream data that reaches it, may read instance credentials, enumerate internal services, or reach administrative interfaces that are not exposed publicly.',
      remediation: 'Point the request at a public endpoint, or add the internal host to an approved-domain list if the integration is intentional.',
      remediationSteps: [
        'Replace the internal or metadata destination with the intended public endpoint.',
        'If the internal integration is deliberate, list the host in the approved-domain configuration so the finding becomes an explicit approval rather than a silent gap.',
        'Keep egress filtering on the n8n host so metadata endpoints stay unreachable even if a workflow changes.',
      ],
      securitySeverity: '9.1',
      defaultLevel: 'error' as const,
    },
    {
      id: 'AI_FROM_AI_INJECTION',
      title: 'Model-controlled value reaches a dangerous tool parameter',
      messageTemplate: 'A $fromAI value is used directly in a command, query, code body, file path, or URL.',
      explanation: 'A $fromAI(...) placeholder supplies the value of a parameter that is then interpreted as a SQL query, shell command, code body, file path, or outbound URL.',
      why: 'A $fromAI placeholder is filled from model output, and model output is influenced by anything the model read. Handing that value to an interpreter turns prompt injection into command, query, or path injection.',
      possibleImpact: "Content that reaches the model, including retrieved documents and tool results, may steer the agent into executing arbitrary queries, commands, or file operations under the workflow's credentials.",
      remediation: 'Validate or allowlist the model-supplied value before it reaches an interpreter, or move the dangerous parameter out of the tool.',
      remediationSteps: [
        'Replace the $fromAI placeholder in the sink parameter with a fixed value or a value from a reviewed, validated field.',
        'If the model must choose, constrain it to an enumerated allowlist and reject anything outside it before the sink runs.',
        'Add a human approval gate on the path between the agent and the sink.',
      ],
      securitySeverity: '8.6',
      defaultLevel: 'error' as const,
    },
    {
      id: 'MCP_SECURITY_RISK',
      title: 'MCP surface is unauthenticated, cleartext, or carries injected instructions',
      messageTemplate: 'An MCP trigger, endpoint, or tool description is exposed without an adequate control.',
      explanation: 'The MCP analyzer found an MCP trigger with no authentication, an MCP client endpoint that is cleartext or unauthenticated, or a tool description containing instruction-injection markers.',
      why: 'MCP servers expose tool definitions and execution to a model. Unauthenticated triggers accept calls from anyone who can reach them, cleartext endpoints expose tool traffic, and a poisoned description is an instruction channel into the agent.',
      possibleImpact: 'An external caller may invoke MCP tools directly, intercept tool traffic, or use a poisoned description to redirect the agent into unintended actions.',
      remediation: 'Require authentication on every MCP trigger and endpoint, use HTTPS for remote endpoints, and review tool descriptions as untrusted input.',
      remediationSteps: [
        'Set authentication on the MCP trigger and on every remote MCP client endpoint.',
        'Use an HTTPS endpoint for any MCP server that is not on the local host.',
        'Review or remove tool descriptions that contain instruction-like text, and treat tool descriptions as data rather than instructions.',
      ],
      securitySeverity: '8.2',
      defaultLevel: 'error' as const,
    },
  ];

  it('matches the literal transcription for every v3 rule', () => {
    for (const expected of V3_LITERALS) {
      const actual = ruleMetadataV2(expected.id);
      expect(actual, `${expected.id} is missing from the canonical table`).toBeDefined();
      expect(actual!.title, `${expected.id} title`).toBe(expected.title);
      expect(actual!.messageTemplate, `${expected.id} message`).toBe(expected.messageTemplate);
      expect(actual!.explanation, `${expected.id} explanation`).toBe(expected.explanation);
      expect(actual!.why, `${expected.id} why`).toBe(expected.why);
      expect(actual!.possibleImpact, `${expected.id} possibleImpact`).toBe(expected.possibleImpact);
      expect(actual!.remediation, `${expected.id} remediation`).toBe(expected.remediation);
      expect([...actual!.remediationSteps], `${expected.id} remediationSteps`).toEqual(expected.remediationSteps);
      expect(actual!.securitySeverity, `${expected.id} securitySeverity`).toBe(expected.securitySeverity);
      expect(actual!.defaultLevel, `${expected.id} defaultLevel`).toBe(expected.defaultLevel);
    }
  });

  it('projects the pinned prose into the SARIF rule descriptor unchanged', () => {
    for (const expected of V3_LITERALS) {
      const emitted = getSarifRuleMeta(expected.id);
      expect(emitted, `${expected.id} has no SARIF descriptor`).toBeDefined();
      expect(emitted!.title).toBe(expected.title);
      expect(emitted!.message).toBe(expected.messageTemplate);
      expect(emitted!.explanation).toBe(expected.explanation);
      expect(emitted!.remediation).toBe(expected.remediation);
      expect(sarifLevelForRuleV2(expected.id)).toBe(expected.defaultLevel);
      expect(securitySeverityForRuleV2(expected.id)).toBe(expected.securitySeverity);
    }
  });
});
