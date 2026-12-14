/**
 * The literal prose and fixed severity tables behind `policy/rule-metadata.ts`.
 *
 * Split out because the assembly module owns the invariant (one record per admitted rule, fail
 * fast) while this module owns the words. Keeping them apart is what lets both files stay inside
 * the 250-line source ceiling as the catalogue grows.
 *
 * Every body here is a reviewed literal, not generated text: `rule-metadata.test.ts` pins the v3
 * bodies against a written-out oracle, so a slip cannot ship silently.
 */
export type ExtraProseV3 = Readonly<{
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

/**
 * Prose for the rules that have no v1 template. The first four shipped in v0.4; the last three are
 * the v0.4.1 additions, owned only by `3.0.0` capabilities.
 */
export const V3_EXTRA_PROSE: readonly ExtraProseV3[] = [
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
  {
    id: 'SSRF_INTERNAL_TARGET',
    title: 'Static destination points at an internal or metadata address',
    shortDescription: 'Static destination points at an internal or metadata address',
    message: 'A configured URL targets a cloud metadata, loopback, or private-network address.',
    explanation:
      'A statically configured HTTP or MCP destination resolves to a cloud instance-metadata endpoint, a loopback address, or a private address range, including IPv4-mapped IPv6 and alternate numeric encodings of the same address.',
    why: 'Requests to instance metadata or internal services bypass the network boundary the workflow runs behind, and the response typically carries credentials or internal data that the workflow then handles as ordinary output.',
    possibleImpact:
      'Anyone able to influence that parameter, or any upstream data that reaches it, may read instance credentials, enumerate internal services, or reach administrative interfaces that are not exposed publicly.',
    remediation:
      'Point the request at a public endpoint, or add the internal host to an approved-domain list if the integration is intentional.',
    remediationSteps: [
      'Replace the internal or metadata destination with the intended public endpoint.',
      'If the internal integration is deliberate, list the host in the approved-domain configuration so the finding becomes an explicit approval rather than a silent gap.',
      'Keep egress filtering on the n8n host so metadata endpoints stay unreachable even if a workflow changes.',
    ],
  },
  {
    id: 'AI_FROM_AI_INJECTION',
    title: 'Model-controlled value reaches a dangerous tool parameter',
    shortDescription: 'Model-controlled value reaches a dangerous tool parameter',
    message: 'A $fromAI value is used directly in a command, query, code body, file path, or URL.',
    explanation:
      'A $fromAI(...) placeholder supplies the value of a parameter that is then interpreted as a SQL query, shell command, code body, file path, or outbound URL.',
    why: 'A $fromAI placeholder is filled from model output, and model output is influenced by anything the model read. Handing that value to an interpreter turns prompt injection into command, query, or path injection.',
    possibleImpact:
      'Content that reaches the model, including retrieved documents and tool results, may steer the agent into executing arbitrary queries, commands, or file operations under the workflow\'s credentials.',
    remediation:
      'Validate or allowlist the model-supplied value before it reaches an interpreter, or move the dangerous parameter out of the tool.',
    remediationSteps: [
      'Replace the $fromAI placeholder in the sink parameter with a fixed value or a value from a reviewed, validated field.',
      'If the model must choose, constrain it to an enumerated allowlist and reject anything outside it before the sink runs.',
      'Add a human approval gate on the path between the agent and the sink.',
    ],
  },
  {
    id: 'MCP_SECURITY_RISK',
    title: 'MCP surface is unauthenticated, cleartext, or carries injected instructions',
    shortDescription: 'MCP surface is unauthenticated, cleartext, or carries injected instructions',
    message: 'An MCP trigger, endpoint, or tool description is exposed without an adequate control.',
    explanation:
      'The MCP analyzer found an MCP trigger with no authentication, an MCP client endpoint that is cleartext or unauthenticated, or a tool description containing instruction-injection markers.',
    why: 'MCP servers expose tool definitions and execution to a model. Unauthenticated triggers accept calls from anyone who can reach them, cleartext endpoints expose tool traffic, and a poisoned description is an instruction channel into the agent.',
    possibleImpact:
      'An external caller may invoke MCP tools directly, intercept tool traffic, or use a poisoned description to redirect the agent into unintended actions.',
    remediation:
      'Require authentication on every MCP trigger and endpoint, use HTTPS for remote endpoints, and review tool descriptions as untrusted input.',
    remediationSteps: [
      'Set authentication on the MCP trigger and on every remote MCP client endpoint.',
      'Use an HTTPS endpoint for any MCP server that is not on the local host.',
      'Review or remove tool descriptions that contain instruction-like text, and treat tool descriptions as data rather than instructions.',
    ],
  },
];

/**
 * Fixed CVSS-style base scores. Deliberately a hand-set table, not a computation: a derived
 * number would drift silently whenever a severity band moved, and these strings are published in
 * machine-readable output where a change is a contract change.
 */
export const SECURITY_SEVERITY: Readonly<Record<string, string>> = Object.freeze({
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
  // v0.4.1. IMDS reads are a credential-exfiltration primitive, so the published score is high
  // even though the catalogue severity is HIGH; `strict@3.0.0` raises the reported severity.
  SSRF_INTERNAL_TARGET: '9.1',
  AI_FROM_AI_INJECTION: '8.6',
  MCP_SECURITY_RISK: '8.2',
});
