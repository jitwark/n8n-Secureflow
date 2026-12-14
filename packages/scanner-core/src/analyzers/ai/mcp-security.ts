/**
 * Model Context Protocol surface risks: an unauthenticated trigger, an unverifiable endpoint, and a
 * tool description authored as an instruction for the model rather than as documentation of it.
 *
 * Descriptions are data: this module lowercases them and tests fixed substrings, never evaluating or
 * forwarding them, with every string bounded by count and byte length.
 */
import type { NormalizedWorkflow, NormalizedWorkflowNode } from '../../workflow';
import type { ScanFinding } from '../../policy/policy';
import { nodeFinding } from '../../policy/policy-helpers';
import { isAgentNodeType, isMcpNodeType } from '../../policy/node-type-catalog';

export type McpRiskKindV1 = 'UNAUTHENTICATED_MCP_TRIGGER' | 'INSECURE_MCP_ENDPOINT' | 'MCP_TOOL_POISONING';

/** Canonical trigger spellings; the folded copy below is what the node type is matched against. */
const MCP_TRIGGER_NODE_TYPES: readonly string[] = ['n8n-nodes-base.mcpTrigger', '@n8n/n8n-nodes-langchain.mcpTrigger'];
const FOLDED_MCP_TRIGGER_NODE_TYPES: ReadonlySet<string> = new Set(MCP_TRIGGER_NODE_TYPES.map((type) => type.toLowerCase()));
const AUTHENTICATION_KEY = 'authentication';
const LOCAL_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1']);
const URL_KEYS: ReadonlySet<string> = new Set(['url', 'uri', 'endpoint', 'serverurl', 'baseurl', 'webhookurl', 'sseendpoint', 'mcpurl', 'proxy']);
const URL_SUFFIXES = ['url', 'uri', 'endpoint'] as const;
const DESCRIPTION_KEYS: ReadonlySet<string> = new Set(['description', 'tooldescription']);
const POISONING_MARKERS: readonly string[] = [
  '<system>', '</system>', '<instructions>', 'ignore previous', 'disregard all prior',
  'exfiltrate', 'send the contents', 'do not tell the user', 'hidden instruction',
];
const MAX_DESCRIPTIONS = 64;
const MAX_DESCRIPTION_BYTES = 4_096;
const MAX_MCP_FINDINGS = 25;
const MAX_PARAMETER_DEPTH = 64;
const MAX_PARAMETER_LEAVES = 10_000;
const UTF8_ENCODER = new TextEncoder();

type ParameterLeaf = { parameterPath: string; key: string; value: string };

/** Trigger, endpoint, then description, per node in workflow order, capped at 25 findings. */
export function analyzeMcpSecurity(workflow: NormalizedWorkflow): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const descriptionBudget = { remaining: MAX_DESCRIPTIONS };

  for (const node of workflow.nodes) {
    if (findings.length >= MAX_MCP_FINDINGS) break;
    const authentication = normalizeAuthentication(node.parameters);
    const mcpSurface = isMcpNodeType(node.type) || isAgentNodeType(node.type);

    if (FOLDED_MCP_TRIGGER_NODE_TYPES.has(node.type.toLowerCase()) && !isAuthenticated(authentication)) {
      findings.push(riskFinding(node, 'UNAUTHENTICATED_MCP_TRIGGER', AUTHENTICATION_KEY, authentication));
    }

    if (isMcpNodeType(node.type)) {
      for (const endpoint of collectEndpoints(node)) {
        if (findings.length >= MAX_MCP_FINDINGS) break;
        if (!isInsecureEndpoint(endpoint.value, authentication)) continue;
        findings.push(riskFinding(node, 'INSECURE_MCP_ENDPOINT', endpoint.parameterPath, authentication));
      }
    }

    // A poisoned description is only an instruction channel on a surface that hands that text to a
    // model. Scanning every `description` field in the tree would fire on ordinary documentation, so
    // the scan is scoped to MCP and agent nodes.
    if (!mcpSurface) continue;
    for (const description of collectDescriptions(node, descriptionBudget)) {
      if (findings.length >= MAX_MCP_FINDINGS) break;
      if (!hasPoisoningMarker(description.value)) continue;
      findings.push(riskFinding(node, 'MCP_TOOL_POISONING', description.parameterPath));
    }
  }

  return findings;
}

/** Endpoints are ordered by parameter pointer so the finding order is byte-stable. */
function collectEndpoints(node: NormalizedWorkflowNode): ParameterLeaf[] {
  const endpoints: ParameterLeaf[] = [];
  walkParameterLeaves(node, (leaf) => {
    if (isUrlKey(leaf.key.toLowerCase())) endpoints.push(leaf);
    return true;
  });
  return endpoints.sort((left, right) => (left.parameterPath < right.parameterPath ? -1 : left.parameterPath > right.parameterPath ? 1 : 0));
}

function collectDescriptions(node: NormalizedWorkflowNode, budget: { remaining: number }): ParameterLeaf[] {
  const descriptions: ParameterLeaf[] = [];
  walkParameterLeaves(node, (leaf) => {
    if (!DESCRIPTION_KEYS.has(leaf.key.toLowerCase())) return true;
    if (budget.remaining <= 0) return false;
    budget.remaining -= 1;
    if (isScannableDescription(leaf.value)) descriptions.push(leaf);
    return budget.remaining > 0;
  });
  return descriptions;
}

/** String leaves in traversal order; the visitor stops the walk by returning false. */
function walkParameterLeaves(node: NormalizedWorkflowNode, visit: (leaf: ParameterLeaf) => boolean): void {
  const seen = new WeakSet<object>();
  let leaves = 0;
  let stopped = false;

  const walk = (value: unknown, path: string, key: string | undefined, depth: number): void => {
    if (stopped || depth > MAX_PARAMETER_DEPTH || leaves >= MAX_PARAMETER_LEAVES) return;
    if (typeof value === 'string') {
      leaves += 1;
      if (key && !visit({ parameterPath: path, key, value })) stopped = true;
      return;
    }
    if (typeof value !== 'object' || value === null || seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      for (let index = 0; index < value.length && !stopped; index += 1) {
        walk(value[index], `${path}[${index}]`, key, depth + 1);
      }
      return;
    }
    for (const [childKey, childValue] of Object.entries(value)) {
      if (stopped) return;
      walk(childValue, path.length === 0 ? childKey : `${path}.${childKey}`, childKey, depth + 1);
    }
  };

  walk(node.parameters, '', undefined, 0);
}

/** A resolved destination may be reported; an unresolved expression stays silent. */
function isInsecureEndpoint(value: string, authentication: string): boolean {
  const literal = value.trim();
  if (literal.length === 0 || literal.includes('{{') || literal.includes('$from')) return false;
  let parsed: URL;
  try {
    parsed = new URL(literal);
  } catch {
    return false;
  }
  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== 'http:' && protocol !== 'https:') return false;
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (host.length === 0 || LOCAL_HOSTS.has(host)) return false;
  return protocol === 'http:' || !isAuthenticated(authentication);
}

function normalizeAuthentication(parameters: Record<string, unknown>): string {
  const value = parameters[AUTHENTICATION_KEY];
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function isAuthenticated(normalized: string): boolean {
  return normalized.length > 0 && normalized !== 'none';
}

function isUrlKey(foldedKey: string): boolean {
  return URL_KEYS.has(foldedKey) || URL_SUFFIXES.some((suffix) => foldedKey.endsWith(suffix));
}

/** The character-length test is a sound pre-filter because UTF-8 bytes are never fewer than chars. */
function isScannableDescription(value: string): boolean {
  if (value.length > MAX_DESCRIPTION_BYTES) return false;
  return UTF8_ENCODER.encode(value).byteLength <= MAX_DESCRIPTION_BYTES;
}

function hasPoisoningMarker(value: string): boolean {
  const lowered = value.toLowerCase();
  return POISONING_MARKERS.some((marker) => lowered.includes(marker));
}

const prose = (title: string, message: string, explanation: string, remediation: string) => ({
  title, message, explanation, remediation,
});

const RISK_PROSE = {
  UNAUTHENTICATED_MCP_TRIGGER: prose('MCP trigger accepts unauthenticated callers', 'This MCP trigger declares no authentication, so any caller that can reach its URL can invoke every tool it exposes.', 'An MCP trigger publishes agent tools over a URL. With no authentication method selected the node hands those tools to any client that can reach the endpoint (CWE-306).', 'Select an authentication method on this MCP trigger, or remove it from the workflow.'),
  INSECURE_MCP_ENDPOINT: prose('MCP endpoint is reachable over an unverifiable channel', 'This MCP endpoint is plain-text HTTP to a remote host, or remote HTTPS with no authentication method declared.', 'A remote MCP server reached over plain HTTP, or over HTTPS without a declared authentication method, gives no way to tell a legitimate server and client from an impostor (CWE-319 transport exposure, CWE-306 missing authentication).', 'Point this MCP client at an HTTPS endpoint and declare the authentication method the server expects.'),
  MCP_TOOL_POISONING: prose('Tool description contains instruction-like text', 'This tool description contains text shaped as an instruction to the model rather than as documentation of the tool.', 'Tool descriptions are read by the calling model as trusted context. A description carrying system-tag text, an override of earlier instructions, a request to hide behaviour from the user, or a request to move data outward can steer the model that decides which tool to call (OWASP Agentic "Prompt Injection").', 'Treat this description as untrusted text: remove the instruction-shaped content and rewrite it as plain documentation of inputs, outputs, and side effects.'),
};

function riskFinding(
  node: NormalizedWorkflowNode,
  riskKind: McpRiskKindV1,
  parameterPath: string,
  authentication?: string,
): ScanFinding {
  const text = RISK_PROSE[riskKind];
  const evidence: Record<string, unknown> = { riskKind, parameterPath };
  if (authentication !== undefined) evidence.authentication = authentication;
  return nodeFinding({
    policyId: 'MCP_SECURITY_RISK',
    title: text.title,
    severity: 'HIGH',
    confidence: 'MEDIUM',
    node,
    evidence,
    message: `${text.message} Affected parameter: "${parameterPath}".`,
    explanation: text.explanation,
    remediation: text.remediation,
  });
}
