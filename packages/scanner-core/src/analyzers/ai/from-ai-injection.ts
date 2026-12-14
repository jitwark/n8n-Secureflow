/**
 * `$fromAI()` injection into an execution sink.
 *
 * n8n's `$fromAI()` helper lets a model supply a parameter value at call time. On a pure prompt or
 * message field that is the intended use. On a SQL statement, a shell command, code, a URL, or a
 * filesystem path the model's output becomes an interpreter input, which is prompt injection
 * reaching an execution boundary (OWASP Agentic "Prompt Injection" / CWE-77).
 *
 * The rule is deliberately shallow: it reports that a model-controlled value reaches a sink, not
 * that a specific payload exists. Only the parameter pointer and the sink class are emitted; the
 * surrounding literal text never leaves this module.
 */
import type { NormalizedWorkflow, NormalizedWorkflowNode } from '../../workflow';
import type { ScanFinding } from '../../policy/policy';
import { nodeFinding } from '../../policy/policy-helpers';
import {
  isCodeNodeType,
  isCommandNodeType,
  isHttpEgressNodeType,
  isMcpNodeType,
  isSqlNodeType,
} from '../../policy/node-type-catalog';

export type FromAiSinkKindV1 = 'SQL' | 'COMMAND' | 'CODE' | 'PATH' | 'URL';

export const MAX_FROM_AI_FINDINGS = 25;

const MAX_PARAMETER_DEPTH = 64;
const MAX_PARAMETER_LEAVES = 10_000;
/** The invariant prefix of the n8n `$fromAI(` reference; only the `AI` letters fold case. */
const FROM_AI_PREFIX = '$from';
const FROM_AI_EXPRESSION = '$fromAI';

/** Parameter names whose value the runtime treats as a filesystem location. */
const FILESYSTEM_KEYS: ReadonlySet<string> = new Set([
  'filepath', 'path', 'filename', 'directory', 'outputpath', 'sourcepath', 'destination',
]);

/** Parameter names whose value the runtime treats as a network destination. */
const URL_KEYS: ReadonlySet<string> = new Set([
  'url', 'uri', 'endpoint', 'serverurl', 'baseurl', 'webhookurl', 'sseendpoint', 'mcpurl', 'proxy',
]);

const URL_SUFFIXES = ['url', 'uri', 'endpoint'] as const;

type SinkHit = { parameterPath: string; sinkKind: FromAiSinkKindV1 };

/**
 * Every string leaf carrying a `$fromAI(` reference on a sink-typed node, ordered by parameter path.
 * A node has at most one sink class, so a leaf is reported once: the node-type class wins over the
 * filesystem-key class, which is what keeps a `postgres` node's `filePath` from double-reporting.
 */
export function analyzeFromAiInjection(workflow: NormalizedWorkflow): ScanFinding[] {
  const findings: ScanFinding[] = [];
  for (const node of workflow.nodes) {
    if (findings.length >= MAX_FROM_AI_FINDINGS) break;
    for (const hit of collectSinkHits(node)) {
      if (findings.length >= MAX_FROM_AI_FINDINGS) break;
      findings.push(injectionFinding(node, hit));
    }
  }
  return findings;
}

function collectSinkHits(node: NormalizedWorkflowNode): SinkHit[] {
  const typeKind = typeSinkKind(node.type);
  const hits: SinkHit[] = [];
  const seen = new WeakSet<object>();
  let leaves = 0;

  const walk = (value: unknown, path: string, key: string | undefined, depth: number): void => {
    if (depth > MAX_PARAMETER_DEPTH || leaves >= MAX_PARAMETER_LEAVES) return;
    if (typeof value === 'string') {
      leaves += 1;
      if (!key || !containsFromAiReference(value)) return;
      const sinkKind = classifyLeaf(typeKind, key);
      if (sinkKind) hits.push({ parameterPath: path, sinkKind });
      return;
    }
    if (typeof value !== 'object' || value === null || seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      for (let index = 0; index < value.length; index += 1) {
        walk(value[index], `${path}[${index}]`, key, depth + 1);
      }
      return;
    }
    for (const [childKey, childValue] of Object.entries(value)) {
      walk(childValue, path.length === 0 ? childKey : `${path}.${childKey}`, childKey, depth + 1);
    }
  };

  walk(node.parameters, '', undefined, 0);
  return dedupeAndSort(hits);
}

/** The single sink class a node type contributes, in fixed precedence order. */
function typeSinkKind(nodeType: string): FromAiSinkKindV1 | undefined {
  if (isSqlNodeType(nodeType)) return 'SQL';
  if (isCommandNodeType(nodeType)) return 'COMMAND';
  if (isCodeNodeType(nodeType)) return 'CODE';
  if (isHttpEgressNodeType(nodeType) || isMcpNodeType(nodeType)) return 'URL';
  return undefined;
}

/**
 * `URL`-typed nodes only take a model-controlled destination in a destination parameter; any other
 * string on them is prose (a body, a description) and stays silent. Outside those nodes the only
 * class left is the filesystem parameter, which applies to any node type.
 */
function classifyLeaf(typeKind: FromAiSinkKindV1 | undefined, key: string): FromAiSinkKindV1 | undefined {
  const folded = key.toLowerCase();
  if (typeKind === 'URL') {
    if (isUrlKey(folded)) return 'URL';
    return FILESYSTEM_KEYS.has(folded) ? 'PATH' : undefined;
  }
  if (typeKind !== undefined) return typeKind;
  return FILESYSTEM_KEYS.has(folded) ? 'PATH' : undefined;
}

function isUrlKey(foldedKey: string): boolean {
  return URL_KEYS.has(foldedKey) || URL_SUFFIXES.some((suffix) => foldedKey.endsWith(suffix));
}

/** Plain substring search for `$fromAI(`; the `AI` letters fold case, the rest does not. */
function containsFromAiReference(value: string): boolean {
  let offset = value.indexOf(FROM_AI_PREFIX);
  while (offset >= 0) {
    const at = offset + FROM_AI_PREFIX.length;
    if (isLetter(value[at], 'a') && isLetter(value[at + 1], 'i') && value[at + 2] === '(') return true;
    offset = value.indexOf(FROM_AI_PREFIX, offset + 1);
  }
  return false;
}

function isLetter(candidate: string | undefined, lower: 'a' | 'i'): boolean {
  return candidate === lower || candidate === lower.toUpperCase();
}

function dedupeAndSort(hits: SinkHit[]): SinkHit[] {
  const sorted = [...hits].sort((left, right) => comparePaths(left.parameterPath, right.parameterPath));
  return sorted.filter((hit, index) => index === 0 || sorted[index - 1].parameterPath !== hit.parameterPath);
}

function comparePaths(left: string, right: string): number {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

function injectionFinding(node: NormalizedWorkflowNode, hit: SinkHit): ScanFinding {
  return nodeFinding({
    policyId: 'AI_FROM_AI_INJECTION',
    title: 'Model-supplied value reaches an execution sink',
    severity: 'HIGH',
    confidence: 'MEDIUM',
    node,
    evidence: { parameterPath: hit.parameterPath, sinkKind: hit.sinkKind, expression: FROM_AI_EXPRESSION },
    message: `A $fromAI() reference supplies the ${hit.sinkKind} sink parameter "${hit.parameterPath}".`,
    explanation: 'The value of this parameter is chosen by the language model at call time and is passed to an interpreter sink — a SQL statement, a shell command, executed code, an outbound URL, or a filesystem path — without an intervening validation boundary.',
    whyItMatters: 'Model output is attacker-influenceable whenever the model has read untrusted content. A parameter that is simultaneously model-controlled and interpreted lets prompt injection escalate into query, command, code, or data-flow execution.',
    possibleImpact: 'An injected instruction could read or modify database contents, run commands on the host, load attacker-supplied code, send workflow data to an external endpoint, or write outside the intended directory.',
    remediation: 'Replace the $fromAI() reference in this sink parameter with a value validated against a fixed allowlist, or move the model choice behind a human approval step before it reaches the sink.',
    remediationSteps: [
      `Bind "${hit.parameterPath}" to a literal or to a value validated against a fixed allowlist instead of $fromAI().`,
      'Constrain the model-authored value to an enum or pattern before it reaches the sink.',
      'Place a human approval gate on the path between the model and the sink where the choice must stay dynamic.',
    ],
  });
}
