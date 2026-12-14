/**
 * The one owner of n8n node-type vocabularies.
 *
 * Each set below was previously declared inline in the analyzer that needed it, and the copies had
 * drifted. Provenance (file:line at the time of consolidation) is recorded so a reviewer can diff
 * this file against the copy a later packet replaces:
 *
 * - `CODE_NODE_TYPES`      analyzers/code/embedded-code-sources.ts:11-14,
 *                          policies/execution-policies.ts:35-41,
 *                          analyzers/taint/taint-sink-catalog.ts:28,
 *                          policies/trigger-sink-policy.ts:33-36.
 *                          analyzers/expression/expression-security.ts:24 carried a shorter copy that
 *                          omitted the two langchain entries; the union is authoritative here.
 * - `SQL_NODE_TYPES`       analyzers/taint/taint-sink-catalog.ts:24 (three spellings only),
 *                          policies/trigger-sink-policy.ts:37-40 (five spellings),
 *                          pipeline/enrich/integration-map.ts:131-132 (`mongoDb`, `redis`).
 * - `COMMAND_NODE_TYPES`   analyzers/taint/taint-sink-catalog.ts:23,
 *                          analyzers/ai/ai-egress-analysis.ts:21-25,
 *                          policies/trigger-sink-policy.ts:32.
 * - `HTTP_EGRESS_NODE_TYPES` analyzers/ai/ai-egress-analysis.ts:14-20,
 *                          policies/trigger-sink-policy.ts:44-46.
 * - `MCP_NODE_TYPES`       analyzers/taint/taint-sources.ts:9 and :32,
 *                          analyzers/ai/ai-egress-analysis.ts:19.
 * - `AGENT_NODE_TYPES`     analyzers/taint/taint-sink-catalog.ts:29,
 *                          analyzers/taint/taint-sources.ts:107-109,
 *                          policies/trigger-sink-policy.ts:29.
 * - `MESSAGING_APPROVAL_NODE_TYPES` analyzers/ai/human-gate-catalog.ts:2-8 (`sendAndWait` capable
 *                          messaging nodes) plus the `wait` form-approval node at :7.
 *
 * Every literal is a spelling that exists in this tree. Operators and node packages write the same
 * connection with different casing (`mySql` vs `mysql`), so the exported predicates fold case while
 * the canonical sets keep the upstream casing. Canonical sets are ordered by insertion and frozen;
 * they expose no mutator at runtime or in the type system.
 */

const MUTATION_DENIED = 'Node type catalogue sets are immutable';

function denyMutation(): never {
  throw new TypeError(MUTATION_DENIED);
}

/** Builds a set that cannot be mutated: `add`, `delete` and `clear` throw at runtime. */
function immutableTypeSet(values: readonly string[]): ReadonlySet<string> {
  const set = new Set(values);
  for (const mutator of ['add', 'delete', 'clear'] as const) {
    Object.defineProperty(set, mutator, { value: denyMutation, writable: false, enumerable: false, configurable: false });
  }
  return Object.freeze(set);
}

export const CODE_NODE_TYPES: ReadonlySet<string> = immutableTypeSet([
  'n8n-nodes-base.code',
  'n8n-nodes-base.function',
  'n8n-nodes-base.functionItem',
  '@n8n/n8n-nodes-langchain.code',
  '@n8n/n8n-nodes-langchain.toolCode',
]);

export const SQL_NODE_TYPES: ReadonlySet<string> = immutableTypeSet([
  'n8n-nodes-base.postgres',
  'n8n-nodes-base.mySql',
  'n8n-nodes-base.mysql',
  'n8n-nodes-base.microsoftSql',
  'n8n-nodes-base.mssql',
  'n8n-nodes-base.mongoDb',
  'n8n-nodes-base.redis',
]);

export const COMMAND_NODE_TYPES: ReadonlySet<string> = immutableTypeSet([
  'n8n-nodes-base.executeCommand',
  'n8n-nodes-base.ssh',
]);

export const HTTP_EGRESS_NODE_TYPES: ReadonlySet<string> = immutableTypeSet([
  'n8n-nodes-base.httpRequest',
  'n8n-nodes-base.httpRequestTool',
  '@n8n/n8n-nodes-langchain.toolHttpRequest',
  'n8n-nodes-base.webhook',
  '@n8n/n8n-nodes-langchain.toolMcp',
]);

export const MCP_NODE_TYPES: ReadonlySet<string> = immutableTypeSet([
  'n8n-nodes-base.mcpTrigger',
  '@n8n/n8n-nodes-langchain.mcpTrigger',
  '@n8n/n8n-nodes-langchain.toolMcp',
]);

export const AGENT_NODE_TYPES: ReadonlySet<string> = immutableTypeSet([
  '@n8n/n8n-nodes-langchain.agent',
  '@n8n/n8n-nodes-langchain.chainLlm',
]);

/** Nodes that can carry an in-channel `sendAndWait` approval, plus the `wait` form-approval node. */
export const MESSAGING_APPROVAL_NODE_TYPES: ReadonlySet<string> = immutableTypeSet([
  'n8n-nodes-base.telegram',
  'n8n-nodes-base.whatsApp',
  'n8n-nodes-base.googleChat',
  'n8n-nodes-base.slack',
  'n8n-nodes-base.discord',
  'n8n-nodes-base.gmail',
  'n8n-nodes-base.microsoftTeams',
  'n8n-nodes-base.microsoftOutlook',
  'n8n-nodes-base.wait',
]);

const FOLDED_CODE_NODE_TYPES = foldCase(CODE_NODE_TYPES);
const FOLDED_SQL_NODE_TYPES = foldCase(SQL_NODE_TYPES);
const FOLDED_COMMAND_NODE_TYPES = foldCase(COMMAND_NODE_TYPES);
const FOLDED_HTTP_EGRESS_NODE_TYPES = foldCase(HTTP_EGRESS_NODE_TYPES);
const FOLDED_MCP_NODE_TYPES = foldCase(MCP_NODE_TYPES);
const FOLDED_AGENT_NODE_TYPES = foldCase(AGENT_NODE_TYPES);

function foldCase(types: ReadonlySet<string>): ReadonlySet<string> {
  return immutableTypeSet([...types].map((type) => type.toLowerCase()));
}

function matches(foldedTypes: ReadonlySet<string>, nodeType: string): boolean {
  return typeof nodeType === 'string' && foldedTypes.has(nodeType.toLowerCase());
}

export function isCodeNodeType(nodeType: string): boolean {
  return matches(FOLDED_CODE_NODE_TYPES, nodeType);
}

export function isSqlNodeType(nodeType: string): boolean {
  return matches(FOLDED_SQL_NODE_TYPES, nodeType);
}

export function isCommandNodeType(nodeType: string): boolean {
  return matches(FOLDED_COMMAND_NODE_TYPES, nodeType);
}

export function isHttpEgressNodeType(nodeType: string): boolean {
  return matches(FOLDED_HTTP_EGRESS_NODE_TYPES, nodeType);
}

export function isMcpNodeType(nodeType: string): boolean {
  return matches(FOLDED_MCP_NODE_TYPES, nodeType);
}

export function isAgentNodeType(nodeType: string): boolean {
  return matches(FOLDED_AGENT_NODE_TYPES, nodeType);
}
