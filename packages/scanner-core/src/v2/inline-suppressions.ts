/**
 * Inline suppressions, read from the workflow the author is scanning.
 *
 * The grammar is deliberately strict, because a suppression is an audit-trail entry and not a way
 * to make a finding disappear:
 *
 *     sfscanner-ignore: RULE_A, RULE_B -- why this is accepted
 *
 * A directive with no reason is rejected rather than applied. The rejection does not suppress
 * anything, so the finding keeps gating; the operator sees a problem entry explaining what to add.
 * Nothing here deletes a finding — a suppression marks it, and the caller decides what a marked
 * finding means for the exit code.
 */

export const SUPPRESSION_DIRECTIVE = 'sfscanner-ignore:';
const MAX_DIRECTIVES = 16;
const MAX_DIRECTIVE_CHARS = 256;
const RULE_ID = /^[A-Z][A-Z0-9_]*$/;

export type InlineSuppressionV2 = Readonly<{
  ruleIds: readonly string[];
  reason: string;
  pointer: string;
  nodeOrdinal?: number;
}>;

export type InlineSuppressionProblemV2 = Readonly<{
  code: 'SUPPRESSION_MISSING_REASON' | 'SUPPRESSION_NO_RULES' | 'SUPPRESSION_TOO_LONG';
  pointer: string;
}>;

export type InlineSuppressionParseV2 = Readonly<{
  suppressions: readonly InlineSuppressionV2[];
  problems: readonly InlineSuppressionProblemV2[];
}>;

type Field = Readonly<{ pointer: string; value: unknown }>;

/** Collect every string leaf with its JSON pointer, bounded by the caller's field budget. */
function stringLeaves(fields: readonly unknown[]): Field[] {
  const out: Field[] = [];
  const stack: Field[] = fields.map((field) => field as Field);
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) continue;
    if (typeof current.value === 'string') {
      out.push({ pointer: current.pointer, value: current.value });
      continue;
    }
    if (!Array.isArray(current.value)) continue;
    for (const child of current.value) stack.push(child as Field);
  }
  return out;
}

export function parseInlineSuppressions(workflow: Readonly<{
  workflowFields: readonly unknown[];
  nodes: readonly Readonly<{ ref: Readonly<{ ordinal: number }>; settings: readonly unknown[]; parameters: readonly unknown[] }>[];
}>): InlineSuppressionParseV2 {
  const suppressions: InlineSuppressionV2[] = [];
  const problems: InlineSuppressionProblemV2[] = [];
  const consider = (field: Field, nodeOrdinal?: number): void => {
    if (typeof field.value !== 'string') return;
    const at = field.value.indexOf(SUPPRESSION_DIRECTIVE);
    if (at < 0) return;
    const directive = field.value.slice(at);
    if (directive.length > MAX_DIRECTIVE_CHARS) {
      problems.push({ code: 'SUPPRESSION_TOO_LONG', pointer: field.pointer });
      return;
    }
    if (suppressions.length >= MAX_DIRECTIVES) return;
    const parsed = parseDirective(directive, field.pointer, nodeOrdinal);
    if ('code' in parsed) problems.push(parsed);
    else suppressions.push(parsed);
  };

  for (const field of stringLeaves(workflow.workflowFields)) consider(field);  for (const node of workflow.nodes) {
    for (const field of stringLeaves(node.settings)) consider(field, node.ref.ordinal);
    for (const field of stringLeaves(node.parameters)) consider(field, node.ref.ordinal);
  }
  return Object.freeze({ suppressions: Object.freeze(suppressions), problems: Object.freeze(problems) });
}

function parseDirective(
  directive: string,
  pointer: string,
  nodeOrdinal: number | undefined,
): InlineSuppressionV2 | InlineSuppressionProblemV2 {
  const body = directive.slice(SUPPRESSION_DIRECTIVE.length);
  const separator = body.indexOf('--');
  const rulePart = separator < 0 ? body : body.slice(0, separator);
  const reason = separator < 0 ? '' : body.slice(separator + 2).trim();
  const ruleIds = rulePart
    .split(/[,\s]+/u)
    .map((entry) => entry.trim())
    .filter((entry) => RULE_ID.test(entry));
  if (ruleIds.length === 0) return { code: 'SUPPRESSION_NO_RULES', pointer };
  if (reason.length === 0) return { code: 'SUPPRESSION_MISSING_REASON', pointer };
  return Object.freeze({
    ruleIds: Object.freeze([...new Set(ruleIds)]),
    reason,
    pointer,
    ...(nodeOrdinal === undefined ? {} : { nodeOrdinal }),
  });
}

/**
 * The suppression that covers a finding, if any.
 *
 * A node-scoped directive only covers findings on that node; a workflow-scoped directive covers
 * every finding of the named rules. Both require the rule id to be listed explicitly.
 */
export function suppressionFor(
  suppressions: readonly InlineSuppressionV2[],
  ruleId: string,
  nodeOrdinal?: number,
): InlineSuppressionV2 | undefined {
  return suppressions.find((suppression) => {
    if (!suppression.ruleIds.includes(ruleId)) return false;
    if (suppression.nodeOrdinal === undefined) return true;
    return suppression.nodeOrdinal === nodeOrdinal;
  });
}
