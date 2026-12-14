import { describe, expect, it } from 'vitest';
import { parseInlineSuppressions, suppressionFor, SUPPRESSION_DIRECTIVE } from './inline-suppressions';

const note = (value: string) => ({ pointer: '/nodes/0/settings/notes', value });
const node = (ordinal: number, noteValue?: string) => ({
  ref: { ordinal },
  settings: noteValue === undefined ? [] : [note(noteValue)],
  parameters: [] as readonly unknown[],
});

const workflow = (fields: readonly unknown[], nodes: readonly ReturnType<typeof node>[]) => ({
  workflowFields: fields,
  nodes,
});

describe('inline suppression grammar', () => {
  it('reads a node-scoped directive with a reason', () => {
    const parsed = parseInlineSuppressions(workflow([], [node(0, 'sfscanner-ignore: WEBHOOK_EXPOSURE -- gated by the reverse proxy')]));
    expect(parsed.problems).toEqual([]);
    expect(parsed.suppressions).toHaveLength(1);
    expect(parsed.suppressions[0]).toMatchObject({
      ruleIds: ['WEBHOOK_EXPOSURE'],
      reason: 'gated by the reverse proxy',
      nodeOrdinal: 0,
    });
  });

  it('reads a multi-rule directive and de-duplicates the ids', () => {
    const parsed = parseInlineSuppressions(workflow([], [node(1, 'sfscanner-ignore: RAW_AUTH_HEADER, RAW_SECRET_INDICATOR, RAW_AUTH_HEADER -- rotated weekly')]));
    expect(parsed.suppressions[0]?.ruleIds).toEqual(['RAW_AUTH_HEADER', 'RAW_SECRET_INDICATOR']);
  });

  it('reads a workflow-scoped directive from the workflow fields', () => {
    const parsed = parseInlineSuppressions(workflow([{ pointer: '/meta/description', value: 'sfscanner-ignore: UNKNOWN_NODE_PACKAGE -- vendor reviewed 2026-12-01' }], []));
    expect(parsed.suppressions[0]?.nodeOrdinal).toBeUndefined();
    expect(parsed.suppressions[0]?.reason).toBe('vendor reviewed 2026-12-01');
  });

  it('rejects a directive with no reason and suppresses nothing', () => {
    const parsed = parseInlineSuppressions(workflow([], [node(0, 'sfscanner-ignore: WEBHOOK_EXPOSURE')]));
    expect(parsed.suppressions).toEqual([]);
    expect(parsed.problems).toEqual([{ code: 'SUPPRESSION_MISSING_REASON', pointer: '/nodes/0/settings/notes' }]);
  });

  it('rejects a directive with no rule ids', () => {
    const parsed = parseInlineSuppressions(workflow([], [node(0, 'sfscanner-ignore: -- because')]));
    expect(parsed.suppressions).toEqual([]);
    expect(parsed.problems[0]?.code).toBe('SUPPRESSION_NO_RULES');
  });

  it('ignores text that is not a directive', () => {
    const parsed = parseInlineSuppressions(workflow([{ pointer: '/meta/description', value: 'ignore this note' }], [node(0, 'plain note')]));
    expect(parsed.suppressions).toEqual([]);
    expect(parsed.problems).toEqual([]);
  });

  it('rejects an over-long directive instead of truncating it', () => {
    const long = `${SUPPRESSION_DIRECTIVE} ${'A'.repeat(300)} -- reason`;
    const parsed = parseInlineSuppressions(workflow([], [node(0, long)]));
    expect(parsed.suppressions).toEqual([]);
    expect(parsed.problems[0]?.code).toBe('SUPPRESSION_TOO_LONG');
  });
});

describe('suppression matching', () => {
  const suppressions = parseInlineSuppressions(workflow(
    [{ pointer: '/meta/description', value: 'sfscanner-ignore: N8N_CODE_NODE -- reviewed' }],
    [node(2, 'sfscanner-ignore: WEBHOOK_EXPOSURE -- gated')],
  )).suppressions;

  it('covers a node-scoped rule only on that node', () => {
    expect(suppressionFor(suppressions, 'WEBHOOK_EXPOSURE', 2)).toBeDefined();
    expect(suppressionFor(suppressions, 'WEBHOOK_EXPOSURE', 3)).toBeUndefined();
    expect(suppressionFor(suppressions, 'WEBHOOK_EXPOSURE')).toBeUndefined();
  });

  it('covers a workflow-scoped rule anywhere', () => {
    expect(suppressionFor(suppressions, 'N8N_CODE_NODE')).toBeDefined();
    expect(suppressionFor(suppressions, 'N8N_CODE_NODE', 9)).toBeDefined();
  });

  it('never covers a rule that was not listed', () => {
    expect(suppressionFor(suppressions, 'N8N_EXECUTE_COMMAND')).toBeUndefined();
    expect(suppressionFor([], 'WEBHOOK_EXPOSURE')).toBeUndefined();
  });
});
