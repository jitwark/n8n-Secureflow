import { describe, expect, it } from 'vitest';
import { parseWorkflowJson } from '../../workflow';
import { analyzeWorkflowJavaScript } from './javascript-analysis';

function analyzeNodes(nodes: unknown[]) {
  const parsed = parseWorkflowJson(JSON.stringify({ nodes, connections: {} }));
  expect(parsed.ok).toBe(true);
  if (!parsed.ok) throw new Error(parsed.message);
  return analyzeWorkflowJavaScript(parsed.workflow);
}

function analyzeCode(source: string) {
  return analyzeNodes([{
    id: 'js-1', name: 'JavaScript', type: 'n8n-nodes-base.code', typeVersion: 2,
    parameters: { jsCode: source },
  }]);
}

const indicators = (source: string) =>
  analyzeCode(source).findings.map((finding) => finding.evidence.indicator);

describe('scanner-core JavaScript analyzer hardening', () => {
  it('flags a constructor chain that rebuilds the Function constructor', () => {
    // `({})['constructor']['constructor']` is Function without ever spelling `Function` or `eval`.
    const source = "const f = ({})['constructor']['constructor']; f('return process')();";
    const result = analyzeCode(source);

    expect(indicators(source)).toContain('CONSTRUCTOR_ESCAPE');
    expect(result.findings.every((finding) => finding.policyId === 'JAVASCRIPT_DYNAMIC_EXECUTION')).toBe(true);
    expect(result.diagnostics).toEqual([]);
  });

  it('flags a builtin module loader that reaches child-process', () => {
    const source = "process.getBuiltinModule('child_process').execSync('id')";
    const [finding] = analyzeCode(source).findings;

    expect(finding).toMatchObject({
      policyId: 'JAVASCRIPT_DYNAMIC_EXECUTION',
      evidence: { indicator: 'CHILD_PROCESS_GETBUILTIN' },
    });
    expect(indicators(source)).toEqual(['CHILD_PROCESS_GETBUILTIN']);
  });

  it('flags a process sink reached through a let binding the source never rebinds', () => {
    const source = "let p = process; p.binding('spawn_sync')";
    const [finding] = analyzeCode(source).findings;

    expect(finding).toMatchObject({
      policyId: 'JAVASCRIPT_DYNAMIC_EXECUTION',
      evidence: { indicator: 'PROCESS_SINK', member: 'binding' },
    });
    expect(indicators(source)).toEqual(['PROCESS_SINK']);
  });

  it('does not flag a plain constructor property read', () => {
    // Negative control: `x.constructor` is one member read off a local object, not a chain that
    // rebuilds a constructor, so CONSTRUCTOR_ESCAPE must stay silent.
    const source = 'const x = { constructor: 1 }; return x.constructor;';
    const result = analyzeCode(source);

    expect(result.findings).toEqual([]);
    expect(result.diagnostics).toEqual([]);
  });

  it('does not double-report a filesystem call already covered by the sink table', () => {
    // Negative control: the widened binding collection must not duplicate an existing hit.
    const source = "const fs = require('fs'); fs.readFileSync('a')";
    const result = analyzeCode(source);

    expect(indicators(source)).toEqual(['FILESYSTEM_REQUIRE', 'FILESYSTEM_ACCESS']);
    expect(result.findings).toHaveLength(2);
    expect(result.diagnostics).toEqual([]);
  });

  it('reports unparseable code without findings or source text', () => {
    // Degraded control: acorn yields no AST, so the node is INDETERMINATE and redacted.
    const source = 'const broken = {';
    const result = analyzeCode(source);

    expect(result).toEqual({ findings: [], diagnostics: [{
      code: 'JAVASCRIPT_PARSE_FAILED', category: 'PARSER', location: { path: '/nodes/0' },
    }] });
    expect(JSON.stringify(result)).not.toContain(source);
  });
});
