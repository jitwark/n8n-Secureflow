import { describe, expect, it, vi } from 'vitest';
import { parseWorkflowJson } from '../../workflow';
import { analyzeFromAiInjection } from './from-ai-injection';

const node = (id: string, type: string, parameters: Record<string, unknown>) => ({ id, name: id, type, parameters });

function workflowOf(nodes: unknown[]) {
  const parsed = parseWorkflowJson(JSON.stringify({ nodes, connections: {} }));
  expect(parsed.ok).toBe(true);
  if (!parsed.ok) throw new Error(parsed.message);
  return parsed.workflow;
}

function summarize(findings: ReturnType<typeof analyzeFromAiInjection>) {
  return findings.map((finding) => ({
    node: finding.location.nodeId,
    sinkKind: finding.evidence.sinkKind,
    parameterPath: finding.evidence.parameterPath,
    policyId: finding.policyId,
    severity: finding.severity,
    confidence: finding.confidence,
  }));
}

describe('scanner-core AI $fromAI injection analysis', () => {
  it('flags $fromAI references on every catalogue sink with a deterministic node-then-path order', () => {
    const workflow = workflowOf([
      node('sql', 'n8n-nodes-base.postgres', { query: 'SELECT * FROM t WHERE id = {{ $fromAI("id") }}' }),
      node('cmd', 'n8n-nodes-base.executeCommand', { command: '={{ $fromAi("cmd") }}' }),
      node('code', 'n8n-nodes-base.code', { jsCode: 'const v = $fromai("v");' }),
      node('http', 'n8n-nodes-base.httpRequest', {
        url: 'https://api.example.com/items/{{ $fromAI("id") }}',
        jsonBody: '={{ $fromAI("payload") }}',
      }),
      node('fs', 'n8n-nodes-base.readWriteFile', { filePath: '=/data/{{ $fromAI("name") }}' }),
    ]);

    const findings = analyzeFromAiInjection(workflow);
    expect(summarize(findings)).toEqual([
      { node: 'sql', sinkKind: 'SQL', parameterPath: 'query', policyId: 'AI_FROM_AI_INJECTION', severity: 'HIGH', confidence: 'MEDIUM' },
      { node: 'cmd', sinkKind: 'COMMAND', parameterPath: 'command', policyId: 'AI_FROM_AI_INJECTION', severity: 'HIGH', confidence: 'MEDIUM' },
      { node: 'code', sinkKind: 'CODE', parameterPath: 'jsCode', policyId: 'AI_FROM_AI_INJECTION', severity: 'HIGH', confidence: 'MEDIUM' },
      { node: 'http', sinkKind: 'URL', parameterPath: 'url', policyId: 'AI_FROM_AI_INJECTION', severity: 'HIGH', confidence: 'MEDIUM' },
      { node: 'fs', sinkKind: 'PATH', parameterPath: 'filePath', policyId: 'AI_FROM_AI_INJECTION', severity: 'HIGH', confidence: 'MEDIUM' },
    ]);
  });

  it('emits exactly the parameterPath, sinkKind and expression evidence keys and never the surrounding literal', () => {
    const workflow = workflowOf([
      node('sql', 'n8n-nodes-base.postgres', { query: '={{ $fromAI("id") }}/internal-literal-suffix' }),
    ]);
    const findings = analyzeFromAiInjection(workflow);
    expect(findings).toHaveLength(1);
    expect(Object.keys(findings[0].evidence).sort()).toEqual(['expression', 'parameterPath', 'sinkKind']);
    expect(findings[0].evidence).toEqual({ parameterPath: 'query', sinkKind: 'SQL', expression: '$fromAI' });
    expect(JSON.stringify(findings)).not.toContain('internal-literal-suffix');
    expect(findings[0].remediationSteps.length).toBeGreaterThan(0);
  });

  it('stays silent for prompt, text, subject, message, description and systemMessage on non-sink nodes', () => {
    const workflow = workflowOf([
      node('set', 'n8n-nodes-base.set', {
        text: '={{ $fromAI("t") }}',
        subject: '={{ $fromAI("s") }}',
        message: '={{ $fromAI("m") }}',
        description: '={{ $fromAI("d") }}',
        prompt: '={{ $fromAI("p") }}',
        systemMessage: '={{ $fromAI("sm") }}',
      }),
      node('calc', '@n8n/n8n-nodes-langchain.toolCalculator', { expression: '={{ $fromAI("x") }}' }),
      node('noop', 'n8n-nodes-base.noOp', { text: '$fromAI("ignored")' }),
    ]);
    expect(analyzeFromAiInjection(workflow)).toEqual([]);
  });

  it('stays silent for a URL node whose $fromAI reference sits outside a URL or filesystem parameter', () => {
    const workflow = workflowOf([
      node('http', 'n8n-nodes-base.httpRequest', {
        url: '={{ $json.url }}',
        jsonBody: '={{ $fromAI("payload") }}',
        options: { redirect: { redirect: {} }, response: { response: { neverError: true } } },
      }),
      node('mcp', '@n8n/n8n-nodes-langchain.toolMcp', { toolDescription: '={{ $fromAI("d") }}' }),
    ]);
    expect(analyzeFromAiInjection(workflow)).toEqual([]);
  });

  it('reports honestly on malformed parameter leaves and near-miss reference spellings instead of guessing', () => {
    const workflow = workflowOf([
      node('empty', 'n8n-nodes-base.postgres', {}),
      node('nonstring', 'n8n-nodes-base.postgres', { query: 42, options: { limit: null, flag: true, nested: [] } }),
      node('nearMiss', 'n8n-nodes-base.postgres', {
        query: '$fromAI without a call',
        options: { query: '$fromAI ("spaced")', queryAlt: '$FROMai("upper from")' },
      }),
    ]);
    expect(analyzeFromAiInjection(workflow)).toEqual([]);
    expect(analyzeFromAiInjection(workflowOf([]))).toEqual([]);
  });

  it('orders sibling parameters ascending and handles array-valued parameters without losing the key', () => {
    const ordered = analyzeFromAiInjection(workflowOf([
      node('http', 'n8n-nodes-base.httpRequest', {
        url: 'https://api.example.com/{{ $fromAI("id") }}',
        path: '=/files/{{ $fromAI("p") }}',
      }),
    ]));
    expect(ordered.map((finding) => finding.evidence.parameterPath)).toEqual(['path', 'url']);
    expect(ordered.map((finding) => finding.evidence.sinkKind)).toEqual(['PATH', 'URL']);

    const arrayValued = analyzeFromAiInjection(workflowOf([
      node('split', 'n8n-nodes-base.httpRequest', { url: ['https://api.example.com/', '{{ $fromAI("id") }}'] }),
    ]));
    expect(arrayValued.map((finding) => finding.evidence.parameterPath)).toEqual(['url[1]']);
  });

  it('caps the finding count at 25 for a workflow with more injected sinks', () => {
    const nodes = Array.from({ length: 30 }, (_value, index) =>
      node(`n${index}`, 'n8n-nodes-base.postgres', { query: '={{ $fromAI("q") }}' }));
    const findings = analyzeFromAiInjection(workflowOf(nodes));
    expect(findings).toHaveLength(25);
    expect(findings[24].location.nodeId).toBe('n24');
  });

  it('is pure and deterministic across repeated runs', () => {
    const workflow = workflowOf([
      node('sql', 'n8n-nodes-base.postgres', { query: '={{ $fromAI("id") }}' }),
      node('cmd', 'n8n-nodes-base.ssh', { command: '={{ $fromAI("cmd") }}' }),
    ]);
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => { throw new Error('clock'); });
    const network = vi.spyOn(globalThis, 'fetch').mockImplementation(() => { throw new Error('network'); });
    try {
      const first = analyzeFromAiInjection(workflow);
      const second = analyzeFromAiInjection(workflow);
      expect(JSON.stringify(first)).toBe(JSON.stringify(second));
      expect(network).not.toHaveBeenCalled();
    } finally {
      clock.mockRestore();
      network.mockRestore();
    }
  });
});
