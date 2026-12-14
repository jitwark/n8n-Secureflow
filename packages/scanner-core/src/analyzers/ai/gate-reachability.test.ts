import { describe, expect, it } from 'vitest';
import { parseWorkflowJson } from '../../workflow';
import { propagateTaint } from '../taint/taint-propagation';
import { amplifyTaint, seedTaintStates } from '../taint/taint-sources';
import { analyzeAiCapabilities } from './ai-capability-analysis';
import { gatesReachableFromTaintSources } from './gate-reachability';

const webhook = { id: 'w', name: 'Webhook', type: 'n8n-nodes-base.webhook', parameters: {} };
const agent = { id: 'a', name: 'Agent', type: '@n8n/n8n-nodes-langchain.agent', parameters: {} };
const tool = { id: 't', name: 'Tool', type: 'n8n-nodes-base.httpRequestTool', parameters: {} };
const gate = { id: 'g', name: 'Approval', type: 'n8n-nodes-base.wait', parameters: { resume: 'form' } };
const main = (...names: string[]) => ({ main: [names.map((node) => ({ node, type: 'main', index: 0 }))] });

function workflowOf(nodes: unknown[], connections: Record<string, unknown>) {
  const parsed = parseWorkflowJson(JSON.stringify({ nodes, connections }));
  expect(parsed.ok).toBe(true);
  if (!parsed.ok) throw new Error(parsed.message);
  return parsed.workflow;
}

function findingsFor(workflow: ReturnType<typeof workflowOf>) {
  const propagation = propagateTaint(workflow, seedTaintStates(workflow), {
    transfer: (nodeIndex, state) => amplifyTaint(workflow.nodes[nodeIndex].type, state),
  });
  return analyzeAiCapabilities(workflow, propagation).findings;
}

const toolOnly = { ai_tool: [[{ node: 'Agent', type: 'ai_tool', index: 0 }]] };

/** Webhook -> Approval -> Agent: the gate sees the untrusted payload before the agent acts. */
const gateAfterSource = () => workflowOf(
  [webhook, gate, agent, tool],
  { Webhook: main('Approval'), Approval: main('Agent'), Tool: toolOnly },
);

/** Approval -> Webhook -> Agent: the gate approved an empty payload, then the payload arrived. */
const gateBeforeSource = () => workflowOf(
  [gate, webhook, agent, tool],
  { Approval: main('Webhook'), Webhook: main('Agent'), Tool: toolOnly },
);

describe('gatesReachableFromTaintSources', () => {
  it('includes a gate the taint source can reach', () => {
    const workflow = gateAfterSource();
    const gateIndex = workflow.nodes.findIndex((node) => node.type === 'n8n-nodes-base.wait');
    const reachable = gatesReachableFromTaintSources(workflow, [gateIndex]);
    expect(reachable).toBeDefined();
    expect([...(reachable ?? [])]).toEqual([gateIndex]);
  });

  it('excludes a gate that sits upstream of the taint source', () => {
    const workflow = gateBeforeSource();
    const gateIndex = workflow.nodes.findIndex((node) => node.type === 'n8n-nodes-base.wait');
    const reachable = gatesReachableFromTaintSources(workflow, [gateIndex]);
    expect(reachable).toBeDefined();
    expect([...(reachable ?? [])]).toEqual([]);
  });

  it('returns an empty set when there are no gates, without walking the graph', () => {
    expect([...(gatesReachableFromTaintSources(gateAfterSource(), []) ?? [])]).toEqual([]);
  });
});

describe('agentic findings honour gate position', () => {
  it('suppresses the ungated-tool finding when the gate is downstream of the source', () => {
    const findings = findingsFor(gateAfterSource());
    expect(findings.some((finding) => finding.policyId === 'AI_AGENT_UNGATED_TOOL')).toBe(false);
  });

  it('still reports the ungated-tool finding when the gate is upstream of the source', () => {
    const findings = findingsFor(gateBeforeSource());
    expect(findings.some((finding) => finding.policyId === 'AI_AGENT_UNGATED_TOOL')).toBe(true);
  });

  it('reports the finding when there is no gate at all', () => {
    const workflow = workflowOf(
      [webhook, agent, tool],
      { Webhook: main('Agent'), Tool: toolOnly },
    );
    expect(findingsFor(workflow).some((finding) => finding.policyId === 'AI_AGENT_UNGATED_TOOL')).toBe(true);
  });
});
