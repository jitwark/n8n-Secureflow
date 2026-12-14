import type { NormalizedWorkflow } from '../../workflow';
import { successorsByNode } from '../../workflow-graph-adjacency';
import { isTaintSourceType } from '../taint/taint-sources';

const MAX_GATE_REACHABILITY_NODES = 5_000;
const MAX_GATE_REACHABILITY_EDGES = 10_000;

/**
 * The human gates a taint source can actually reach.
 *
 * Dominance alone is not enough. A gate that merely dominates the agent also dominates it when the
 * gate sits *before* the untrusted source — a `Wait` on the way into a webhook, then a webhook, then
 * an agent. The upstream gate reviewed nothing the agent is about to act on, so treating it as an
 * approval is a false clean in exactly the workflows where the approval matters most.
 *
 * A gate counts only if some taint source can reach it. Reaching is a bounded forward walk, and an
 * exhausted budget returns `undefined` rather than a partial set, because a partially walked graph
 * would suppress findings for the unwalked half.
 */
export function gatesReachableFromTaintSources(
  workflow: NormalizedWorkflow,
  gateIndexes: readonly number[],
): ReadonlySet<number> | undefined {
  if (gateIndexes.length === 0) return new Set<number>();
  if (workflow.nodes.length > MAX_GATE_REACHABILITY_NODES) return undefined;
  const edges = workflow.graph.views.execution;
  if (edges.length > MAX_GATE_REACHABILITY_EDGES) return undefined;

  const gates = new Set(gateIndexes);
  const successors = successorsByNode(edges);
  const reachedGates = new Set<number>();
  const visited = new Set<number>();
  const queue: number[] = [];

  for (const [index, node] of workflow.nodes.entries()) {
    if (!isTaintSourceType(node.type)) continue;
    if (gates.has(index)) reachedGates.add(index);
    if (visited.has(index)) continue;
    visited.add(index);
    queue.push(index);
  }

  for (let head = 0; head < queue.length; head += 1) {
    const current = queue[head]!;
    for (const edge of successors.get(current) ?? []) {
      const next = edge.toNodeIndex;
      if (gates.has(next)) reachedGates.add(next);
      if (visited.has(next)) continue;
      visited.add(next);
      queue.push(next);
    }
  }
  return reachedGates;
}
