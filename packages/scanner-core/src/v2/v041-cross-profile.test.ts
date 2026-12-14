import { describe, expect, it } from 'vitest';
import { buildBatchSarifV2 } from '../report/sarif-v2/output';
import { scoreFindingsV2 } from '../result-v2/scoring';
import { scanWorkflowV2 } from './scan-workflow';
import { BETA_DEFAULT_PROFILE_MANIFEST, BETA_HARDENED_PROFILE_MANIFEST } from '../capabilities/profile-manifest';

/**
 * The version gate, asserted at the public boundary.
 *
 * `SSRF_INTERNAL_TARGET`, `AI_FROM_AI_INJECTION` and `MCP_SECURITY_RISK` are owned only by `3.0.0`
 * capabilities. A unit test on the ownership projection proves the list; only a real scan proves
 * that a v2 profile emits nothing for them and that `strict@3.0.0` differs observably from
 * `standard@3.0.0`.
 */

const NEW_RULES = ['SSRF_INTERNAL_TARGET', 'AI_FROM_AI_INJECTION', 'MCP_SECURITY_RISK'];

const workflow = {
  name: 'v041-cross-profile',
  nodes: [
    { id: 'a1', name: 'Hook', type: 'n8n-nodes-base.webhook', typeVersion: 1, position: [0, 0], parameters: { path: 'p', httpMethod: 'POST' } },
    { id: 'a2', name: 'Metadata', type: 'n8n-nodes-base.httpRequest', typeVersion: 4, position: [200, 0], parameters: { url: 'http://169.254.169.254/latest/meta-data/' } },
    { id: 'a3', name: 'Lookup', type: 'n8n-nodes-base.postgres', typeVersion: 2, position: [400, 0], parameters: { query: "SELECT * FROM t WHERE id = '{{ $fromAI('id') }}'" } },
    { id: 'a4', name: 'Tool Server', type: 'n8n-nodes-base.mcpTrigger', typeVersion: 1, position: [600, 0], parameters: { path: 'mcp' } },
  ],
  connections: {
    Hook: { main: [[{ node: 'Metadata', type: 'main', index: 0 }]] },
    Metadata: { main: [[{ node: 'Lookup', type: 'main', index: 0 }]] },
    Lookup: { main: [[{ node: 'Tool Server', type: 'main', index: 0 }]] },
  },
};

const bytes = new TextEncoder().encode(JSON.stringify(workflow));

const scan = (profile: { id: string; version: string }) => {
  const outcome = scanWorkflowV2({ bytes, profile });
  if (!outcome.ok) throw new Error(`${profile.id} failed: ${outcome.code}`);
  return outcome.result;
};

describe('v0.4.1 cross-profile rule gate', () => {
  it('keeps both beta manifest digests byte-identical to v0.4', () => {
    expect(BETA_DEFAULT_PROFILE_MANIFEST.digest).toBe('3ca5d69db2554383e22c44afe507cc98e381ea58a7e42aaac0ee8f7497fb4f44');
    expect(BETA_HARDENED_PROFILE_MANIFEST.digest).toBe('c3f2f8b367f78f4e1e23df77226f6e286c05d5744552d8513e4de25239f8cf71');
  });

  it.each([['beta-default', '2.0.0'], ['beta-hardened', '2.0.0']])('emits none of the new rules for %s@%s', (id, version) => {
    const result = scan({ id, version });
    const emitted = result.findings.map((finding) => finding.ruleId);
    for (const ruleId of NEW_RULES) expect(emitted).not.toContain(ruleId);
    // The pre-existing hardened rule still fires, so "silent" here means gated, not broken.
    if (id === 'beta-hardened') expect(emitted).toContain('UNAUTHENTICATED_TRIGGER_TO_SINK');
    else expect(emitted).toContain('WEBHOOK_EXPOSURE');
  });

  it('fires all three rules on standard@3.0.0 as scoring findings', () => {
    const result = scan({ id: 'standard', version: '3.0.0' });
    const byRule = new Map(result.findings.map((finding) => [finding.ruleId, finding]));
    for (const ruleId of NEW_RULES) {
      const finding = byRule.get(ruleId);
      expect(finding, `${ruleId} missing on standard`).toBeDefined();
      expect(finding!.severity).toBe('HIGH');
      expect(finding!.effect).toBe('SCORING');
    }
    expect(byRule.get('WEBHOOK_EXPOSURE')!.severity).toBe('MEDIUM');
    expect(byRule.get('WEBHOOK_EXPOSURE')!.effect).toBe('SCORING');
  });

  it('applies the strict overlay without moving finding identity', () => {
    const standard = scan({ id: 'standard', version: '3.0.0' });
    const strict = scan({ id: 'strict', version: '3.0.0' });
    const byRule = new Map(strict.findings.map((finding) => [finding.ruleId, finding]));
    expect(byRule.get('SSRF_INTERNAL_TARGET')!.severity).toBe('CRITICAL');
    expect(byRule.get('WEBHOOK_EXPOSURE')!.severity).toBe('HIGH');
    expect(byRule.get('UNKNOWN_NODE_PACKAGE')?.severity ?? 'MEDIUM').toBe('MEDIUM');
    // Identity hashes rule, evidence class, conclusion, applicability, subject, refs and trace refs
    // — never severity or effect — so a baseline taken under one profile stays valid under the other.
    const standardIds = standard.findings.map((finding) => finding.findingId).sort();
    const strictIds = strict.findings.map((finding) => finding.findingId).sort();
    expect(strictIds).toEqual(standardIds);
  });

  it('scores POTENTIAL findings under strict only', () => {
    const potential = {
      findingId: 'a'.repeat(64), ruleId: 'WEBHOOK_EXPOSURE', ruleRevision: '1', effect: 'SCORING' as const,
      severity: 'HIGH' as const, confidence: 'MEDIUM' as const, evidenceClass: 'CONFIGURATION' as const,
      conclusion: 'POTENTIAL' as const, applicability: 'APPLICABLE' as const,
      subject: { kind: 'WORKFLOW' as const }, factRefs: [], traceRefs: [], remediationId: 'r',
    };
    const defaultValue = scoreFindingsV2([potential], 'LOW');
    const strictValue = scoreFindingsV2([potential], 'LOW', { scorePotential: true });
    // Default keeps every existing caller byte-identical: a recovered-parse finding is reported but
    // not scored. `strict@3.0.0` is the only caller that opts in.
    expect(defaultValue.basisFindingIds).toEqual([]);
    expect(defaultValue.excludedUncertainFindingIds).toEqual([potential.findingId]);
    expect(strictValue.basisFindingIds).toEqual([potential.findingId]);
    expect(strictValue.excludedUncertainFindingIds).toEqual([]);
    // `UNKNOWN` conclusion stays excluded either way: opting into POTENTIAL is not opting into absence.
    const unknown = { ...potential, conclusion: 'UNKNOWN' as const };
    expect(scoreFindingsV2([unknown], 'LOW', { scorePotential: true }).basisFindingIds).toEqual([]);
    // A non-boolean option is refused rather than coerced.
    expect(() => scoreFindingsV2([potential], 'LOW', { scorePotential: 'yes' as unknown as boolean })).toThrow(TypeError);
  });

  it('produces valid SARIF 2.1.0 for both v3 profiles', () => {
    for (const profile of [{ id: 'standard', version: '3.0.0' }, { id: 'strict', version: '3.0.0' }]) {
      const result = scan(profile);
      const sarif = buildBatchSarifV2([{ label: 'cross-profile.json', status: 'COMPLETED', result }]);
      expect(sarif.version).toBe('2.1.0');
      const run = sarif.runs[0]!;
      type SarifResultShape = Readonly<{ ruleId: string; message: Readonly<{ text: string }>; locations?: readonly unknown[] }>;
      const results = run.results as readonly SarifResultShape[];
      expect(results).toHaveLength(result.findings.length);
      for (const sarifResult of results) {
        expect(sarifResult.ruleId).toBeDefined();
        expect(sarifResult.locations?.length ?? 0).toBeGreaterThan(0);
        expect(sarifResult.message.text.length).toBeGreaterThan(0);
      }
      const driverRules = (run.tool.driver as Readonly<{ rules: readonly Readonly<{ id: string }>[] }>).rules;
      const ruleIds = new Set(driverRules.map((rule) => rule.id));
      for (const ruleId of NEW_RULES) expect(ruleIds).toContain(ruleId);
    }
  });
});
