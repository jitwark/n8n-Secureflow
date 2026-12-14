import { lstat, open } from 'node:fs/promises';
import { resolve } from 'node:path';
import type { FindingV2 } from '@hub/contracts/scanner-v2-evidence';
import type { ScannerResultV2 } from '@hub/contracts/scanner-v2-result';
import type { BatchItemV2, BatchResultV2 } from './batch-runner';
import type { ScanConfidenceV2, ScanSeverityV2 } from './contracts';
import type { ExitCodeV2 } from './exit-reducer';
import { isAdmittedRelativePath } from './path-admission';
import { recomputeAssessmentFromFindingsV2 } from '@hub/scanner-core/result-v2/scoring';
import { shouldScorePotentialV2 } from '@hub/scanner-core/policy/profile-severity-overlay';

const MAX_BASELINE_BYTES = 10_485_760;
const SEVERITY_RANK: Readonly<Record<ScanSeverityV2, number>> = Object.freeze({
  CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1,
});
const CONFIDENCE_RANK: Readonly<Record<ScanConfidenceV2, number>> = Object.freeze({
  HIGH: 3, MEDIUM: 2, LOW: 1,
});

export type FindingFilterOptionsV2 = Readonly<{
  minSeverity?: ScanSeverityV2;
  minConfidence?: ScanConfidenceV2;
  baselineIds?: ReadonlySet<string>;
}>;

export type FilteredBatchResultV2 = Readonly<{
  batch: BatchResultV2;
  baselineSuppressed: number;
}>;

export type BaselineLoadResultV2 =
  | Readonly<{ ok: true; findingIds: ReadonlySet<string> }>
  | Readonly<{ ok: false; exitCode: ExitCodeV2; message: string }>;

function isPlain(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function readBoundedString(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= 256 ? value : undefined;
}

function extractBaselineIds(parsed: unknown): ReadonlySet<string> | undefined {
  if (!isPlain(parsed)) return undefined;
  const ids = new Set<string>();
  if (Object.prototype.hasOwnProperty.call(parsed, 'findingIds')) {
    if (!Array.isArray(parsed.findingIds)) return undefined;
    for (const entry of parsed.findingIds) {
      const id = readBoundedString(entry);
      if (id === undefined) return undefined;
      ids.add(id);
    }
    return ids;
  }
  if (Object.prototype.hasOwnProperty.call(parsed, 'results')) {
    if (!Array.isArray(parsed.results)) return undefined;
    for (const item of parsed.results) {
      if (!isPlain(item) || item.ok === false || item.result === undefined) continue;
      if (!isPlain(item.result) || !Array.isArray(item.result.findings)) return undefined;
      for (const finding of item.result.findings) {
        if (!isPlain(finding)) return undefined;
        const id = readBoundedString(finding.findingId);
        if (id === undefined) return undefined;
        ids.add(id);
      }
    }
    return ids;
  }
  if (Object.prototype.hasOwnProperty.call(parsed, 'findings')) {
    if (!Array.isArray(parsed.findings)) return undefined;
    for (const finding of parsed.findings) {
      if (!isPlain(finding)) return undefined;
      const id = readBoundedString(finding.findingId);
      if (id === undefined) return undefined;
      ids.add(id);
    }
    return ids;
  }
  return undefined;
}

/** Loads known finding fingerprints from a bounded, non-symlinked relative local JSON baseline. */
export async function loadBaselineFindingIdsV2(relativePath: string, baseDirectory: string): Promise<BaselineLoadResultV2> {
  if (!isAdmittedRelativePath(relativePath)) {
    return Object.freeze({ ok: false as const, exitCode: 2 as const, message: 'Baseline path is not admitted.' });
  }
  const target = resolve(baseDirectory, relativePath);
  const linkStat = await lstat(target).catch(() => undefined);
  if (linkStat === undefined) {
    return Object.freeze({ ok: false as const, exitCode: 2 as const, message: 'Baseline file could not be read.' });
  }
  if (linkStat.isSymbolicLink() || !linkStat.isFile()) {
    return Object.freeze({ ok: false as const, exitCode: 2 as const, message: 'Baseline file is invalid.' });
  }
  const handle = await open(target, 'r').catch(() => undefined);
  if (handle === undefined) {
    return Object.freeze({ ok: false as const, exitCode: 2 as const, message: 'Baseline file could not be read.' });
  }
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_BASELINE_BYTES) {
      return Object.freeze({ ok: false as const, exitCode: 2 as const, message: 'Baseline file is invalid.' });
    }
    const bytes = new Uint8Array(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, offset));
    const parsed: unknown = JSON.parse(text);
    const findingIds = extractBaselineIds(parsed);
    if (findingIds === undefined) {
      return Object.freeze({ ok: false as const, exitCode: 2 as const, message: 'Baseline file is invalid.' });
    }
    return Object.freeze({ ok: true as const, findingIds });
  } catch {
    return Object.freeze({ ok: false as const, exitCode: 2 as const, message: 'Baseline file is invalid.' });
  } finally {
    await handle.close().catch(() => undefined);
  }
}

/**
 * The risk model lives in `@hub/scanner-core/result-v2/scoring` and nowhere else. This wrapper used
 * to restate the weights, the severity floors and the complexity table, so a scoring change in the
 * authority silently diverged from every filtered CLI report. Only the policy-version label is
 * carried over from the incoming assessment, because it names the model the caller already ran.
 */
function recomputeAssessment(
  prior: ScannerResultV2['assessment'],
  findings: readonly FindingV2[],
  complexity: ScannerResultV2['workflow']['complexity'],
  scorePotential: boolean,
): ScannerResultV2['assessment'] {
  if (prior === null) return null;
  return Object.freeze({ ...recomputeAssessmentFromFindingsV2(findings, complexity, { scorePotential }), scoringPolicyVersion: prior.scoringPolicyVersion });
}

/** Filters findings by severity/confidence/baseline while preserving contract-valid assessments. */
export function filterBatchResultV2(batch: BatchResultV2, options: FindingFilterOptionsV2 = {}): FilteredBatchResultV2 {
  if (!batch.ok) return Object.freeze({ batch, baselineSuppressed: 0 });
  const minSev = options.minSeverity ? SEVERITY_RANK[options.minSeverity] : 0;
  const minConf = options.minConfidence ? CONFIDENCE_RANK[options.minConfidence] : 0;
  const baseline = options.baselineIds;
  if (minSev === 0 && minConf === 0 && (baseline === undefined || baseline.size === 0)) {
    return Object.freeze({ batch, baselineSuppressed: 0 });
  }
  let baselineSuppressed = 0;
  let changed = false;
  const items: BatchItemV2[] = batch.items.map((item) => {
    if (item.status !== 'COMPLETED' || !item.result?.ok) return item;
    const result = item.result.result;
    const kept: FindingV2[] = [];
    for (const finding of result.findings) {
      if (minSev > 0 && SEVERITY_RANK[finding.severity] < minSev) continue;
      if (minConf > 0 && CONFIDENCE_RANK[finding.confidence] < minConf) continue;
      if (baseline?.has(finding.findingId)) {
        baselineSuppressed += 1;
        continue;
      }
      kept.push(finding);
    }
    if (kept.length === result.findings.length) return item;
    changed = true;
    // Re-filtering must score the way the original run scored, so the profile travels with the
    // result rather than being re-specified by the caller.
    const scorePotential = shouldScorePotentialV2(result.profile.id, result.profile.version);
    const nextResult: ScannerResultV2 = Object.freeze({
      ...result,
      findings: Object.freeze(kept) as FindingV2[],
      assessment: recomputeAssessment(result.assessment, kept, result.workflow.complexity, scorePotential),
    });
    return Object.freeze({
      ...item,
      result: Object.freeze({ ok: true as const, result: nextResult }),
    });
  });
  if (!changed) return Object.freeze({ batch, baselineSuppressed });
  return Object.freeze({
    batch: Object.freeze({ ...batch, items: Object.freeze(items) }),
    baselineSuppressed,
  });
}
