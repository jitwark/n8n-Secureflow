import type { ScanWorkflowResult } from '../engine';
import type { CanonicalScanFinding } from '@hub/scanner-core/policy';
import { safeReportText } from './report-safe-content';

/** GitHub rejects a PR comment over 65,536 characters; leave room for the marker and headings. */
const MAX_COMMENT_CHARS = 60_000;
export const MARKDOWN_REPORT_MARKER = '<!-- sfscanner-report -->';
const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const;
const ALERT: Readonly<Record<string, string>> = Object.freeze({ CRITICAL: 'CAUTION', HIGH: 'WARNING' });

function gradeOf(scan: ScanWorkflowResult): string {
  const summary = scan.summary ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  if (summary.critical > 0) return 'CRITICAL';
  if (summary.high > 0) return 'HIGH';
  if (summary.medium > 0) return 'MEDIUM';
  if (summary.low > 0) return 'LOW';
  return 'CLEAN';
}

function ordered(findings: readonly CanonicalScanFinding[]): readonly CanonicalScanFinding[] {
  return [...findings].sort((left, right) => {
    const bySeverity = SEVERITY_ORDER.indexOf(left.severity) - SEVERITY_ORDER.indexOf(right.severity);
    if (bySeverity !== 0) return bySeverity;
    return left.policyId < right.policyId ? -1 : left.policyId > right.policyId ? 1 : 0;
  });
}

function whereOf(finding: CanonicalScanFinding): string {
  const located = finding.location as Readonly<Record<string, unknown>>;
  const label = located.nodeName ?? located.nodeId ?? located.pointer ?? 'workflow';
  return safeReportText(String(label), 180);
}

function findingSection(finding: CanonicalScanFinding, index: number): string {
  const lines = [
    `### ${index + 1}. ${safeReportText(finding.title, 180)}`,
    '',
    `- Rule: \`${safeReportText(finding.policyId, 120)}\``,
    `- Severity: ${finding.severity} · Confidence: ${finding.confidence}`,
    `- Where: ${whereOf(finding)}`,
    '',
    safeReportText(finding.message),
    '',
    `**Why it matters** ${safeReportText(finding.whyItMatters)}`,
    '',
    `**Fix** ${safeReportText(finding.remediation)}`,
  ];
  const alert = ALERT[finding.severity];
  return alert === undefined ? lines.join('\n') : [`> [!${alert}]`, `> ${safeReportText(finding.title, 180)}`, '', ...lines].join('\n');
}

/**
 * A PR-ready Markdown report.
 *
 * The marker comment makes the body idempotent: a posting job can find its previous comment and
 * edit it instead of stacking a new one on every push. Output is bounded so a large scan cannot
 * produce a body GitHub refuses, and the truncation says so rather than silently dropping findings.
 */
export function buildMarkdownReport(scan: ScanWorkflowResult): string {
  const findings = ordered(scan.findings);
  const summary = scan.summary ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const header = [
    MARKDOWN_REPORT_MARKER,
    '## sfscanner report',
    '',
    `**Grade: ${gradeOf(scan)}** · ${findings.length} ${findings.length === 1 ? 'finding' : 'findings'}`,
    '',
    '| Severity | Count |',
    '| --- | --- |',
    `| Critical | ${summary.critical} |`,
    `| High | ${summary.high} |`,
    `| Medium | ${summary.medium} |`,
    `| Low | ${summary.low} |`,
    `| Info | ${summary.info} |`,
    '',
  ].join('\n');

  const body: string[] = [];
  let used = header.length;
  let omitted = 0;
  for (const [index, finding] of findings.entries()) {
    const section = `\n${findingSection(finding, index)}\n`;
    if (used + section.length > MAX_COMMENT_CHARS) {
      omitted = findings.length - index;
      break;
    }
    body.push(section);
    used += section.length;
  }
  const footer = omitted === 0
    ? ''
    : `\n> [!NOTE]\n> ${omitted} more ${omitted === 1 ? 'finding' : 'findings'} omitted to stay inside the GitHub comment limit. Run \`sfscanner scan\` locally for the full list.\n`;
  return `${header}${body.join('')}${footer}`;
}

/** A one-line summary, used where a full report would be noise. */
export function buildMarkdownSummary(scan: ScanWorkflowResult): string {
  const summary = scan.summary;
  if (summary === undefined) return `${MARKDOWN_REPORT_MARKER} sfscanner: no summary available.`;
  const grade = gradeOf(scan);
  if (grade === 'CLEAN') return `${MARKDOWN_REPORT_MARKER} sfscanner: no findings.`;
  return `${MARKDOWN_REPORT_MARKER} sfscanner: ${grade} — ${summary.critical} critical, ${summary.high} high, ${summary.medium} medium, ${summary.low} low.`;
}
