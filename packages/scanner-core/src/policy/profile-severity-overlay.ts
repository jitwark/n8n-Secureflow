/**
 * Profile-scoped severity overlay for the `strict@3.0.0` profile.
 *
 * The rule catalogue (`rule-catalog.ts`, and the V2 structural policy table beside it) remains the
 * single severity authority: every rule's `defaultSeverity` is what `standard@3.0.0`,
 * `beta-default@2.0.0` and `beta-hardened@2.0.0` report, byte-identically to previous releases.
 * `strict@3.0.0` is the one profile that deliberately re-reads three catalogue rules at a higher
 * severity, so this file is a *view* over the catalogue — never a second source of truth. It is
 * intentionally dependency-free so the overlay cannot drift with an import graph, and it is
 * deterministic: same profile/rule/base severity always yields the same answer.
 *
 * Escalation rationale, one line each:
 * - `WEBHOOK_EXPOSURE` MEDIUM → HIGH: an unauthenticated ingress is reachable by anyone on the
 *   network, which the strict posture does not accept as a medium-tier finding.
 * - `UNKNOWN_NODE_PACKAGE` LOW → MEDIUM: strict scans run on code you did not author, so a node
 *   package the catalogue has never reviewed is a supply-chain question, not a footnote.
 * - `SSRF_INTERNAL_TARGET` HIGH → CRITICAL: a server-side request aimed at an internal address is
 *   only blocked by network policy, so strict treats it as the top tier.
 */

export type OverlaySeverityV1 = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

/** The only profile whose findings are escalated, and only at this exact version. */
const OVERLAY_PROFILE_ID = 'strict';
const OVERLAY_PROFILE_VERSION = '3.0.0';

/**
 * The complete strict escalation table. Frozen, because a caller that mutates it would silently
 * change every subsequent verdict in the same process.
 */
export const STRICT_SEVERITY_OVERLAY_V3: Readonly<Record<string, OverlaySeverityV1>> = Object.freeze({
  WEBHOOK_EXPOSURE: 'HIGH',
  UNKNOWN_NODE_PACKAGE: 'MEDIUM',
  SSRF_INTERNAL_TARGET: 'CRITICAL',
});

const isOverlayProfileV2 = (profileId: unknown, profileVersion: unknown): boolean =>
  profileId === OVERLAY_PROFILE_ID && profileVersion === OVERLAY_PROFILE_VERSION;

/**
 * Returns the strict severity for `ruleId` when the profile is exactly `strict@3.0.0` and the rule
 * is in the overlay table; otherwise returns `baseSeverity` untouched. Never throws: a non-string
 * profile or rule id is treated as "no overlay" rather than a programming error, so a partially
 * formed scan configuration degrades to catalogue behaviour instead of aborting a scan.
 */
export function resolveProfileRuleSeverityV2(
  profileId: string,
  profileVersion: string,
  ruleId: string,
  baseSeverity: OverlaySeverityV1,
): OverlaySeverityV1 {
  if (!isOverlayProfileV2(profileId, profileVersion)) return baseSeverity;
  if (typeof ruleId !== 'string') return baseSeverity;
  if (!Object.prototype.hasOwnProperty.call(STRICT_SEVERITY_OVERLAY_V3, ruleId)) return baseSeverity;
  return STRICT_SEVERITY_OVERLAY_V3[ruleId] ?? baseSeverity;
}

/**
 * Whether this profile derives a "potential" score band from findings (`strict@3.0.0` only).
 * Kept explicit rather than inferred from the overlay table, so an empty overlay can never turn
 * potential scoring on or off by accident.
 */
export function shouldScorePotentialV2(profileId: string, profileVersion: string): boolean {
  return isOverlayProfileV2(profileId, profileVersion);
}
