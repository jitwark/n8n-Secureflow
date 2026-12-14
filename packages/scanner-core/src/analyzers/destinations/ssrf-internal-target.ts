import type { NormalizedWorkflow, NormalizedWorkflowNode } from '../../workflow';
import type { ScanFinding } from '../../policy/policy';
import { nodeFinding } from '../../policy/policy-helpers';
import { isHttpEgressNodeType, isMcpNodeType } from '../../policy/node-type-catalog';

export type InternalTargetClassV1 = 'IMDS' | 'LOOPBACK' | 'PRIVATE_NETWORK' | 'IPV4_MAPPED_IPV6';

export type InternalTargetVerdictV1 =
  | Readonly<{ matched: false }>
  | Readonly<{ matched: true; targetClass: InternalTargetClassV1; normalizedHost: string; approved: boolean }>;

const MAX_SSRF_FINDINGS = 25; const MAX_PARAMETER_DEPTH = 64;

/** Cloud metadata services: AWS, ECS, Alibaba, AWS IPv6, GCP. */
const IMDS_HOSTS: ReadonlySet<string> = new Set([
  '169.254.169.254', '169.254.170.2', '100.100.100.200', 'fd00:ec2::254', 'metadata.google.internal', 'metadata.goog',
]);
const TARGET_CLASS_LABEL: Readonly<Record<InternalTargetClassV1, string>> = Object.freeze({
  IMDS: 'cloud metadata', LOOPBACK: 'loopback', PRIVATE_NETWORK: 'private network', IPV4_MAPPED_IPV6: 'IPv4-mapped IPv6 internal',
});

type MatchedTarget = Readonly<{ targetClass: InternalTargetClassV1; normalizedHost: string }>; type UrlCandidate = Readonly<{ path: string; value: string }>;

/** Pure: no DNS, no network, no host table. Unparseable input and non-HTTP schemes stay silent. */
export function classifyInternalTargetHost(rawUrl: string, approvedDomains?: readonly string[]): InternalTargetVerdictV1 {
  if (typeof rawUrl !== 'string') return { matched: false };
  const host = parseHttpHost(rawUrl);
  if (host === undefined) return { matched: false };
  const target = evaluateHost(host);
  if (target === undefined) return { matched: false };
  const approved = isApprovedTarget(target.normalizedHost, host, approvedDomains);
  return Object.freeze({ matched: true, targetClass: target.targetClass, normalizedHost: target.normalizedHost, approved });
}

/** Every HTTP/MCP egress node's literal `http(s)://` parameter value, classified and reported. */
export function analyzeSsrfInternalTargets(workflow: NormalizedWorkflow, approvedDomains?: readonly string[]): ScanFinding[] {
  const findings: ScanFinding[] = [];
  for (const node of workflow.nodes) {
    if (!isHttpEgressNodeType(node.type) && !isMcpNodeType(node.type)) continue;
    for (const candidate of collectUrlCandidates(node.parameters)) {
      if (findings.length >= MAX_SSRF_FINDINGS) return findings;
      const verdict = classifyInternalTargetHost(candidate.value, approvedDomains);
      if (!verdict.matched || verdict.approved) continue;
      findings.push(ssrfFinding(node, candidate.path, verdict, requestScheme(candidate.value)));
    }
  }
  return findings;
}

function parseHttpHost(rawUrl: string): string | undefined {
  let parsed: URL;
  try { parsed = new URL(rawUrl.trim()); } catch { return undefined; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined;
  const hostname = parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']') ? parsed.hostname.slice(1, -1) : parsed.hostname;
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return host.length === 0 ? undefined : host;
}

function evaluateHost(host: string): MatchedTarget | undefined {
  const mapped = decodeIpv4Mapped(host);
  const mappedClass = mapped === undefined ? undefined : classifyIpv4(mapped);
  if (mapped !== undefined) return mappedClass === undefined ? undefined : { targetClass: 'IPV4_MAPPED_IPV6', normalizedHost: mapped };
  if (host.includes(':')) {
    const ipv6Class = classifyIpv6(host);
    return ipv6Class === undefined ? undefined : { targetClass: ipv6Class, normalizedHost: host };
  }
  if (IMDS_HOSTS.has(host)) return { targetClass: 'IMDS', normalizedHost: host };
  if (host === 'localhost' || host.endsWith('.localhost')) return { targetClass: 'LOOPBACK', normalizedHost: host };
  const dotted = decodeIpv4(host);
  if (dotted === undefined) return undefined;
  const ipv4Class = classifyIpv4(dotted);
  return ipv4Class === undefined ? undefined : { targetClass: ipv4Class, normalizedHost: dotted };
}

function classifyIpv4(address: string): InternalTargetClassV1 | undefined {
  if (IMDS_HOSTS.has(address)) return 'IMDS';
  const octets = address.split('.').map((part) => Number.parseInt(part, 10));
  const [first, second] = octets;
  if (first === undefined || second === undefined || octets.length !== 4) return undefined;
  if (first === 127 || address === '0.0.0.0') return 'LOOPBACK';
  if (first === 10 || (first === 192 && second === 168) || (first === 169 && second === 254)) return 'PRIVATE_NETWORK';
  if (first === 172 && second >= 16 && second <= 31) return 'PRIVATE_NETWORK';
  return undefined;
}

function classifyIpv6(host: string): InternalTargetClassV1 | undefined {
  if (IMDS_HOSTS.has(host)) return 'IMDS';
  if (host === '::1' || host === '::') return 'LOOPBACK';
  const value = parseHextet(host.split(':')[0]);
  if (value === undefined) return undefined;
  if ((value >= 0xfe80 && value <= 0xfebf) || (value >= 0xfc00 && value <= 0xfdff)) return 'PRIVATE_NETWORK';
  return undefined;
}

/** `::ffff:a.b.c.d` and `::ffff:XXXX:YYYY` both decode to the embedded IPv4 the runtime would dial. */
function decodeIpv4Mapped(host: string): string | undefined {
  const prefix = '::ffff:';
  if (!host.startsWith(prefix)) return undefined;
  const rest = host.slice(prefix.length);
  if (!rest.includes(':')) return decodeIpv4(rest);
  const [high, low, extra] = rest.split(':');
  if (extra !== undefined) return undefined;
  const highValue = parseHextet(high);
  const lowValue = parseHextet(low);
  return highValue === undefined || lowValue === undefined ? undefined : toDotted(highValue * 0x10000 + lowValue);
}

function parseHextet(group: string | undefined): number | undefined {
  return group !== undefined && /^[0-9a-f]{1,4}$/.test(group) ? Number.parseInt(group, 16) : undefined;
}

/** Alternate IPv4 spellings: decimal (`2852039166`), hex (`0x7f000001`), octal (`0177.0.0.1`), and
 * shortened forms where the trailing part fills the remaining bytes (`127.1` is `127.0.0.1`). */
function decodeIpv4(host: string): string | undefined {
  const parts = host.split('.');
  if (parts.length === 0 || parts.length > 4) return undefined;
  const numbers: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === undefined) return undefined;
    numbers.push(parsed);
  }
  const last = numbers.pop();
  if (last === undefined || last >= 256 ** (4 - numbers.length)) return undefined;
  if (numbers.some((value) => value > 255)) return undefined;
  return toDotted(numbers.reduce((total, value, index) => total + value * 256 ** (3 - index), last));
}

function parseIpv4Part(part: string): number | undefined {
  if (part.length === 0 || part.length > 10) return undefined;
  const lowered = part.toLowerCase();
  if (lowered.startsWith('0x')) return parseDigits(lowered.slice(2), 16);
  if (part.length > 1 && part.startsWith('0')) return parseDigits(part.slice(1), 8);
  return parseDigits(part, 10);
}

function parseDigits(digits: string, radix: 8 | 10 | 16): number | undefined {
  const shape = radix === 16 ? /^[0-9a-f]+$/ : radix === 8 ? /^[0-7]+$/ : /^[0-9]+$/;
  return shape.test(digits) ? Number.parseInt(digits, radix) : undefined;
}

function toDotted(total: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(total / 2 ** shift) % 256).join('.');
}

/** Case-insensitive exact host or subdomain-suffix approval; an approved internal host still matches. */
function isApprovedTarget(normalizedHost: string, rawHost: string, approvedDomains?: readonly string[]): boolean {
  for (const domain of approvedDomains ?? []) {
    const approved = typeof domain === 'string' ? normalizeApprovedDomain(domain) : undefined;
    if (approved === undefined) continue;
    if ([normalizedHost, rawHost].some((host) => host === approved || host.endsWith(`.${approved}`))) return true;
  }
  return false;
}

function normalizeApprovedDomain(domain: string): string | undefined {
  const trimmed = domain.trim().toLowerCase();
  const host = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed;
  return host.length === 0 || /[\s/?#@]/.test(host) ? undefined : host.replace(/\.$/, '');
}

function collectUrlCandidates(parameters: Record<string, unknown>): readonly UrlCandidate[] {
  const candidates: UrlCandidate[] = []; const seen = new WeakSet<object>();
  const walk = (value: unknown, path: string, depth: number): void => {
    if (depth > MAX_PARAMETER_DEPTH) return;
    if (typeof value === 'string') {
      // `=`-prefixed and `{{ }}` values are dynamic expressions already covered by taint rules.
      if (value.startsWith('=') || value.includes('{{')) return;
      const trimmed = value.trim();
      const lowered = trimmed.toLowerCase();
      if (lowered.startsWith('http://') || lowered.startsWith('https://')) candidates.push({ path, value: trimmed });
      return;
    }
    if (typeof value !== 'object' || value === null || seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      const children: readonly unknown[] = value;
      for (let index = 0; index < children.length; index += 1) walk(children[index], joinPath(path, String(index)), depth + 1);
      return;
    }
    for (const [key, child] of Object.entries(value)) walk(child, joinPath(path, key), depth + 1);
  };
  walk(parameters, '', 0);
  return candidates.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
}

function joinPath(prefix: string, segment: string): string { return prefix.length === 0 ? segment : `${prefix}.${segment}`; }

function requestScheme(value: string): 'HTTP' | 'HTTPS' { return value.toLowerCase().startsWith('https://') ? 'HTTPS' : 'HTTP'; }

function ssrfFinding(node: NormalizedWorkflowNode, parameterPath: string, verdict: Extract<InternalTargetVerdictV1, { matched: true }>, scheme: 'HTTP' | 'HTTPS'): ScanFinding {
  return nodeFinding({
    policyId: 'SSRF_INTERNAL_TARGET', severity: 'HIGH', node, confidence: 'HIGH',
    evidence: { parameterPath, targetClass: verdict.targetClass, hostname: verdict.normalizedHost, approved: false, scheme },
    message: `Parameter "${parameterPath}" requests a ${TARGET_CLASS_LABEL[verdict.targetClass]} destination (${verdict.normalizedHost}).`,
    remediation: 'Replace the internal destination with a public endpoint, or admit the host explicitly through the approved-domain allowlist after confirming it is intentional.',
  });
}
