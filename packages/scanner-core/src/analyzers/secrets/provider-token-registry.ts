import {
  PROVIDER_TOKEN_PATTERNS,
  classifierPattern,
  type ProviderTokenPattern,
} from '../../provider-token-patterns';

const MAX_PROVIDER_TOKEN_CHARS = 4_096;
const wrapperPattern = /^(?:<([^>\r\n]{1,512})>|\[([^\]\r\n]{1,512})\])$/;

export type ProviderTokenClassification = Readonly<{ kind: string }>;
export type ProviderTokenGrammar = Readonly<ProviderTokenPattern>;

function freezeGrammar(entry: ProviderTokenPattern): ProviderTokenGrammar {
  return Object.freeze({
    ...entry,
    surfaces: Object.freeze([...entry.surfaces]),
    provenance: Object.freeze({ ...entry.provenance }),
    canary: Object.freeze({ ...entry.canary }),
  });
}

/** Reviewed provider grammars. SecureFlow's own key remains redaction-only by policy. */
export const PROVIDER_TOKEN_GRAMMARS_V2 = Object.freeze(
  PROVIDER_TOKEN_PATTERNS.map(freezeGrammar),
);

const REGEX_META = new Set(['\\', '^', '$', '.', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}']);

const classifiedGrammars = PROVIDER_TOKEN_GRAMMARS_V2
  .filter((entry) => entry.surfaces.includes('classify'))
  .map((entry) => ({ kind: entry.kind, pattern: classifierPattern(entry), prefixLength: staticPrefixLength(entry.body) }));

const PREFIX_LENGTH_BY_KIND: ReadonlyMap<string, number> = new Map(
  classifiedGrammars.map((grammar) => [grammar.kind, grammar.prefixLength] as const),
);

export function staticPrefixLength(body: string): number {
  let index = 0;
  while (index < body.length && !REGEX_META.has(body[index]!)) index += 1;
  return index;
}

/**
 * Deterministic winner among overlapping grammars. Longest static prefix wins; an exact tie is
 * broken by ascending `kind`, which is a plain code-unit comparison so the result cannot depend on
 * locale, grammar order, or the iteration order of a `Set`/`Map`.
 */
export function selectProviderMatch(
  kinds: readonly string[],
  prefixLengthByKind: ReadonlyMap<string, number>,
): string | undefined {
  let winner: string | undefined;
  for (const kind of kinds) {
    if (winner === undefined) { winner = kind; continue; }
    const candidatePrefix = prefixLengthByKind.get(kind) ?? 0;
    const winnerPrefix = prefixLengthByKind.get(winner) ?? 0;
    if (candidatePrefix > winnerPrefix || (candidatePrefix === winnerPrefix && kind < winner)) winner = kind;
  }
  return winner;
}

/** Return a provider label only when the entire value (or one reviewed wrapper) matches. */
export function classifyProviderToken(value: unknown): ProviderTokenClassification | undefined {
  if (typeof value !== 'string') return undefined;
  const candidate = value.trim();
  if (candidate.length === 0 || candidate.length > MAX_PROVIDER_TOKEN_CHARS) return undefined;

  const direct = matchClassifiedGrammar(candidate);
  if (direct) return Object.freeze({ kind: direct });

  const wrapper = wrapperPattern.exec(candidate);
  if (!wrapper) return undefined;
  const inner = (wrapper[1] ?? wrapper[2]).trim();
  const wrapped = matchClassifiedGrammar(inner);
  return wrapped ? Object.freeze({ kind: wrapped }) : undefined;
}

function matchClassifiedGrammar(value: string): string | undefined {
  const matches: string[] = [];
  for (const grammar of classifiedGrammars) if (grammar.pattern.test(value)) matches.push(grammar.kind);
  return selectProviderMatch(matches, PREFIX_LENGTH_BY_KIND);
}
