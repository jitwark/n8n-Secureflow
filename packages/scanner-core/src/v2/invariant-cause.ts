/**
 * The one classifier behind `TOOL_INVARIANT_FAILED`.
 *
 * Before this module every internal failure surfaced as the same opaque code: the outer `catch`
 * in `scanWorkflowV2` discarded the exception and the operator saw "Scanner encountered an
 * internal invariant failure" with no way to tell an authority drift from a composition rejection
 * from a bug. That is unusable in production and unactionable in a bug report.
 *
 * The cause is a fixed vocabulary, never the exception text. A thrown message can contain a node
 * name, a parameter value, or a credential the analyzer just scanned, so it must not cross this
 * boundary — only the already-public error class name does, sanitized and truncated.
 */

export type InvariantCause =
  | 'INVARIANT_AUTHORITY_MISMATCH'
  | 'INVARIANT_COMPOSE_REJECTED'
  | 'INVARIANT_UNADMITTED_RULE'
  | 'INVARIANT_SPAN_ACCOUNTING'
  | `INVARIANT_UNCAUGHT:${string}`;

const CAUSE_PREFIX = 'INVARIANT_UNCAUGHT:';
const MAX_NAME_CHARS = 40;
const UNSAFE_NAME_CHARS = /[^A-Za-z0-9_]/g;

/**
 * An invariant failure whose cause is already known at the throw site. Carrying the cause on the
 * error (rather than in its message) is what keeps the classifier from ever reading free text.
 */
export class ScannerInvariantError extends Error {
  readonly causeCode: InvariantCause;

  constructor(causeCode: InvariantCause) {
    super(causeCode);
    this.name = 'ScannerInvariantError';
    this.causeCode = causeCode;
  }
}

/**
 * Deterministic, non-leaking classification of an unexpected throw.
 *
 * The error class name is public API surface, not data: `TypeError`, `RangeError` and
 * `SemanticCatalogueAdmissionError` are safe to publish. Everything else about the error — message,
 * stack, custom properties — is discarded. An error with no usable class name classifies as
 * `Unknown` rather than guessing.
 */
export function invariantCauseForUnknown(error: unknown): InvariantCause {
  if (error instanceof ScannerInvariantError) return error.causeCode;
  const name = errorConstructorName(error);
  if (name === undefined) return `${CAUSE_PREFIX}Unknown`;
  return `${CAUSE_PREFIX}${name}`;
}

function errorConstructorName(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null) return undefined;
  try {
    const constructor: unknown = (error as { constructor?: unknown }).constructor;
    if (typeof constructor !== 'function') return undefined;
    const name: unknown = constructor.name;
    if (typeof name !== 'string' || name.length === 0) return undefined;
    const sanitized = name.replace(UNSAFE_NAME_CHARS, '').slice(0, MAX_NAME_CHARS);
    return sanitized.length === 0 ? undefined : sanitized;
  } catch {
    // A thrown object can carry a `constructor` accessor that throws. Reading it must never cost
    // the scan its verdict, and the safest answer about an unreadable error is that it is unknown.
    return undefined;
  }
}
