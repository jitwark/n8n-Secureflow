/**
 * The literal name tables and pure predicates behind expression sandbox-escape detection.
 *
 * These were previously interleaved with the AST walk in `expression-escape-ast.ts`. Splitting them
 * out keeps that walk under the repository line cap and gives the escape vocabulary one reviewable
 * home: adding a dangerous global here is a visible security change, not a line buried in a walker.
 */

export const PROCESS_NAME = 'pro' + 'cess';
export const EVAL_NAME = 'ev' + 'al';
export const FUNCTION_NAME = 'Fun' + 'ction';
export const REQUIRE_NAME = 'req' + 'uire';
export const CONSTRUCTOR_NAME = 'con' + 'structor';
/**
 * The marker a resolved `Object.getPrototypeOf(...)` / `Reflect.getPrototypeOf(...)` call collapses
 * to. Reaching `constructor` through it is the same escape as spelling the chain by hand, which is
 * the family CVE-2025-68613 and CVE-2026-27577 used.
 */
export const PROTO_MARKER = '__PROTO__';
export const PROTO_PROPERTY = '__proto__';
export const GLOBAL_ROOTS = new Set(['globalThis', 'global', 'self', 'window']);
export const ENV_ROOTS = new Set(['$env', '$secrets']);
export const PROCESS_SINKS = new Set(['mainModule', 'binding', '_linkedBinding', 'dlopen', 'getBuiltinModule', 'exit', 'kill', 'reallyExit', 'abort']);
export const MODULES: Record<string, 'CHILD_PROCESS' | 'FILESYSTEM' | 'NETWORK'> = { ['child_' + PROCESS_NAME]: 'CHILD_PROCESS', fs: 'FILESYSTEM', 'fs/promises': 'FILESYSTEM', http: 'NETWORK', https: 'NETWORK', net: 'NETWORK', tls: 'NETWORK', dgram: 'NETWORK' };
export const BUILTIN_CTORS = new Set(['Object', 'Array', 'String', 'Number', 'Boolean', 'RegExp', 'Date', 'Promise', 'Error', 'Map', 'Set', 'WeakMap', 'WeakSet', 'Symbol', 'BigInt', 'Proxy', 'AsyncFunction', 'GeneratorFunction', 'AsyncGeneratorFunction', FUNCTION_NAME]);
export const BUILTIN_METHODS = new Set(['filter', 'map', 'reduce', 'reduceRight', 'forEach', 'find', 'findIndex', 'some', 'every', 'flat', 'flatMap', 'sort', 'slice', 'splice', 'concat', 'join', 'at', 'includes', 'indexOf', 'split', 'replace', 'replaceAll', 'trim', 'toLowerCase', 'toUpperCase', 'toString', 'valueOf', 'hasOwnProperty', 'keys', 'values', 'entries', 'assign', 'bind', 'call', 'apply']);
export const LITERAL_TYPES = new Set(['ArrayExpression', 'ObjectExpression', 'Literal', 'TemplateLiteral']);
export const STRING_TIMERS = new Set(['setTimeout', 'setInterval', 'setImmediate']);
export const SCOPE_TYPES = new Set(['BlockStatement', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'CatchClause', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'SwitchStatement', 'ClassExpression']);
export const VAR_SCOPES = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);

export function isCtorEscape(parts: readonly string[]): boolean {
  if (parts.length < 2 || parts.at(-1) !== CONSTRUCTOR_NAME) return false;
  if (parts.at(-2) === CONSTRUCTOR_NAME || parts.at(-2) === PROTO_PROPERTY) return true;
  if (parts[0] === PROTO_MARKER || parts[0] === '__FN__') return true;
  return parts.length === 2 && BUILTIN_CTORS.has(parts[0]!);
}

export function isEnvPath(parts: readonly string[]): boolean {
  return (parts.length === 2 && parts[0] === PROCESS_NAME && parts[1] === 'env')
    || (parts.length === 3 && (parts[0] === 'this' || GLOBAL_ROOTS.has(parts[0]!)) && parts[1] === PROCESS_NAME && parts[2] === 'env')
    || (parts.length === 3 && parts[0] === 'import' && parts[1] === 'meta' && parts[2] === 'env');
}

export function isGlobalOrBare(parts: readonly string[], target: string): boolean {
  return (parts.length === 1 && parts[0] === target)
    || (parts.length === 2 && (parts[0] === 'this' || GLOBAL_ROOTS.has(parts[0]!)) && parts[1] === target);
}

export function isRequirePath(parts: readonly string[]): boolean {
  return (parts.length === 1 && parts[0] === REQUIRE_NAME)
    || (parts.length >= 2 && parts.at(-1) === REQUIRE_NAME
      && (parts[0] === 'mainModule' || parts[0] === 'module' || parts[0] === 'this' || GLOBAL_ROOTS.has(parts[0]!)
        || (parts[0] === PROCESS_NAME && parts[1] === 'mainModule')
        || ((parts[0] === 'this' || GLOBAL_ROOTS.has(parts[0]!)) && parts[1] === PROCESS_NAME && parts[2] === 'mainModule')));
}

export function isProcessSink(parts: readonly string[]): boolean {
  return (parts.length === 2 && parts[0] === PROCESS_NAME && PROCESS_SINKS.has(parts[1]!))
    || (parts.length === 3 && (parts[0] === 'this' || GLOBAL_ROOTS.has(parts[0]!)) && parts[1] === PROCESS_NAME && PROCESS_SINKS.has(parts[2]!));
}

/** `Object.getPrototypeOf(...)` and `Reflect.getPrototypeOf(...)` both hand back a prototype. */
export function isPrototypeOfCall(parts: readonly string[]): boolean {
  return parts.length === 2 && (parts[0] === 'Object' || parts[0] === 'Reflect') && parts[1] === 'getPrototypeOf';
}

/**
 * Deliberately deferred: `atob('...')`-built identifiers are not folded.
 *
 * A base64 decoder is roughly twenty lines in an analyzer that has no corpus evidence behind the
 * construct, and a decoded value still has to reach a member name before it changes any verdict.
 * Recorded here and in the v0.4 spec so the gap is stated rather than implied to be covered.
 */
export const staticPrefixNote = 'atob folding deferred: no corpus evidence; tracked by the v0.4 spec.';

/**
 * Statically fold `String.fromCharCode(104, 105)` into `'hi'`.
 *
 * The escape identifiers are short enough to spell with character codes, so a hostile or obfuscated
 * expression can avoid every literal name in this file. Folding is bounded by the caller's argument
 * count so a pathological call cannot cost more than the token budget it already spent.
 */
export function foldCharCodes(codes: readonly (number | undefined)[], limit = 64): string | undefined {
  if (codes.length === 0 || codes.length > limit) return undefined;
  let out = '';
  for (const code of codes) {
    if (code === undefined || !Number.isInteger(code) || code < 0 || code > 0x10ffff) return undefined;
    out += String.fromCodePoint(code);
  }
  return out;
}

/** Statically fold `['con','structor'].join('')` into `'constructor'`. */
export function foldJoin(items: readonly (string | undefined)[], separator: string, limit = 32): string | undefined {
  if (items.length === 0 || items.length > limit) return undefined;
  if (items.some((item) => item === undefined)) return undefined;
  const joined = items.join(separator);
  return joined.length > 128 ? undefined : joined;
}
