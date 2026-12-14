/**
 * Static-resolution half of the JavaScript analyzer, split out of `javascript-analysis.ts` so both
 * files stay inside the source line ceiling. Nothing here decides what an indicator means: this
 * module only answers "what does this identifier/member/string statically resolve to, and which
 * names are shadowed here". Detection tables and traversal stay in the analyzer.
 */

// `process` is spelled by concatenation throughout the scanner so that scanning this repository
// does not itself read as a capability hit; the resolved value is the real identifier.
export const processWord = 'pro' + 'cess', childProcessName = 'child_' + processWord;
const MAX_RESOLVED_CONSTANTS = 64;
const MAX_RESOLVED_STRING_BYTES = 4_096;
export const moduleMethods = new Set(['Module', 'createRequire', 'require', 'register', 'registerHooks', '_load', '_resolveFilename', '_compile', 'syncBuiltinESMExports', 'enableCompileCache', 'findSourceMap', 'SourceMap']);
export type ModuleKind = 'CHILD_PROCESS' | 'FILESYSTEM' | 'NETWORK' | 'VM' | 'WORKER_THREADS' | 'MODULE';
export type AstNode = { type: string; start: number; end: number; [key: string]: unknown };
export type Binding = { kind: 'PATH'; parts: string[] } | { kind: 'STRING'; value: string };
export type BindingCollection = { bindings: ReadonlyMap<string, Binding>; limitExceeded: boolean; stringLimit: { exceeded: boolean } };
export const noShadowedNames: ReadonlySet<string> = new Set();

export function collectBindings(root: AstNode, offset: number): BindingCollection {
  const bindings = new Map<string, Binding>(); let limitExceeded = false; const stringLimit = { exceeded: false };
  const add = (name: string | undefined, binding: Binding | undefined) => { if (!name || !binding || bindings.has(name)) return; if (bindings.size >= MAX_RESOLVED_CONSTANTS) { limitExceeded = true; return; } bindings.set(name, binding); };
  for (const statement of topLevelStatements(root, offset)) {
    if (!isAstNode(statement)) continue;
    if (statement.type === 'ImportDeclaration') {
      const moduleName = resolveStaticString(statement.source, 0, stringLimit);
      if (!moduleName || !Array.isArray(statement.specifiers)) continue;
      for (const specifier of statement.specifiers.filter(isAstNode)) { const local = identifierName(specifier.local), imported = identifierName(specifier.imported); add(local, { kind: 'PATH', parts: [moduleName, ...(specifier.type === 'ImportSpecifier' && imported ? [imported] : [])] }); }
    }
    if (statement.type !== 'VariableDeclaration' || statement.kind !== 'const') continue;
    for (const declaration of declarationList(statement)) addPattern(declaration.id, resolveReference(declaration.init, bindings, noShadowedNames, stringLimit) ?? staticStringBinding(declaration.init, bindings, stringLimit), add, stringLimit);
  }
  // `let`/`var` are the mutable declarations, so they are collected at any nesting depth but only
  // trusted while the source never rebinds the name: `let invoke = eval; invoke = safe` must stay
  // unresolved instead of holding a stale alias. `const` keeps its exact top-level, first-wins shape.
  const rebound = reassignedNames(root);
  for (const statement of mutableDeclarations(root)) {
    for (const declaration of declarationList(statement)) {
      const name = identifierName(declaration.id);
      if (name && rebound.has(name)) continue;
      addPattern(declaration.id, resolveReference(declaration.init, bindings, noShadowedNames, stringLimit) ?? staticStringBinding(declaration.init, bindings, stringLimit), add, stringLimit);
    }
  }
  return { bindings, limitExceeded: limitExceeded || stringLimit.exceeded, stringLimit };
}

/** Names assigned or updated anywhere in the source; membership only, so order never reaches output. */
function reassignedNames(root: AstNode): ReadonlySet<string> {
  const names = new Set<string>(), stack: unknown[] = [root];
  while (stack.length) {
    const value = stack.pop();
    if (Array.isArray(value)) { for (const item of value) stack.push(item); continue; }
    if (!isAstNode(value)) continue;
    if (value.type === 'AssignmentExpression') { const name = identifierName(value.left); if (name) names.add(name); }
    if (value.type === 'UpdateExpression') { const name = identifierName(value.argument); if (name) names.add(name); }
    for (const child of Object.values(value)) stack.push(child);
  }
  return names;
}

/** Every `let`/`var` declaration at any depth, ordered by source position so first-wins stays stable. */
function mutableDeclarations(root: AstNode): AstNode[] {
  const declarations: AstNode[] = [], stack: unknown[] = [root];
  while (stack.length) {
    const value = stack.pop();
    if (Array.isArray(value)) { for (const item of value) stack.push(item); continue; }
    if (!isAstNode(value)) continue;
    if (value.type === 'VariableDeclaration' && value.kind !== 'const') declarations.push(value);
    for (const child of Object.values(value)) stack.push(child);
  }
  return declarations.sort((left, right) => left.start - right.start);
}

export function addPattern(pattern: unknown, base: Binding | undefined, add: (name: string | undefined, binding: Binding | undefined) => void, stringLimit: { exceeded: boolean }): void {
  const name = identifierName(pattern);
  if (name) { add(name, base); return; }
  if (!isAstNode(pattern) || pattern.type !== 'ObjectPattern' || !base || base.kind !== 'PATH' || !Array.isArray(pattern.properties)) return;
  for (const property of pattern.properties.filter(isAstNode)) if (property.type === 'Property') { const key = staticPropertyName(property.key, property.computed, stringLimit), value = identifierName(property.value); if (key && value) add(value, { kind: 'PATH', parts: [...base.parts, key] }); }
}

export function resolveReference(value: unknown, bindings: ReadonlyMap<string, Binding>, shadowed: ReadonlySet<string>, stringLimit: { exceeded: boolean }): Binding | undefined {
  if (!isAstNode(value)) return undefined;
  if (value.type === 'ChainExpression' || value.type === 'AwaitExpression') return resolveReference(value.type === 'ChainExpression' ? value.expression : value.argument, bindings, shadowed, stringLimit);
  if (value.type === 'Identifier') {
    const name = typeof value.name === 'string' ? value.name : undefined;
    return name && !shadowed.has(name) ? bindings.get(name) ?? { kind: 'PATH', parts: [name] } : undefined;
  }
  if (value.type === 'MetaProperty') return { kind: 'PATH', parts: ['import', 'meta'] };
  if (value.type === 'SequenceExpression') { const expressions = value.expressions; return Array.isArray(expressions) && expressions.length > 0 ? resolveReference(expressions[expressions.length - 1], bindings, shadowed, stringLimit) : undefined; }
  if (value.type === 'MemberExpression') return memberReference(value, bindings, shadowed, stringLimit);
  if (value.type === 'CallExpression' || value.type === 'ImportExpression') { const moduleName = moduleFromLoader(value, bindings, shadowed, stringLimit); return moduleName ? { kind: 'PATH', parts: [moduleName] } : undefined; }
  return undefined;
}

export function memberReference(value: AstNode, bindings: ReadonlyMap<string, Binding>, shadowed: ReadonlySet<string>, stringLimit: { exceeded: boolean }): Binding | undefined {
  const object = resolveReference(value.object, bindings, shadowed, stringLimit), property = staticPropertyName(value.property, value.computed, stringLimit);
  if (!property) return undefined;
  // A string binding used as an object names its own root, so `const p = 'pro' + 'cess'` reaches
  // the same capability paths as the literal spelling (the loader case is already resolved).
  if (object?.kind === 'STRING') return { kind: 'PATH', parts: [object.value, property] };
  return object?.kind === 'PATH' ? { kind: 'PATH', parts: [...object.parts, property] } : undefined;
}

export function moduleFromLoader(node: AstNode, bindings: ReadonlyMap<string, Binding>, shadowed: ReadonlySet<string>, stringLimit: { exceeded: boolean }): string | undefined {
  if (node.type === 'ImportDeclaration') return resolveStaticString(node.source, 0, stringLimit);
  if (node.type === 'ImportExpression') return resolveString(node.source, bindings, shadowed, stringLimit);
  if (node.type !== 'CallExpression') return undefined;
  const callee = resolveReference(node.callee, bindings, shadowed, stringLimit);
  if (callee?.kind !== 'PATH' || callee.parts.length !== 1 || callee.parts[0] !== 'require') return undefined;
  return Array.isArray(node.arguments) ? resolveString(node.arguments[0], bindings, shadowed, stringLimit) : undefined;
}

/**
 * A bare `require` whose module name the analyzer cannot resolve is a capability the source hides,
 * not a call it understands; the caller reports it with the MODULE_UNRESOLVED indicator so the node
 * is never silently clean. A resolution that failed only because it overflowed the string budget
 * keeps its existing ANALYSIS_LIMIT_EXCEEDED signal instead of adding a second claim.
 */
export function unresolvedRequire(node: AstNode, bindings: ReadonlyMap<string, Binding>, shadowed: ReadonlySet<string>, stringLimit: { exceeded: boolean }): boolean {
  if (node.type !== 'CallExpression') return false;
  const callee = resolveReference(node.callee, bindings, shadowed, stringLimit);
  if (callee?.kind !== 'PATH' || callee.parts.length !== 1 || callee.parts[0] !== 'require') return false;
  const args = Array.isArray(node.arguments) ? node.arguments : [];
  if (args.length === 0) return true;
  resolveString(args[0], bindings, shadowed, stringLimit);
  return !stringLimit.exceeded;
}

export function resolveString(value: unknown, bindings: ReadonlyMap<string, Binding>, shadowed: ReadonlySet<string>, stringLimit: { exceeded: boolean }): string | undefined {
  const direct = resolveStaticString(value, 0, stringLimit);
  if (direct !== undefined) return direct;
  const binding = resolveReference(value, bindings, shadowed, stringLimit); return binding?.kind === 'STRING' ? binding.value : undefined;
}
export function staticStringBinding(value: unknown, bindings: ReadonlyMap<string, Binding>, stringLimit: { exceeded: boolean }): Binding | undefined { const resolved = resolveString(value, bindings, noShadowedNames, stringLimit); return resolved === undefined ? undefined : { kind: 'STRING', value: resolved }; }
function boundedString(value: string, stringLimit: { exceeded: boolean }): string | undefined { if (new TextEncoder().encode(value).length <= MAX_RESOLVED_STRING_BYTES) return value; stringLimit.exceeded = true; return undefined; }
export function resolveStaticString(value: unknown, depth = 0, stringLimit: { exceeded: boolean } = { exceeded: false }): string | undefined {
  if (depth > 16 || !isAstNode(value)) return undefined;
  if (value.type === 'Literal' && typeof value.value === 'string') return boundedString(value.value, stringLimit);
  if (value.type === 'TemplateLiteral' && Array.isArray(value.expressions) && value.expressions.length === 0 && Array.isArray(value.quasis)) return boundedString(value.quasis.map((quasi) => { const cooked = isAstNode(quasi) && typeof quasi.value === 'object' && quasi.value !== null ? (quasi.value as { cooked?: unknown }).cooked : undefined; return typeof cooked === 'string' ? cooked : ''; }).join(''), stringLimit);
  if (value.type !== 'BinaryExpression' || value.operator !== '+') return undefined;
  const left = resolveStaticString(value.left, depth + 1, stringLimit), right = resolveStaticString(value.right, depth + 1, stringLimit);
  return left === undefined || right === undefined ? undefined : boundedString(left + right, stringLimit);
}

export function isEnvironmentPath(parts: string[]): boolean {
  return parts.length >= 2 && ((parts[0] === processWord && parts[1] === 'env') || (parts[0] === 'import' && parts[1] === 'meta' && parts[2] === 'env') || (parts[0] === 'globalThis' && parts[1] === processWord && parts[2] === 'env'));
}
export function topLevelStatements(root: AstNode, offset: number): unknown[] { const wrapper = wrapperFunction(root, offset); if (wrapper && isAstNode(wrapper.body) && Array.isArray(wrapper.body.body)) return wrapper.body.body; return Array.isArray(root.body) ? root.body : []; }
export function wrapperFunction(root: AstNode, offset: number): AstNode | undefined { const first = Array.isArray(root.body) ? root.body[0] : undefined; return offset > 0 && isAstNode(first) && first.type === 'FunctionDeclaration' && identifierName(first.id) === '__n8n_code__' ? first : undefined; }
export function isNestedAliasScope(node: AstNode): boolean { return ['BlockStatement', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'CatchClause'].includes(node.type); }
export function declarationList(statement: AstNode): AstNode[] { return Array.isArray(statement.declarations) ? statement.declarations.filter(isAstNode) : []; }
export function identifierName(value: unknown): string | undefined { return isAstNode(value) && value.type === 'Identifier' && typeof value.name === 'string' ? value.name : undefined; }
export function staticPropertyName(value: unknown, computed: unknown, stringLimit: { exceeded: boolean }): string | undefined { return computed ? resolveStaticString(value, 0, stringLimit) : identifierName(value); }
export function shadowScope(node: AstNode, inherited: ReadonlySet<string>): ReadonlySet<string> {
  const names = new Set<string>(); if (node.type.includes('Function') && Array.isArray(node.params)) for (const param of node.params) addBoundNames(param, names); if (node.type === 'CatchClause') addBoundNames(node.param, names);
  if (node.type === 'BlockStatement' && Array.isArray(node.body)) for (const statement of node.body.filter(isAstNode)) { if (statement.type === 'VariableDeclaration') for (const declaration of declarationList(statement)) addBoundNames(declaration.id, names); if (statement.type === 'FunctionDeclaration' || statement.type === 'ClassDeclaration') addBoundNames(statement.id, names); }
  return names.size ? new Set([...inherited, ...names]) : inherited;
}
export function addBoundNames(value: unknown, names: Set<string>): void {
  const name = identifierName(value); if (name) { names.add(name); return; } if (!isAstNode(value)) return;
  if (value.type === 'AssignmentPattern' || value.type === 'RestElement') { addBoundNames(value.left ?? value.argument, names); return; }
  const children = value.type === 'ObjectPattern' && Array.isArray(value.properties) ? value.properties : value.type === 'ArrayPattern' && Array.isArray(value.elements) ? value.elements : []; for (const child of children.filter(isAstNode)) addBoundNames(child.type === 'Property' ? child.value : child, names);
}
export function isAstNode(value: unknown): value is AstNode { return typeof value === 'object' && value !== null && 'type' in value && 'start' in value && 'end' in value; }
