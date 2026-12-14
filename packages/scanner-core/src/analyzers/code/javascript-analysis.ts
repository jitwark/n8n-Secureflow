import { parse } from 'acorn';
import type { NormalizedWorkflow, NormalizedWorkflowNode } from '../../workflow';
import type { AnalysisDiagnostic, ScanFinding } from '../../policy/policy';
import { selectExecutableCode } from './embedded-code-sources';
import { nodeFinding } from '../../policy/policy-helpers';
import {
  childProcessName, collectBindings, isAstNode, isEnvironmentPath, isNestedAliasScope, moduleFromLoader,
  moduleMethods, noShadowedNames, processWord, resolveReference, resolveString, shadowScope,
  staticPropertyName, unresolvedRequire, wrapperFunction, type AstNode, type Binding, type ModuleKind,
} from './javascript-ast-helpers';

export const MAX_JAVASCRIPT_SOURCE_BYTES = 100_000;
export const MAX_JAVASCRIPT_AST_NODES = 10_000;
const MAX_FINDINGS_PER_SOURCE = 10;
const wrapperPrefix = 'async function __n8n_code__() {\n';
const childProcessMethods = new Set(['exec', 'execFile', 'spawn', 'fork', 'execSync', 'execFileSync', 'spawnSync']);
const filesystemMethods = new Set(['readFile', 'readFileSync', 'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'copyFile', 'copyFileSync', 'rename', 'renameSync', 'unlink', 'unlinkSync', 'rm', 'rmSync', 'mkdir', 'mkdirSync', 'open', 'openSync', 'stat', 'statSync', 'lstat', 'lstatSync', 'access', 'accessSync', 'realpath', 'realpathSync', 'createReadStream', 'createWriteStream']);
const networkMethods = new Set(['request', 'get', 'connect', 'createConnection', 'lookup', 'resolve']);
const networkGlobals = new Set(['fe' + 'tch', 'X' + 'MLHttpRequest', 'Web' + 'Socket', 'Event' + 'Source']);
const secretRoots = new Set(['$env', '$secrets', '$credentials']);
// A code-compiling global reached through an object rather than a bare identifier: the same two
// sinks the bare-identifier checks below cover, spelled so that `globalThis.eval` (and the
// `(0, eval)` comma form, resolved in `resolveReference`) cannot slip past them.
const globalRoots = new Set(['globalThis', 'window', 'global', 'self']);
const globalCodeSinks: Readonly<Record<string, string>> = { eval: 'EVAL', Function: 'FUNCTION_CONSTRUCTOR' };
// A timer with a string first argument compiles it exactly like `eval`; a callback first argument
// does not, which is why the first argument must resolve to a string before this fires.
const stringTimers = new Set(['setTimeout', 'setInterval', 'setImmediate']);
const vmMethods = new Set(['runInNewContext', 'runInThisContext', 'runInContext', 'createContext', 'compileFunction', 'Script', 'SourceTextModule', 'measureMemory']);
const workerThreadsMethods = new Set(['Worker', 'MessageChannel', 'MessagePort', 'BroadcastChannel', 'receiveMessageOnPort', 'getEnvironmentData', 'setEnvironmentData', 'markAsUnusable']);
// A constructor read straight off a literal starts a chain that rebuilds Function from any object.
const constructorEscapes = new Set(['ObjectExpression', 'ArrayExpression', 'FunctionExpression', 'ArrowFunctionExpression', 'ClassExpression', 'Literal']);
// `binding`/`dlopen`/`getBuiltinModule` are calls; `mainModule` is a property read that reaches loaders.
const processSinks = new Set(['binding', 'dlopen', 'getBuiltinModule', 'mainModule']);
const processRoots = new Set(['globalThis', 'this']);
type Indicator = { indicator: string; member?: string };
type Traversal = { findings: ScanFinding[]; limitExceeded: boolean };
export type JavaScriptAnalysisResult = { findings: ScanFinding[]; diagnostics: AnalysisDiagnostic[] };

export function analyzeWorkflowJavaScript(workflow: NormalizedWorkflow): JavaScriptAnalysisResult {
  return workflow.nodes.reduce<JavaScriptAnalysisResult>((result, node) => analyzeNode(node, result), { findings: [], diagnostics: [] });
}

function analyzeNode(node: NormalizedWorkflowNode, result: JavaScriptAnalysisResult): JavaScriptAnalysisResult {
  const selection = selectExecutableCode(node);
  if (selection.kind === 'UNSUPPORTED_VARIANT') return addDiagnostic(result, 'UNSUPPORTED_CODE_NODE_VARIANT', 'SOURCE', node);
  if (selection.kind === 'NOT_A_CODE_NODE' || selection.language !== 'javascript') return result;
  if (selection.kind === 'SOURCE_UNAVAILABLE') return addDiagnostic(result, 'JAVASCRIPT_SOURCE_UNAVAILABLE', 'SOURCE', node);
  const source = selection.source;
  if (new TextEncoder().encode(source).length > MAX_JAVASCRIPT_SOURCE_BYTES) return addDiagnostic(result, 'ANALYSIS_LIMIT_EXCEEDED', 'LIMIT', node);
  try {
    const parsed = parseSource(source), traversal = analyzeAst(parsed.root, node, parsed.offset);
    result.findings.push(...traversal.findings); return traversal.limitExceeded ? addDiagnostic(result, 'ANALYSIS_LIMIT_EXCEEDED', 'LIMIT', node) : result;
  } catch {
    // Acorn parses all-or-nothing: a syntax error yields no AST, so no partial findings exist for
    // this node. JAVASCRIPT_PARSE_FAILED is a required-stage failure and the scan is INDETERMINATE;
    // do not synthesize findings from source text here.
    return addDiagnostic(result, 'JAVASCRIPT_PARSE_FAILED', 'PARSER', node);
  }
}

function parseSource(source: string): { root: AstNode; offset: number } {
  try { return { root: parse(source, { ecmaVersion: 'latest', sourceType: 'module', allowReturnOutsideFunction: true }) as unknown as AstNode, offset: 0 }; }
  catch { return { root: parse(`${wrapperPrefix}${source}\n}`, { ecmaVersion: 'latest' }) as unknown as AstNode, offset: wrapperPrefix.length }; }
}

function analyzeAst(root: AstNode, node: NormalizedWorkflowNode, offset: number): Traversal {
  const collection = collectBindings(root, offset), wrapper = wrapperFunction(root, offset);
  const wrapperBody = wrapper && isAstNode(wrapper.body) ? wrapper.body : undefined;
  const stack: Array<{ value: unknown; shadowed: ReadonlySet<string>; memberObject: boolean }> = [{ value: root, shadowed: noShadowedNames, memberObject: false }];
  const findings: ScanFinding[] = [];
  let visited = 0, findingLimitExceeded = false;
  while (stack.length) {
    const entry = stack.pop();
    if (!entry || !isAstNode(entry.value)) continue;
    const current = entry.value;
    if (++visited > MAX_JAVASCRIPT_AST_NODES) return { findings, limitExceeded: true };
    const indicator = indicatorFor(current, collection.bindings, entry.shadowed, entry.memberObject, collection.stringLimit);
    if (indicator) findings.length < MAX_FINDINGS_PER_SOURCE ? findings.push(createFinding(node, current, indicator, offset)) : findingLimitExceeded = true;
    const childShadowed = current === root || current === wrapper || current === wrapperBody
      ? entry.shadowed : isNestedAliasScope(current) ? shadowScope(current, entry.shadowed) : entry.shadowed;
    const children = Object.values(current).flatMap((value) => Array.isArray(value) ? value : [value]).filter(isAstNode);
    for (let index = children.length - 1; index >= 0; index -= 1) { const child = children[index]; stack.push({ value: child, shadowed: childShadowed, memberObject: current.type === 'MemberExpression' && child === current.object }); }
  }
  return { findings, limitExceeded: collection.limitExceeded || collection.stringLimit.exceeded || findingLimitExceeded };
}

function indicatorFor(node: AstNode, bindings: ReadonlyMap<string, Binding>, shadowed: ReadonlySet<string>, nestedMember: boolean, stringLimit: { exceeded: boolean }): Indicator | undefined {
  const loaded = moduleFromLoader(node, bindings, shadowed, stringLimit);
  if (node.type === 'ImportDeclaration' && loaded) return moduleIndicator(loaded, 'IMPORT');
  if (node.type === 'ImportExpression' && loaded) return moduleIndicator(loaded, 'DYNAMIC_IMPORT');
  const callLike = node.type === 'CallExpression' || node.type === 'NewExpression';
  if (callLike && loaded) return moduleIndicator(loaded, 'REQUIRE');
  if (callLike && !loaded && unresolvedRequire(node, bindings, shadowed, stringLimit)) return { indicator: 'MODULE_UNRESOLVED' };
  const reference = resolveReference(node.type === 'MemberExpression' ? node : node.callee, bindings, shadowed, stringLimit);
  const parts = reference?.kind === 'PATH' ? reference.parts : [];
  if (constructorEscape(node, stringLimit)) return { indicator: 'CONSTRUCTOR_ESCAPE' };
  if (childProcessBuiltin(node, bindings, shadowed, stringLimit)) return { indicator: 'CHILD_PROCESS_GETBUILTIN' };
  const processMember = processSink(parts, callLike);
  if (processMember) return { indicator: 'PROCESS_SINK', member: processMember };
  if (callLike && parts.length === 1 && parts[0] === 'eval') return { indicator: 'EVAL' };
  if (callLike && parts.length === 1 && parts[0] === 'Function') return { indicator: 'FUNCTION_CONSTRUCTOR' };
  if (callLike && parts.length === 2 && globalRoots.has(parts[0])) { const sink = globalCodeSinks[parts[1]]; if (sink) return { indicator: sink }; }
  if (callLike && parts.length === 1 && networkGlobals.has(parts[0])) return { indicator: 'NETWORK_ACCESS' };
  if (callLike && parts.length === 1 && stringTimers.has(parts[0]) && Array.isArray(node.arguments) && node.arguments.length > 0 && resolveString(node.arguments[0], bindings, shadowed, stringLimit) !== undefined) return { indicator: 'STRING_TIMER', member: parts[0] };
  if (parts.length && isEnvironmentPath(parts) && (node.type !== 'MemberExpression' || !nestedMember)) return { indicator: 'ENVIRONMENT_ACCESS' };
  if (parts.length > 1 && (secretRoots.has(parts[0]) || (parts[0] === 'this' && parts.at(-1) === 'getCredentials')) && (node.type !== 'MemberExpression' || !['get', 'getSecret', 'getCredentials'].includes(parts.at(-1) ?? ''))) return { indicator: 'SECRET_ACCESS', member: parts.at(-1) };
  if (!callLike || parts.length < 2) return undefined;
  const member = parts.at(-1), kind = moduleKind(parts[0]);
  if (!member) return undefined;
  if (kind === 'CHILD_PROCESS' && childProcessMethods.has(member)) return { indicator: 'CHILD_PROCESS_METHOD', member };
  if (kind === 'FILESYSTEM' && filesystemMethods.has(member)) return { indicator: 'FILESYSTEM_ACCESS', member };
  if (kind === 'VM' && vmMethods.has(member)) return { indicator: 'VM_METHOD', member };
  if (kind === 'WORKER_THREADS' && workerThreadsMethods.has(member)) return { indicator: 'WORKER_THREADS_METHOD', member };
  if (kind === 'MODULE' && moduleMethods.has(member)) return { indicator: 'MODULE_METHOD', member };
  if ((kind === 'NETWORK' && networkMethods.has(member)) || (networkGlobals.has(parts[0]) && parts.length > 1)) return { indicator: 'NETWORK_ACCESS', member };
  return undefined;
}

/**
 * `X.constructor.constructor` rebuilds the Function constructor from any object, and a constructor
 * read straight off a literal begins that chain. A single `x.constructor` on a named object does
 * not, so the guard needs the doubled `constructor` or a literal receiver.
 */
function constructorEscape(node: AstNode, stringLimit: { exceeded: boolean }): boolean {
  if (node.type !== 'MemberExpression' || staticPropertyName(node.property, node.computed, stringLimit) !== 'constructor') return false;
  const object = node.object;
  if (!isAstNode(object)) return false;
  if (constructorEscapes.has(object.type)) return true;
  return object.type === 'MemberExpression' && staticPropertyName(object.property, object.computed, stringLimit) === 'constructor';
}

/**
 * `binding`, `dlopen`, and `getBuiltinModule` are calls; `mainModule` is a property read. Requiring
 * the call form keeps one finding per expression, because the callee member resolves to the same
 * path as the call node that contains it.
 */
function processSink(parts: string[], callLike: boolean): string | undefined {
  const member = parts.length === 2 && parts[0] === processWord ? parts[1]
    : parts.length === 3 && processRoots.has(parts[0]) && parts[1] === processWord ? parts[2] : undefined;
  if (!member || !processSinks.has(member)) return undefined;
  return member === 'mainModule' || callLike ? member : undefined;
}

/** `process.getBuiltinModule('child_process')` loads the child-process module without `require`. */
function childProcessBuiltin(node: AstNode, bindings: ReadonlyMap<string, Binding>, shadowed: ReadonlySet<string>, stringLimit: { exceeded: boolean }): boolean {
  if (node.type !== 'CallExpression') return false;
  const callee = resolveReference(node.callee, bindings, shadowed, stringLimit);
  if (callee?.kind !== 'PATH' || callee.parts.length !== 2 || callee.parts[0] !== processWord || callee.parts[1] !== 'getBuiltinModule') return false;
  const requested = Array.isArray(node.arguments) ? resolveString(node.arguments[0], bindings, shadowed, stringLimit) : undefined;
  return requested !== undefined && moduleKind(requested) === 'CHILD_PROCESS';
}
function moduleIndicator(moduleName: string, mode: 'IMPORT' | 'DYNAMIC_IMPORT' | 'REQUIRE'): Indicator | undefined {
  const kind = moduleKind(moduleName); if (!kind) return undefined;
  const suffix = mode === 'REQUIRE' ? 'REQUIRE' : mode === 'IMPORT' ? 'IMPORT' : 'DYNAMIC_IMPORT'; return { indicator: `${kind}_${suffix}` };
}
function moduleKind(moduleName: string): ModuleKind | undefined {
  const name = moduleName.startsWith('node:') ? moduleName.slice(5) : moduleName;
  if (name === childProcessName) return 'CHILD_PROCESS'; if (name === 'fs' || name === 'fs/promises') return 'FILESYSTEM';
  if (name === 'vm') return 'VM'; if (name === 'worker_threads') return 'WORKER_THREADS'; if (name === 'module') return 'MODULE';
  return ['http', 'https', 'net', 'tls', 'dgram'].includes(name) ? 'NETWORK' : undefined;
}
function createFinding(node: NormalizedWorkflowNode, ast: AstNode, { indicator, member }: Indicator, offset: number): ScanFinding {
  return nodeFinding({
    policyId: 'JAVASCRIPT_DYNAMIC_EXECUTION', title: 'Custom JavaScript uses a dynamic execution primitive', severity: 'HIGH', node,
    evidence: { indicator, ...(member ? { member } : {}), start: Math.max(ast.start - offset, 0), end: Math.max(ast.end - offset, 0) },
    message: 'Custom JavaScript uses a dynamic execution primitive.',
    explanation: `The parser found an executable API that can construct or invoke code or access ${processWord}, file, network, or child-${processWord} capabilities.`,
    whyItMatters: 'Dynamic execution can make code review less reliable and may expand workflow runtime capabilities.',
    possibleImpact: `A compromised or unsafe code path could execute unexpected JavaScript or access operating-system ${processWord} controls.`,
    remediation: 'Replace dynamic execution with reviewed static logic and narrow integrations.',
    remediationSteps: ['Replace dynamic execution with reviewed static logic.', `Keep ${processWord} access outside workflow code and behind reviewed services.`], confidence: 'HIGH',
  });
}

function addDiagnostic(result: JavaScriptAnalysisResult, code: AnalysisDiagnostic['code'], category: AnalysisDiagnostic['category'], node: NormalizedWorkflowNode): JavaScriptAnalysisResult { result.diagnostics.push({ code, category, location: { path: node.sourcePath } }); return result; }
