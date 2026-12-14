import { parser } from '@lezer/python';
import type { NormalizedWorkflow, NormalizedWorkflowNode } from '../../workflow';
import type { AnalysisDiagnostic, ScanFinding } from '../../policy/policy';
import type { BindingScope, CstNode, ModuleName } from './python-cst';
import { collectBindings, directChildren, staticString, bindingAt, resolveModuleName, resolveModuleAtName, processBinding, isOsProcessMember, nonReadVariableIndices, SUBPROCESS_METHODS, MAX_PYTHON_CST_NODES } from './python-cst';
import { selectExecutableCode } from './embedded-code-sources';
import { nodeFinding } from '../../policy/policy-helpers';

export const MAX_PYTHON_SOURCE_BYTES = 100_000;
const MAX_FINDINGS_PER_SOURCE = 10;
type CallIndicator = { indicator: string; member?: string };
export type PythonAnalysisResult = { findings: ScanFinding[]; diagnostics: AnalysisDiagnostic[] };

export function analyzeWorkflowPython(workflow: NormalizedWorkflow): PythonAnalysisResult { return workflow.nodes.reduce<PythonAnalysisResult>((result, node) => analyzeNode(node, result), { findings: [], diagnostics: [] }); }
function analyzeNode(node: NormalizedWorkflowNode, result: PythonAnalysisResult): PythonAnalysisResult {
  const selection = selectExecutableCode(node);
  // UNSUPPORTED_VARIANT is language-agnostic and reported once by the JavaScript analyzer.
  if (selection.kind === 'UNSUPPORTED_VARIANT' || selection.kind === 'NOT_A_CODE_NODE') return result;
  if (selection.language !== 'python') return result;
  if (selection.kind === 'SOURCE_UNAVAILABLE') return addDiagnostic(result, 'PYTHON_SOURCE_UNAVAILABLE', 'SOURCE', node);
  const source = selection.source;
  if (new TextEncoder().encode(source).length > MAX_PYTHON_SOURCE_BYTES) return addDiagnostic(result, 'ANALYSIS_LIMIT_EXCEEDED', 'LIMIT', node);
  try {
    const analysis = analyzeTree(parser.parse(source).cursor().node as unknown as CstNode, source, node);
    result.findings.push(...analysis.findings);
    if (analysis.parseFailed) return addDiagnostic(result, 'PYTHON_PARSE_FAILED', 'PARSER', node);
    return analysis.limitExceeded ? addDiagnostic(result, 'ANALYSIS_LIMIT_EXCEEDED', 'LIMIT', node) : result;
  } catch { return addDiagnostic(result, 'PYTHON_PARSE_FAILED', 'PARSER', node); }
}
function analyzeTree(root: CstNode, source: string, node: NormalizedWorkflowNode) {
  const findings: ScanFinding[] = [], bindings = collectBindings(root, source);
  const stack: Array<{ node: CstNode; skipMember?: boolean; skipVar?: boolean }> = [{ node: root }];
  let visited = 0, parseFailed = false, findingLimitExceeded = false;
  while (stack.length > 0) {
    const entry = stack.pop(); if (!entry) continue;
    const current = entry.node;
    visited += 1; if (visited > MAX_PYTHON_CST_NODES) return { findings, parseFailed, limitExceeded: true };
    if (current.type.isError) parseFailed = true;
    let indicator: CallIndicator | undefined;
    let matchedCall = false;
    if (current.name === 'CallExpression') {
      indicator = indicatorForCall(current, source, bindings);
      matchedCall = indicator !== undefined;
    } else if (current.name === 'MemberExpression' && !entry.skipMember) {
      indicator = indicatorForMember(current, source, bindings);
    } else if (current.name === 'VariableName' && !entry.skipVar) {
      indicator = indicatorForVar(current, source, bindings);
    }
    if (indicator) { if (findings.length < MAX_FINDINGS_PER_SOURCE) findings.push(createFinding(node, current, indicator)); else findingLimitExceeded = true; }
    pushChildren(stack, current, matchedCall);
  }
  return { findings, parseFailed, limitExceeded: findingLimitExceeded };
}
function pushChildren(stack: Array<{ node: CstNode; skipMember?: boolean; skipVar?: boolean }>, current: CstNode, matchedCall: boolean): void {
  const children = directChildren(current), skipVars = nonReadVariableIndices(current, children);
  for (let index = children.length - 1; index >= 0; index -= 1) {
    const child = children[index]!;
    const skipMember = current.name === 'CallExpression' && matchedCall && index === 0;
    const skipVar = skipVars.has(index) || (current.name === 'MemberExpression' && index === 0) || (current.name === 'CallExpression' && index === 0 && child.name === 'VariableName');
    stack.push({ node: child, ...(skipMember ? { skipMember: true } : {}), ...(skipVar ? { skipVar: true } : {}) });
  }
}
function indicatorForVar(varNode: CstNode, source: string, bindings: BindingScope): CallIndicator | undefined {
  const binding = bindingAt(bindings, source.slice(varNode.from, varNode.to), varNode.from);
  return binding?.module === 'os' && binding.member === 'environ' ? { indicator: 'ENVIRONMENT_ACCESS', member: 'environ' } : undefined;
}
function indicatorForMember(memberNode: CstNode, source: string, bindings: BindingScope): CallIndicator | undefined {
  const [module, operator, property] = directChildren(memberNode);
  if (!module || !operator || module.name !== 'VariableName') return undefined;
  const binding = bindingAt(bindings, source.slice(module.from, module.to), module.from);
  if (binding?.module === 'os' && binding.member === 'environ') return { indicator: 'ENVIRONMENT_ACCESS', member: 'environ' };
  if (operator.name !== '.' || !property) return undefined;
  const member = source.slice(property.from, property.to), moduleName = resolveModuleName(module, source, bindings);
  return moduleName === 'os' && (member === 'environ' || member === 'getenv') ? { indicator: 'ENVIRONMENT_ACCESS', member } : undefined;
}
function indicatorForCall(call: CstNode, source: string, bindings: BindingScope): CallIndicator | undefined {
  const [callee, args] = directChildren(call); if (!callee || !args || args.name !== 'ArgList') return undefined;
  if (callee.name === 'VariableName') {
    const name = source.slice(callee.from, callee.to), binding = bindingAt(bindings, name, callee.from);
    if (binding === undefined) { if (name === 'eval') return { indicator: 'EVAL' }; if (name === 'exec') return { indicator: 'EXEC' }; if (name === '__import__') return { indicator: 'DYNAMIC_IMPORT' }; if (name === 'compile') return { indicator: 'DYNAMIC_EXEC' }; if (name === 'open') return { indicator: 'FILESYSTEM_ACCESS' }; }
    if (binding?.module === 'importlib' && binding.member === 'import_module') return { indicator: 'DYNAMIC_IMPORT' };
    if (binding?.module === 'os' && (binding.member === 'getenv' || binding.member === 'environ')) return { indicator: 'ENVIRONMENT_ACCESS', member: binding.member };
    const importedMember = processBinding(binding); if (importedMember) return { indicator: 'SHELL_SUBPROCESS', member: importedMember };
    return binding ? moduleCallIndicator(binding.module, binding.member, args, source) : undefined;
  }
  const getattrMember = staticGetattrMember(callee, source, bindings);
  if (getattrMember === 'getenv' || getattrMember === 'environ') return { indicator: 'ENVIRONMENT_ACCESS', member: getattrMember };
  if (getattrMember) return { indicator: 'SHELL_SUBPROCESS', member: getattrMember };
  if (isDynamicImportMember(callee, source, bindings)) return { indicator: 'DYNAMIC_IMPORT' };
  const envMember = environmentCallMember(callee, source, bindings);
  if (envMember) return { indicator: 'ENVIRONMENT_ACCESS', member: envMember };
  const member = processMember(callee, source, bindings); if (member) return { indicator: 'SHELL_SUBPROCESS', member };
  const path = memberCallPath(callee, source, bindings);
  return path ? moduleCallIndicator(path.module, path.member, args, source) : undefined;
}
function memberCallPath(callee: CstNode, source: string, bindings: BindingScope): { module: ModuleName; member: string } | undefined {
  if (callee.name !== 'MemberExpression') return undefined;
  const text = source.slice(callee.from, callee.to);
  const segments = dottedIdentifierSegments(text);
  if (segments === undefined || segments.length < 2) return undefined;
  const [root, ...rest] = segments;
  const moduleName = resolveModuleAtName(root ?? '', callee.from, bindings);
  return moduleName === undefined || rest.length === 0 ? undefined : { module: moduleName, member: rest.join('.') };
}
/**
 * Segment-wise validation instead of one dotted regex.
 *
 * `^(?:\.[A-Za-z_$][\w$]*) +$` nests a quantifier inside a quantifier, which is the shape the
 * repository's regex-safety gate rejects because a hostile string can drive exponential backtracking.
 * Splitting first keeps every check linear.
 */
function dottedIdentifierSegments(text: string): readonly string[] | undefined {
  if (text.length === 0 || text.length > 128) return undefined;
  const segments = text.split('.');
  if (segments.length > 8) return undefined;
  for (const segment of segments) if (!/^[A-Za-z_$][\w$]{0,63}$/.test(segment)) return undefined;
  return segments;
}
function moduleCallIndicator(module: ModuleName, member: string | undefined, args: CstNode, source: string): CallIndicator | undefined {
  if (!member) return undefined;
  const indicator = vocabularyIndicator(module, member, args, source);
  return indicator === undefined ? undefined : { indicator, member };
}
function vocabularyIndicator(module: ModuleName, member: string, args: CstNode, source: string): string | undefined {
  if (module === 'pickle' && (member === 'loads' || member === 'load')) return 'UNSAFE_DESERIALIZE';
  if (module === 'marshal' && member === 'loads') return 'UNSAFE_DESERIALIZE';
  // An explicit Loader= argument (SafeLoader/CSafeLoader) is a real mitigation; only unmitigated loads fire.
  if (module === 'yaml' && member === 'load') return source.slice(args.from, args.to).includes('Loader') ? undefined : 'UNSAFE_DESERIALIZE';
  if (module === 'ctypes' && (member === 'CDLL' || member === 'WinDLL' || member.startsWith('cdll.') || member.startsWith('windll.'))) return 'CTYPES_FFI';
  if (module === 'asyncio' && (member === 'create_subprocess_exec' || member === 'create_subprocess_shell')) return 'ASYNC_SUBPROCESS';
  if (module === 'pty' && member === 'spawn') return 'SHELL_SUBPROCESS';
  if (module === 'requests') return 'NETWORK_EGRESS';
  if (module === 'urllib' && (member === 'request.urlopen' || member === 'urlopen')) return 'NETWORK_EGRESS';
  if (module === 'http' && (member === 'client.HTTPConnection' || member === 'client.HTTPSConnection')) return 'NETWORK_EGRESS';
  if (module === 'socket' && (member === 'socket' || member === 'create_connection')) return 'NETWORK_EGRESS';
  if (module === 'pathlib' && member === 'Path') return 'FILESYSTEM_ACCESS';
  return undefined;
}
function environmentCallMember(callee: CstNode, source: string, bindings: BindingScope): string | undefined {
  if (callee.name !== 'MemberExpression') return undefined;
  const [module, operator, property] = directChildren(callee);
  if (!module || !operator || !property || operator.name !== '.' || module.name !== 'VariableName') return undefined;
  const binding = bindingAt(bindings, source.slice(module.from, module.to), module.from);
  if (binding?.module === 'os' && binding.member === 'environ') return 'environ';
  const member = source.slice(property.from, property.to), moduleName = resolveModuleName(module, source, bindings);
  return moduleName === 'os' && (member === 'getenv' || member === 'environ') ? member : undefined;
}
function processMember(callee: CstNode, source: string, bindings: BindingScope): string | undefined {
  if (callee.name !== 'MemberExpression') return undefined;
  const [module, , property] = directChildren(callee); if (!module || !property) return undefined;
  const member = source.slice(property.from, property.to), moduleName = resolveModuleName(module, source, bindings);
  if (moduleName === 'subprocess' && SUBPROCESS_METHODS.has(member)) return member;
  if (moduleName === 'os' && isOsProcessMember(member)) return member;
  return undefined;
}
function staticGetattrMember(callee: CstNode, source: string, bindings: BindingScope): string | undefined {
  if (callee.name !== 'CallExpression') return undefined;
  const [getattr, args] = directChildren(callee); if (!getattr || !args || getattr.name !== 'VariableName' || source.slice(getattr.from, getattr.to) !== 'getattr') return undefined;
  if (bindingAt(bindings, 'getattr', getattr.from) !== undefined) return undefined;
  const values = directChildren(args).filter((child) => child.name === 'VariableName' || child.name === 'String' || child.name === 'BinaryExpression'); if (values.length !== 2) return undefined;
  const moduleName = resolveModuleName(values[0], source, bindings), member = staticString(values[1], source);
  return member && ((moduleName === 'subprocess' && SUBPROCESS_METHODS.has(member)) || (moduleName === 'os' && (isOsProcessMember(member) || member === 'getenv' || member === 'environ'))) ? member : undefined;
}
function isDynamicImportMember(callee: CstNode, source: string, bindings: BindingScope): boolean {
  if (callee.name !== 'MemberExpression') return false;
  const [module, , property] = directChildren(callee); return !!module && !!property && source.slice(property.from, property.to) === 'import_module' && resolveModuleName(module, source, bindings) === 'importlib';
}
function createFinding(node: NormalizedWorkflowNode, ast: CstNode, { indicator, member }: CallIndicator): ScanFinding {
  return nodeFinding({
    policyId: 'PYTHON_DYNAMIC_EXECUTION', title: 'Custom Python uses a dynamic execution primitive', severity: 'HIGH', node,
    evidence: { indicator, ...(member ? { member } : {}), start: ast.from, end: ast.to }, message: 'Custom Python uses a dynamic execution primitive.',
    explanation: 'The parser found a direct dynamic-code or shell-subprocess structure.',
    whyItMatters: 'Dynamic execution makes code review less reliable and may expand workflow runtime capabilities.',
    possibleImpact: 'Unsafe runtime configuration or untrusted input could lead to unexpected code or command execution.',
    remediation: 'Replace dynamic execution with reviewed static logic and avoid shell invocation from workflow code.',
    remediationSteps: ['Replace dynamic execution with reviewed static logic.', 'Use reviewed services instead of shell invocation from workflow code.'], confidence: 'MEDIUM',
  });
}
function addDiagnostic(result: PythonAnalysisResult, code: AnalysisDiagnostic['code'], category: AnalysisDiagnostic['category'], node: NormalizedWorkflowNode): PythonAnalysisResult { result.diagnostics.push({ code, category, location: { path: node.sourcePath } }); return result; }
