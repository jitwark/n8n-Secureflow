export type ModuleName = 'subprocess' | 'os' | 'importlib' | 'builtins' | 'ctypes' | 'pickle' | 'marshal' | 'yaml' | 'requests' | 'urllib' | 'http' | 'socket' | 'pathlib' | 'pty' | 'asyncio';
export const MODULE_NAMES: ReadonlySet<string> = new Set<string>(['subprocess', 'os', 'importlib', 'builtins', 'ctypes', 'pickle', 'marshal', 'yaml', 'requests', 'urllib', 'http', 'socket', 'pathlib', 'pty', 'asyncio']);
export function isModuleName(name: string): name is ModuleName { return MODULE_NAMES.has(name); }
export type Binding = { module: ModuleName; member?: string };
export type BindingEvent = { at: number; binding: Binding | null };
export type BindingScope = { from: number; to: number; parent?: BindingScope; children: BindingScope[]; bindings: Map<string, BindingEvent[]> };
export type CstNode = { name: string; from: number; to: number; type: { isError: boolean }; firstChild: CstNode | null; nextSibling: CstNode | null };
export const MAX_PYTHON_CST_NODES = 10_000;
export const SUBPROCESS_METHODS = new Set(['run', 'Popen', 'call', 'check_call', 'check_output']);

export function directChildren(node: CstNode): CstNode[] { const children: CstNode[] = []; for (let child = node.firstChild; child; child = child.nextSibling) children.push(child); return children; }
export function nonReadVariableIndices(current: CstNode, children: CstNode[]): Set<number> {
  const skip = new Set<number>();
  if (current.name === 'ImportStatement' || current.name === 'DeleteStatement' || current.name === 'GlobalStatement' || current.name === 'NonlocalStatement') {
    children.forEach((_child, index) => skip.add(index));
    return skip;
  }
  if (current.name === 'FunctionDefinition' || current.name === 'ClassDefinition') {
    const nameIndex = children.findIndex((child) => child.name === 'VariableName');
    if (nameIndex >= 0) skip.add(nameIndex);
  } else if (current.name === 'AssignStatement') {
    const opIndex = children.findIndex((child) => child.name === 'AssignOp' || child.name === 'UpdateOp');
    for (let index = 0; index < (opIndex < 0 ? 1 : opIndex); index += 1) if (children[index]?.name === 'VariableName') skip.add(index);
  } else if (current.name === 'ForStatement') {
    const inIndex = children.findIndex((child) => child.name === 'in');
    for (let index = 0; index < inIndex; index += 1) if (children[index]?.name === 'VariableName') skip.add(index);
  } else if (current.name === 'ParamList') {
    children.forEach((child, index) => { if (child.name === 'VariableName' && children[index - 1]?.name !== 'AssignOp') skip.add(index); });
  } else if (current.name === 'ArgList') {
    children.forEach((child, index) => { if (child.name === 'VariableName' && children[index + 1]?.name === 'AssignOp') skip.add(index); });
  }
  children.forEach((child, index) => { if (child.name === 'VariableName' && children[index - 1]?.name === 'as') skip.add(index); });
  return skip;
}
export function collectBindings(root: CstNode, source: string): BindingScope {
  const bindings: BindingScope = { from: root.from, to: root.to, bindings: new Map(), children: [] }, stack = [{ node: root, scope: bindings }]; let visited = 0;
  while (stack.length > 0 && visited <= MAX_PYTHON_CST_NODES) {
    const item = stack.pop(); if (!item) continue;
    const { node: current, scope } = item; visited += 1;
    if (current.name === 'FunctionDefinition' || current.name === 'ClassDefinition' || current.name === 'LambdaExpression') {
      if (current.name !== 'LambdaExpression') {
        const name = directChildren(current).find((child) => child.name === 'VariableName');
        if (name) addBinding(scope.bindings, source.slice(name.from, name.to), current.from, null);
      }
      const childScope: BindingScope = { from: current.from, to: current.to, parent: scope, bindings: new Map(), children: [] };
      scope.children.push(childScope);
      stack.push(...directChildren(current).reverse().map((node) => ({ node, scope: childScope })));
      continue;
    }
    if (current.name === 'ImportStatement') registerImport(current, source, scope.bindings);
    if (current.name === 'AssignStatement' || current.name === 'ForStatement' || current.name === 'ParamList' || current.name === 'WithStatement') {
      const children = directChildren(current);
      for (const index of nonReadVariableIndices(current, children)) { const child = children[index]; if (child?.name === 'VariableName') addBinding(scope.bindings, source.slice(child.from, child.to), current.from, null); }
      if (current.name === 'AssignStatement') registerMemberAlias(current, children, source, scope);
    }
    stack.push(...directChildren(current).reverse().map((node) => ({ node, scope })));
  }
  return bindings;
}
function registerMemberAlias(statement: CstNode, children: CstNode[], source: string, scope: BindingScope): void {
  const [target, operator, value] = children;
  if (children.length !== 3 || target?.name !== 'VariableName' || operator?.name !== 'AssignOp' || value?.name !== 'MemberExpression') return;
  const [moduleNode, dot, property] = directChildren(value);
  if (!moduleNode || !dot || dot.name !== '.' || !property || moduleNode.name !== 'VariableName') return;
  const moduleName = resolveModuleName(moduleNode, source, scope);
  if (moduleName === undefined) return;
  addBinding(scope.bindings, source.slice(target.from, target.to), statement.from, { module: moduleName, member: source.slice(property.from, property.to) });
}
export function registerImport(statement: CstNode, source: string, bindings: Map<string, BindingEvent[]>): void {
  const children = directChildren(statement), keyword = children.findIndex((child) => child.name === 'import'); if (keyword < 0) return;
  const from = children.findIndex((child) => child.name === 'from'), importedModule = children[from + 1];
  if (importedModule?.name === 'VariableName') registerImportedNames(children.slice(keyword + 1), source, bindings, source.slice(importedModule.from, importedModule.to), statement.from); else registerImportedModules(children.slice(keyword + 1), source, bindings, statement.from);
}
export function registerImportedModules(children: CstNode[], source: string, bindings: Map<string, BindingEvent[]>, at: number): void {
  for (let index = 0; index < children.length;) {
    if (children[index]?.name !== 'VariableName') { index += 1; continue; }
    const parts = [source.slice(children[index]!.from, children[index]!.to)]; index += 1;
    while (children[index]?.name === '.' && children[index + 1]?.name === 'VariableName') { parts.push(source.slice(children[index + 1]!.from, children[index + 1]!.to)); index += 2; }
    let local = parts[0]!, moduleName = parts[0]!;
    if (children[index]?.name === 'as' && children[index + 1]?.name === 'VariableName') { local = source.slice(children[index + 1]!.from, children[index + 1]!.to); moduleName = parts.join('.'); index += 2; }
    registerBinding(bindings, local, moduleName, undefined, at);
  }
}
export function registerImportedNames(children: CstNode[], source: string, bindings: Map<string, BindingEvent[]>, moduleName: string, at: number): void {
  let imported: string | undefined;
  for (let index = 0; index < children.length; index += 1) { const child = children[index]; if (child.name !== 'VariableName') continue; const name = source.slice(child.from, child.to); if (children[index - 1]?.name === 'as') { if (imported) registerBinding(bindings, name, moduleName, imported, at); imported = undefined; } else if (imported) { registerBinding(bindings, imported, moduleName, imported, at); imported = name; } else imported = name; }
  if (imported) registerBinding(bindings, imported, moduleName, imported, at);
}
export function registerBinding(bindings: Map<string, BindingEvent[]>, name: string, moduleName: string | undefined, imported: string | undefined, at: number): void {
  const supported = moduleName !== undefined && MODULE_NAMES.has(moduleName) && !(imported && moduleName === 'importlib' && imported !== 'import_module');
  addBinding(bindings, name, at, supported ? { module: moduleName as ModuleName, ...(imported ? { member: imported } : {}) } : null);
}
export function addBinding(bindings: Map<string, BindingEvent[]>, name: string, at: number, binding: Binding | null): void { const events = bindings.get(name) ?? []; events.push({ at, binding }); bindings.set(name, events); }
export function bindingAt(root: BindingScope, name: string, at: number): Binding | null | undefined {
  let scope: BindingScope | undefined = scopeAt(root, at);
  while (scope) { const events = scope.bindings.get(name); let latest: Binding | null | undefined; for (const event of events ?? []) { if (event.at > at) break; latest = event.binding; } if (latest !== undefined) return latest; scope = scope.parent; }
  return undefined;
}
export function scopeAt(scope: BindingScope, at: number): BindingScope { const child = scope.children.find(({ from, to }) => at >= from && at < to); return child ? scopeAt(child, at) : scope; }
export function resolveModuleName(node: CstNode, source: string, bindings: BindingScope): ModuleName | undefined {
  return resolveModuleAtName(source.slice(node.from, node.to), node.from, bindings);
}
export function resolveModuleAtName(name: string, at: number, bindings: BindingScope): ModuleName | undefined {
  const binding = bindingAt(bindings, name, at); if (binding === null || binding?.member) return undefined;
  return binding?.module ?? (isModuleName(name) ? name : undefined);
}
export function staticString(node: CstNode, source: string, depth = 0): string | undefined {
  if (depth > 8) return undefined;
  if (node.name === 'String') { const raw = source.slice(node.from, node.to); return raw.length >= 2 && raw[0] === raw[raw.length - 1] ? raw.slice(1, -1) : undefined; }
  if (node.name !== 'BinaryExpression') return undefined;
  const [leftNode, operator, rightNode] = directChildren(node); if (!leftNode || !operator || !rightNode || operator.name !== 'ArithOp' || source.slice(operator.from, operator.to) !== '+') return undefined;
  const left = staticString(leftNode, source, depth + 1), right = staticString(rightNode, source, depth + 1); return left !== undefined && right !== undefined && left.length + right.length <= 256 ? left + right : undefined;
}
export function processBinding(binding: Binding | null | undefined): string | undefined {
  if (!binding?.member) return undefined;
  return (binding.module === 'subprocess' && SUBPROCESS_METHODS.has(binding.member)) || (binding.module === 'os' && isOsProcessMember(binding.member)) ? binding.member : undefined;
}
export function isOsProcessMember(member: string): boolean { return member === 'system' || member === 'popen' || /^(?:exec(?:l|le|lp|lpe|v|ve|vp|vpe)|spawn(?:l|le|lp|lpe|v|ve|vp|vpe)|posix_spawnp?)$/.test(member); }
