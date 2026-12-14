import { describe, expect, it } from 'vitest';
import { parseWorkflowJson } from '../../workflow';
import { analyzeWorkflowPython } from './python-analysis';

function analyzeNodes(nodes: unknown[]) {
  const parsed = parseWorkflowJson(JSON.stringify({ nodes, connections: {} }));
  expect(parsed.ok).toBe(true);
  if (!parsed.ok) throw new Error(parsed.message);
  return analyzeWorkflowPython(parsed.workflow);
}

function analyzeCode(source: string) {
  return analyzeNodes([{
    id: 'py-hard-1', name: 'Python', type: 'n8n-nodes-base.code', typeVersion: 2,
    parameters: { language: 'pythonNative', pythonCode: source },
  }]);
}

function indicatorsOf(source: string): Array<string | undefined> {
  return analyzeCode(source).findings.map((finding) => finding.evidence.indicator as string | undefined);
}

describe('scanner-core Python analyzer hardening', () => {
  it('propagates a module member alias onto the assigned name', () => {
    const result = analyzeCode('import os\nf = os.system\nf(command)');
    expect(result.findings.map((finding) => finding.evidence.indicator)).toEqual(['SHELL_SUBPROCESS']);
    expect(result.findings.map((finding) => finding.evidence.member)).toEqual(['system']);
    expect(result.diagnostics).toEqual([]);
  });

  it('reports compile as DYNAMIC_EXEC', () => {
    expect(indicatorsOf('x = compile("1+1", "<s>", "eval")')).toEqual(['DYNAMIC_EXEC']);
  });

  it('reports unsafe pickle deserialization', () => {
    expect(indicatorsOf('import pickle\nblob = b"x"\npickle.loads(blob)')).toEqual(['UNSAFE_DESERIALIZE']);
    expect(indicatorsOf('import pickle\npickle.load(handle)')).toEqual(['UNSAFE_DESERIALIZE']);
  });

  it('reports yaml.load only when no Loader argument mitigates it', () => {
    expect(indicatorsOf('import yaml\nyaml.load(blob, Loader=yaml.SafeLoader)')).toEqual([]);
    expect(indicatorsOf('import yaml\nyaml.load(blob)')).toEqual(['UNSAFE_DESERIALIZE']);
  });

  it('reports network egress, ctypes FFI, and async subprocess primitives', () => {
    expect(indicatorsOf('import requests\nrequests.get(url)')).toEqual(['NETWORK_EGRESS']);
    expect(indicatorsOf('import socket\nsocket.create_connection((host, port))')).toEqual(['NETWORK_EGRESS']);
    expect(indicatorsOf('import ctypes\nctypes.CDLL(lib)')).toEqual(['CTYPES_FFI']);
    expect(indicatorsOf('import ctypes\nctypes.cdll.LoadLibrary(lib)')).toEqual(['CTYPES_FFI']);
    expect(indicatorsOf('import asyncio\nasyncio.create_subprocess_shell(command)')).toEqual(['ASYNC_SUBPROCESS']);
    expect(indicatorsOf('import pty\npty.spawn(command)')).toEqual(['SHELL_SUBPROCESS']);
  });

  it('stays silent for a plain os accessor and reports pathlib.Path exactly once', () => {
    expect(analyzeCode('import os\nx = os.getcwd()')).toEqual({ findings: [], diagnostics: [] });
    const pathlib = analyzeCode("pathlib.Path('/tmp').exists()");
    expect(pathlib.findings.map((finding) => finding.evidence.indicator)).toEqual(['FILESYSTEM_ACCESS']);
    expect(pathlib.findings.map((finding) => finding.evidence.member)).toEqual(['Path']);
    expect(pathlib.diagnostics).toEqual([]);
  });

  it('keeps partial findings and reports PYTHON_PARSE_FAILED for a syntax error source', () => {
    const source = 'import pickle\npickle.loads(blob)\ndef broken(:';
    const result = analyzeCode(source);
    expect(result.findings.map((finding) => finding.evidence.indicator)).toContain('UNSAFE_DESERIALIZE');
    expect(result.diagnostics).toEqual([{ code: 'PYTHON_PARSE_FAILED', category: 'PARSER', location: { path: '/nodes/0' } }]);
    expect(JSON.stringify(result)).not.toContain(source);
  });

  it('produces byte-identical output for repeated hardened analysis', () => {
    const source = 'import yaml, requests\nrequests.post(\n  yaml.load(blob))';
    expect(JSON.stringify(analyzeCode(source))).toBe(JSON.stringify(analyzeCode(source)));
  });
});
