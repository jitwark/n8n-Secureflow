import { describe, expect, it } from 'vitest';
import { parseWorkflowJson } from '../../workflow';
import { analyzeSsrfInternalTargets, classifyInternalTargetHost } from './ssrf-internal-target';

const HTTP = 'n8n-nodes-base.httpRequest';

function httpNode(id: string, parameters: Record<string, unknown>, type = HTTP) {
  return { id, name: `Node ${id}`, type, parameters };
}

function scan(nodes: unknown[], approvedDomains?: readonly string[]) {
  const parsed = parseWorkflowJson(JSON.stringify({ nodes, connections: {} }));
  expect(parsed.ok).toBe(true);
  if (!parsed.ok) throw new Error(parsed.message);
  return analyzeSsrfInternalTargets(parsed.workflow, approvedDomains);
}

describe('classifyInternalTargetHost', () => {
  it('classifies cloud metadata endpoints as IMDS', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['http://169.254.169.254/latest/meta-data/', '169.254.169.254'],
      ['http://169.254.170.2/v2/credentials', '169.254.170.2'],
      ['http://100.100.100.200/latest/meta-data/', '100.100.100.200'],
      ['http://[fd00:ec2::254]/latest/meta-data/', 'fd00:ec2::254'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'metadata.google.internal'],
      ['http://metadata.goog/computeMetadata/v1/', 'metadata.goog'],
    ];
    for (const [url, host] of cases) {
      expect(classifyInternalTargetHost(url)).toEqual({
        matched: true, targetClass: 'IMDS', normalizedHost: host, approved: false,
      });
    }
  });

  it('classifies loopback destinations', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['http://127.0.0.1:5678/webhook', '127.0.0.1'],
      ['http://127.9.9.9/', '127.9.9.9'],
      ['http://localhost:3000/api', 'localhost'],
      ['http://worker.LOCALHOST/api', 'worker.localhost'],
      ['http://0.0.0.0:8080/', '0.0.0.0'],
      ['http://[::1]:5678/', '::1'],
    ];
    for (const [url, host] of cases) {
      expect(classifyInternalTargetHost(url)).toEqual({
        matched: true, targetClass: 'LOOPBACK', normalizedHost: host, approved: false,
      });
    }
  });

  it('classifies RFC1918 and link-local destinations as private network', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['http://10.1.2.3/api', '10.1.2.3'],
      ['http://192.168.1.10/admin', '192.168.1.10'],
      ['http://172.20.0.1:8080/', '172.20.0.1'],
      ['http://169.254.1.1/', '169.254.1.1'],
      ['http://[fe80::1]/', 'fe80::1'],
      ['http://[fc12::9]/', 'fc12::9'],
    ];
    for (const [url, host] of cases) {
      expect(classifyInternalTargetHost(url)).toEqual({
        matched: true, targetClass: 'PRIVATE_NETWORK', normalizedHost: host, approved: false,
      });
    }
  });

  it('decodes IPv4-mapped IPv6 literals into the mapped dotted address', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['http://[::ffff:169.254.169.254]/', '169.254.169.254'],
      ['http://[::ffff:a9fe:a9fe]/', '169.254.169.254'],
      ['http://[::ffff:127.0.0.1]/', '127.0.0.1'],
      ['http://[::FFFF:7f00:1]/', '127.0.0.1'],
      ['http://[::ffff:10.1.2.3]/', '10.1.2.3'],
    ];
    for (const [url, host] of cases) {
      expect(classifyInternalTargetHost(url)).toEqual({
        matched: true, targetClass: 'IPV4_MAPPED_IPV6', normalizedHost: host, approved: false,
      });
    }
    expect(classifyInternalTargetHost('http://[::ffff:8.8.8.8]/')).toEqual({ matched: false });
  });

  it('decodes decimal, hex, octal and shortened IPv4 encodings', () => {
    expect(classifyInternalTargetHost('http://2852039166/')).toEqual({
      matched: true, targetClass: 'IMDS', normalizedHost: '169.254.169.254', approved: false,
    });
    expect(classifyInternalTargetHost('http://0xa9fea9fe/')).toEqual({
      matched: true, targetClass: 'IMDS', normalizedHost: '169.254.169.254', approved: false,
    });
    for (const url of ['http://2130706433/', 'http://0x7f000001/', 'http://0177.0.0.1/', 'http://127.1/']) {
      expect(classifyInternalTargetHost(url)).toEqual({
        matched: true, targetClass: 'LOOPBACK', normalizedHost: '127.0.0.1', approved: false,
      });
    }
  });

  it('stays silent for public destinations, other schemes and malformed input', () => {
    for (const url of ['https://api.github.com/x', 'https://example.com', 'https://example.com:8443/a?b=1']) {
      expect(classifyInternalTargetHost(url)).toEqual({ matched: false });
    }
    for (const url of ['ftp://169.254.169.254/', 'file:///etc/passwd', '169.254.169.254']) {
      expect(classifyInternalTargetHost(url)).toEqual({ matched: false });
    }
    for (const url of ['', 'not a url', 'http://', 'http://[::']) {
      expect(() => classifyInternalTargetHost(url)).not.toThrow();
      expect(classifyInternalTargetHost(url)).toEqual({ matched: false });
    }
  });

  it('reports approval without hiding the match', () => {
    expect(classifyInternalTargetHost('https://api.example.com/x', ['example.com'])).toEqual({ matched: false });
    expect(classifyInternalTargetHost('http://10.1.2.3/api', ['10.1.2.3'])).toEqual({
      matched: true, targetClass: 'PRIVATE_NETWORK', normalizedHost: '10.1.2.3', approved: true,
    });
    expect(classifyInternalTargetHost('http://metadata.google.internal/x', ['Google.Internal'])).toEqual({
      matched: true, targetClass: 'IMDS', normalizedHost: 'metadata.google.internal', approved: true,
    });
  });
});

describe('analyzeSsrfInternalTargets', () => {
  it('reports every internal destination an HTTP egress node can reach', () => {
    const findings = scan([
      httpNode('a', { url: 'http://169.254.169.254/latest/meta-data/' }),
      httpNode('b', { url: 'http://127.0.0.1:5678/webhook' }),
      httpNode('c', { url: 'http://192.168.1.10/admin' }),
      httpNode('d', { url: 'http://[::ffff:a9fe:a9fe]/latest/meta-data/' }),
    ]);
    expect(findings.map((finding) => finding.evidence.targetClass)).toEqual([
      'IMDS', 'LOOPBACK', 'PRIVATE_NETWORK', 'IPV4_MAPPED_IPV6',
    ]);
    expect(findings[0]).toEqual(expect.objectContaining({
      policyId: 'SSRF_INTERNAL_TARGET', severity: 'HIGH', confidence: 'HIGH',
      location: expect.objectContaining({ nodeId: 'a', nodeName: 'Node a' }),
      evidence: {
        parameterPath: 'url', targetClass: 'IMDS', hostname: '169.254.169.254', approved: false, scheme: 'HTTP',
      },
    }));
    expect(findings[0].message).toContain('metadata');
    expect(findings[0].remediation.length).toBeGreaterThan(0);
  });

  it('walks nested objects, arrays and MCP node parameters with dotted paths', () => {
    const findings = scan([
      httpNode('a', { url: 'https://api.example.org/ok', options: { proxy: 'http://10.1.2.3:3128' } }),
      httpNode('b', { urls: ['https://api.example.org/ok', 'http://100.100.100.200/latest/meta-data/'] }),
      httpNode('c', { endpoint: 'https://169.254.169.254/latest/' }, 'n8n-nodes-base.mcpTrigger'),
    ]);
    expect(findings.map((finding) => finding.evidence)).toEqual([
      { parameterPath: 'options.proxy', targetClass: 'PRIVATE_NETWORK', hostname: '10.1.2.3', approved: false, scheme: 'HTTP' },
      { parameterPath: 'urls.1', targetClass: 'IMDS', hostname: '100.100.100.200', approved: false, scheme: 'HTTP' },
      { parameterPath: 'endpoint', targetClass: 'IMDS', hostname: '169.254.169.254', approved: false, scheme: 'HTTPS' },
    ]);
  });

  it('stays silent for dynamic expressions, non-egress nodes and approved hosts', () => {
    expect(scan([
      httpNode('a', { url: '={{ $json.url }}' }),
      httpNode('b', { url: 'http://10.1.2.3/{{ $json.path }}' }),
      httpNode('c', { url: 'http://169.254.169.254/latest/meta-data/' }, 'n8n-nodes-base.noOp'),
      httpNode('d', { url: 'https://api.github.com/x' }),
    ])).toEqual([]);
    expect(scan([httpNode('a', { url: 'http://10.1.2.3/api' })], ['10.1.2.3'])).toEqual([]);
    expect(scan([httpNode('a', { url: 'http://localhost:5678/' })], ['localhost'])).toEqual([]);
  });

  it('returns no findings for malformed destinations and a workflow without egress nodes', () => {
    expect(scan([
      httpNode('a', { url: '' }),
      httpNode('b', { url: 'not a url' }),
      httpNode('c', { url: 'http://[::' }),
    ])).toEqual([]);
    const parsed = parseWorkflowJson(JSON.stringify({
      nodes: [{ id: 's', name: 'Set', type: 'n8n-nodes-base.set', parameters: {} }],
      connections: {},
    }));
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) throw new Error(parsed.message);
    expect(analyzeSsrfInternalTargets(parsed.workflow)).toEqual([]);
  });

  it('caps emitted findings and stays byte-identical across repeated scans', () => {
    const nodes = Array.from({ length: 30 }, (_value, index) => httpNode(
      `n${index}`,
      index % 2 === 0 ? { url: 'http://169.254.169.254/latest/meta-data/' } : { url: `http://10.0.0.${index}/api` },
    ));
    const first = scan(nodes);
    const second = scan(nodes);
    expect(first).toHaveLength(25);
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
  });
});
