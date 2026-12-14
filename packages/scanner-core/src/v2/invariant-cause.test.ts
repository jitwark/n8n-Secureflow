import { describe, expect, it } from 'vitest';
import { scanWorkflowV2 } from './scan-workflow';
import { invariantCauseForUnknown, ScannerInvariantError } from './invariant-cause';

const CAUSE_SHAPE = /^(?:[A-Z][A-Z0-9_]{2,40}|INVARIANT_UNCAUGHT:[A-Za-z0-9_]{1,40})$/;

describe('invariantCauseForUnknown', () => {
  it('reports the error class for a plain throw', () => {
    expect(invariantCauseForUnknown(new TypeError('boom'))).toBe('INVARIANT_UNCAUGHT:TypeError');
    expect(invariantCauseForUnknown(new RangeError('nope'))).toBe('INVARIANT_UNCAUGHT:RangeError');
  });

  it('never leaks the message, the stack, or the payload it carried', () => {
    // Assembled at runtime so the repository's public-extraction secret audit
    // (`scripts/lib/public-repo-content-safety.mjs`) and GitHub secret scanning
    // do not flag a fixture that only exists to prove redaction works.
    const fakeAwsKey = ['AKIA', 'X'.repeat(16)].join('');
    const thrown = new RangeError(`secret ${fakeAwsKey} at /nodes/0/parameters/apiKey`);
    const cause = invariantCauseForUnknown(thrown);
    expect(cause).toBe('INVARIANT_UNCAUGHT:RangeError');
    for (const forbidden of ['AKIA', 'nodes', 'secret', 'apiKey', 'parameters']) {
      expect(cause).not.toContain(forbidden);
    }
    expect(cause).not.toContain(thrown.message);
  });

  it('classifies a non-error, a null, and a plain object as Unknown rather than guessing', () => {
    expect(invariantCauseForUnknown(undefined)).toBe('INVARIANT_UNCAUGHT:Unknown');
    expect(invariantCauseForUnknown(null)).toBe('INVARIANT_UNCAUGHT:Unknown');
    expect(invariantCauseForUnknown({})).toBe('INVARIANT_UNCAUGHT:Object');
    expect(invariantCauseForUnknown('a string is not an error')).toBe('INVARIANT_UNCAUGHT:Unknown');
    expect(invariantCauseForUnknown(42)).toBe('INVARIANT_UNCAUGHT:Unknown');
  });

  it('bounds a pathological class name and keeps it to the safe alphabet', () => {
    const cause = invariantCauseForUnknown(new (namedClass('x'.repeat(200)))());
    expect(cause.startsWith('INVARIANT_UNCAUGHT:')).toBe(true);
    expect(cause.length).toBeLessThanOrEqual('INVARIANT_UNCAUGHT:'.length + 40);
    expect(cause.slice('INVARIANT_UNCAUGHT:'.length)).toMatch(/^[A-Za-z0-9_]+$/);
  });

  it('strips non-identifier characters from a class name instead of rejecting the error', () => {
    const cause = invariantCauseForUnknown(new (namedClass('Bad Name:With/Chars'))());
    expect(cause).toBe('INVARIANT_UNCAUGHT:BadNameWithChars');
  });

  it('honours a cause carried by ScannerInvariantError without reading its message', () => {
    expect(invariantCauseForUnknown(new ScannerInvariantError('INVARIANT_UNADMITTED_RULE')))
      .toBe('INVARIANT_UNADMITTED_RULE');
    expect(invariantCauseForUnknown(new ScannerInvariantError('INVARIANT_COMPOSE_REJECTED')))
      .toBe('INVARIANT_COMPOSE_REJECTED');
  });
});

describe('scanWorkflowV2 failure surface', () => {
  const minimal = JSON.stringify({
    nodes: [{ id: 'a', name: 'Set', type: 'n8n-nodes-base.set', typeVersion: 1, parameters: {} }],
    connections: {},
  });
  const encode = (value: string): Uint8Array => new TextEncoder().encode(value);

  it('publishes only fixed-vocabulary causes, never raw exception text', () => {
    const requests: unknown[] = [
      null,
      {},
      { bytes: encode(minimal) },
      { bytes: encode(minimal), profile: { id: 'beta-default', version: '2.0.0' }, approvedDomains: [''] },
      { bytes: encode('not json'), profile: { id: 'beta-default', version: '2.0.0' } },
      { bytes: encode('null'), profile: { id: 'beta-default', version: '2.0.0' } },
      { bytes: encode(minimal), profile: { id: 'not-a-profile', version: '9.9.9' } },
      { bytes: encode(minimal), profile: { id: 'beta-default', version: '2.0.0' }, limits: { maxNodes: 0 } },
    ];
    for (const request of requests) {
      const result = scanWorkflowV2(request);
      if (result.ok) continue;
      expect(CAUSE_SHAPE.test(result.cause ?? 'INVARIANT_OK')).toBe(true);
      expect(result.message).not.toMatch(/AKIA|password|secret/i);
    }
  });

  it('still scans a minimal workflow successfully, so the classification did not break the path', () => {
    const result = scanWorkflowV2({ bytes: encode(minimal), profile: { id: 'beta-default', version: '2.0.0' } });
    expect(result.ok).toBe(true);
  });
});

function namedClass(name: string): new () => object {
  const defined: unknown = (class {} as unknown as { name: string });
  Object.defineProperty(defined, 'name', { value: name, configurable: true });
  return defined as new () => object;
}
