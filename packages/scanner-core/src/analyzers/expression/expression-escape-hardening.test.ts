import { describe, expect, it } from 'vitest';
import { scanExpressionIslandsSecurity } from './expression-security';
import { foldCharCodes, foldJoin, isCtorEscape, staticPrefixNote } from './expression-escape-names';

const escape = (text: string): boolean =>
  scanExpressionIslandsSecurity(text).indicators.some((indicator) => indicator.ruleId === 'EXPRESSION_SANDBOX_ESCAPE');
const env = (text: string): boolean =>
  scanExpressionIslandsSecurity(text).indicators.some((indicator) => indicator.ruleId === 'EXPRESSION_ENV_EXPOSURE');

describe('prototype-chain sandbox escapes', () => {
  it('detects Object.getPrototypeOf reaching constructor', () => {
    expect(escape('{{ Object.getPrototypeOf(x).constructor("return 1") }}')).toBe(true);
    expect(escape('{{ Object.getPrototypeOf([]).constructor.constructor("return process")() }}')).toBe(true);
  });

  it('detects Reflect.getPrototypeOf reaching constructor', () => {
    expect(escape('{{ Reflect.getPrototypeOf(x).constructor("return 1") }}')).toBe(true);
  });

  it('detects a hand-written __proto__ chain', () => {
    expect(escape('{{ ({}).__proto__.constructor.constructor("return 1")() }}')).toBe(true);
  });

  it('leaves a prototype comparison alone', () => {
    expect(escape('{{ Object.getPrototypeOf(item) === Object.prototype }}')).toBe(false);
    expect(escape('{{ $json.user.name }}')).toBe(false);
    expect(escape('{{ ["a","b"].join(",") }}')).toBe(false);
  });
});

describe('statically folded identifier construction', () => {
  it('folds String.fromCharCode when computing a member name', () => {
    const text = '{{ (() => {})[String.fromCharCode(99,111,110,115,116,114,117,99,116,111,114)].constructor("return 1") }}';
    expect(escape(text)).toBe(true);
  });

  it('folds an array literal join when computing a member name', () => {
    const text = "{{ (() => {})[['con','structor'].join('')].constructor('return 1') }}";
    expect(escape(text)).toBe(true);
  });

  it('does not fold past the argument bound', () => {
    const many = Array.from({ length: 100 }, () => '99').join(',');
    expect(foldCharCodes(Array.from({ length: 100 }, () => 99))).toBeUndefined();
    expect(escape(`{{ (() => {})[String.fromCharCode(${many})].constructor('return 1') }}`)).toBe(false);
  });
});

describe('escape vocabulary predicates', () => {
  it('treats constructor, __proto__ and the prototype marker as escape tails', () => {
    expect(isCtorEscape(['__PROTO__', 'constructor'])).toBe(true);
    expect(isCtorEscape(['x', '__proto__', 'constructor'])).toBe(true);
    expect(isCtorEscape(['__FN__', 'constructor'])).toBe(true);
    expect(isCtorEscape(['constructor', 'constructor'])).toBe(true);
    expect(isCtorEscape(['Proxy', 'constructor'])).toBe(true);
    expect(isCtorEscape(['__PROTO__'])).toBe(false);
    expect(isCtorEscape(['constructor'])).toBe(false);
    expect(isCtorEscape(['safe', 'property'])).toBe(false);
  });

  it('folds character codes and rejected values honestly', () => {
    expect(foldCharCodes([101, 118, 97, 108])).toBe('eval');
    expect(foldCharCodes([])).toBeUndefined();
    expect(foldCharCodes([Number.NaN])).toBeUndefined();
    expect(foldCharCodes([-1])).toBeUndefined();
    expect(foldJoin(['con', 'structor'], '')).toBe('constructor');
    expect(foldJoin(['a', undefined], '')).toBeUndefined();
    expect(foldJoin([], '')).toBeUndefined();
  });

  it('keeps environment exposure detectable alongside the new chains', () => {
    expect(env('{{ $env.SECRET }}')).toBe(true);
    expect(env('{{ Object.getPrototypeOf(x) }}')).toBe(false);
  });

  it('survives an unparseable expression without throwing', () => {
    expect(() => scanExpressionIslandsSecurity('{{ ][ }}')).not.toThrow();
  });

  it('documents the deferral of atob folding in one place', () => {
    expect(staticPrefixNote).toContain('atob');
  });
});
