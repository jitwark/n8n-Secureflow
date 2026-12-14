import { describe, expect, it } from 'vitest';
import {
  AGENT_NODE_TYPES, CODE_NODE_TYPES, COMMAND_NODE_TYPES, HTTP_EGRESS_NODE_TYPES,
  MCP_NODE_TYPES, MESSAGING_APPROVAL_NODE_TYPES, SQL_NODE_TYPES,
  isAgentNodeType, isCodeNodeType, isCommandNodeType, isHttpEgressNodeType, isMcpNodeType, isSqlNodeType,
} from './node-type-catalog';

const UNKNOWN_COMMUNITY_TYPE = 'n8n-nodes-community.unknown';

describe('node-type-catalog', () => {
  it('matches the code, SQL, and command node types the analyzers rely on', () => {
    expect(isCodeNodeType('n8n-nodes-base.code')).toBe(true);
    expect(isCodeNodeType('n8n-nodes-base.function')).toBe(true);
    expect(isCodeNodeType('n8n-nodes-base.functionItem')).toBe(true);
    expect(isCodeNodeType('@n8n/n8n-nodes-langchain.code')).toBe(true);
    expect(isCodeNodeType('@n8n/n8n-nodes-langchain.toolCode')).toBe(true);
    expect(isSqlNodeType('n8n-nodes-base.mysql')).toBe(true);
    expect(isSqlNodeType('n8n-nodes-base.mySql')).toBe(true);
    expect(isSqlNodeType('n8n-nodes-base.mssql')).toBe(true);
    expect(isSqlNodeType('n8n-nodes-base.microsoftSql')).toBe(true);
    expect(isCommandNodeType('n8n-nodes-base.ssh')).toBe(true);
    expect(isCommandNodeType('n8n-nodes-base.executeCommand')).toBe(true);
  });

  it('stays silent for non-matching, near-miss, and empty node types', () => {
    expect(isCodeNodeType('n8n-nodes-base.httpRequest')).toBe(false);
    expect(isCodeNodeType('n8n-nodes-base.codeToolDoesNotExist')).toBe(false);
    expect(isSqlNodeType('n8n-nodes-base.postgresToolDoesNotExist')).toBe(false);
    expect(isSqlNodeType('n8n-nodes-base.postgres')).toBe(true);
    expect(isCommandNodeType('n8n-nodes-base.executeCommandToolDoesNotExist')).toBe(false);
    expect(isCodeNodeType('')).toBe(false);
    expect(isSqlNodeType('')).toBe(false);
    expect(isCommandNodeType('')).toBe(false);
    expect(isAgentNodeType('')).toBe(false);
  });

  it('reports an unknown community type honestly from every predicate and folds case', () => {
    for (const predicate of [isCodeNodeType, isSqlNodeType, isCommandNodeType, isHttpEgressNodeType, isMcpNodeType, isAgentNodeType]) {
      expect(predicate(UNKNOWN_COMMUNITY_TYPE)).toBe(false);
    }
    expect(isCodeNodeType('N8N-NODES-BASE.CODE')).toBe(true);
    expect(isCodeNodeType('@N8N/N8N-NODES-LANGCHAIN.TOOLCODE')).toBe(true);
    expect(isSqlNodeType('N8N-NODES-BASE.MYSQL')).toBe(true);
    expect(isMcpNodeType('N8N-NODES-BASE.MCPTRIGGER')).toBe(true);
    expect(isAgentNodeType('@N8N/N8N-NODES-LANGCHAIN.AGENT')).toBe(true);
    expect(isHttpEgressNodeType('N8N-NODES-BASE.HTTPREQUEST')).toBe(true);
    expect(isCommandNodeType('N8N-NODES-BASE.SSH')).toBe(true);
  });

  it('exposes immutable, deterministically ordered canonical sets', () => {
    expect(CODE_NODE_TYPES.size).toBe(5);
    expect(SQL_NODE_TYPES.size).toBe(7);
    expect(COMMAND_NODE_TYPES.size).toBe(2);
    expect(HTTP_EGRESS_NODE_TYPES.size).toBe(5);
    expect(MCP_NODE_TYPES.size).toBe(3);
    expect(AGENT_NODE_TYPES.size).toBe(2);
    expect(MESSAGING_APPROVAL_NODE_TYPES.size).toBe(9);

    expect([...CODE_NODE_TYPES].sort().join('|')).toBe([
      '@n8n/n8n-nodes-langchain.code', '@n8n/n8n-nodes-langchain.toolCode',
      'n8n-nodes-base.code', 'n8n-nodes-base.function', 'n8n-nodes-base.functionItem',
    ].join('|'));
    expect([...MESSAGING_APPROVAL_NODE_TYPES]).toEqual([
      'n8n-nodes-base.telegram', 'n8n-nodes-base.whatsApp', 'n8n-nodes-base.googleChat',
      'n8n-nodes-base.slack', 'n8n-nodes-base.discord', 'n8n-nodes-base.gmail',
      'n8n-nodes-base.microsoftTeams', 'n8n-nodes-base.microsoftOutlook', 'n8n-nodes-base.wait',
    ]);

    const first = [...CODE_NODE_TYPES].join('|');
    const second = [...CODE_NODE_TYPES].join('|');
    expect(second).toBe(first);
    expect(Object.isFrozen(CODE_NODE_TYPES)).toBe(true);
    expect(() => (CODE_NODE_TYPES as unknown as Set<string>).add('n8n-nodes-base.injected')).toThrow(TypeError);
    expect(() => (CODE_NODE_TYPES as unknown as Set<string>).delete('n8n-nodes-base.code')).toThrow(TypeError);
    expect(() => (SQL_NODE_TYPES as unknown as Set<string>).clear()).toThrow(TypeError);
    expect(isCodeNodeType('n8n-nodes-base.injected')).toBe(false);
    expect(CODE_NODE_TYPES.has('n8n-nodes-base.code')).toBe(true);
    expect(CODE_NODE_TYPES.has('N8N-NODES-BASE.CODE')).toBe(false);
  });
});
