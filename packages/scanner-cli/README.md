# sfscanner 🛡️

[![npm version](https://img.shields.io/npm/v/sfscanner.svg)](https://www.npmjs.com/package/sfscanner)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/jitwark/n8n-Secureflow/blob/main/LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![24 rules](https://img.shields.io/badge/rules-24-0f766e.svg)](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/generated/rules.md)
[![unpacked](https://img.shields.io/badge/unpacked-1.10%20MiB-0f766e.svg)](https://www.npmjs.com/package/sfscanner)

> **Licensing:** MIT for this package's code and scanner tooling. The catalogue dataset has separate Personal / Non-Commercial terms and is not shipped in this package — see https://github.com/jitwark/n8n-Secureflow/blob/main/docs/LICENSING.md.

**Offline, deterministic security and taint scanner for n8n workflows.** 24 rules across four
profiles, GitHub Code Scanning-ready SARIF 2.1.0, an MCP server for AI agents, and **1.10 MiB**
unpacked with zero runtime dependencies. Your workflow JSON never leaves the machine.

```bash
npx sfscanner scan my-workflow.json
```

> Released `sfscanner@0.4.0`. All four profiles — `standard@3.0.0` (default), `strict@3.0.0`
> (alias `ci`), `beta-default@2.0.0` and `beta-hardened@2.0.0` — are admitted and selectable.
> See the [CLI contract guide](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/cli-v2.md)
> for the exact grammar, limits and exit-code semantics.

> **🌐 Live site & zero-upload browser scanner:** <https://jitwark.github.io/n8n-Secureflow/>
> · **Source, threat model and policies:** <https://github.com/jitwark/n8n-Secureflow>

---

## Why `sfscanner`

- **🔒 100% offline, zero upload.** No HTTP, no DNS, no sockets, no telemetry, no remote imports.
  The engine is a pure function of the workflow bytes plus an injected clock, so two runs of the
  same file at the same version produce byte-identical output.
- **🧠 24 deterministic rules, no LLM in the decision path.** Expression sandbox escapes, JS and
  Python code-node analysis, cross-node taint, graph reachability, internal-target SSRF, AI agent
  risks
  (`$fromAI` into a sink, ungated agent tools, unrestricted agent egress) and MCP surface risk.
- **🎯 SARIF 2.1.0 that Code Scanning actually renders.** Per-rule `security-severity`,
  `precision`, `help.markdown`, `defaultConfiguration.level`, a `logicalLocations` fallback so no
  alert silently disappears, typed `codeFlows` for taint findings, and `suppressions[]` so a
  baselined alert shows as dismissed rather than missing.
- **📦 Tiny and boring to install.** `1.10 MiB` unpacked across 44 files, no runtime dependencies,
  no post-install script, no native build. The whole engine ships inside the tarball.

---

## Install

```bash
# No install — run it
npx sfscanner scan my-workflow.json

# Or install it
npm install -g sfscanner
sfscanner scan my-workflow.json
```

Node **20** or newer. The package is `ESM-only`: no CommonJS artifact is shipped, so
`require('sfscanner')` is not supported. Import it from ESM, or use the binaries.

---

## Everyday commands

```bash
# One file, grouped human-readable traces and fixes
sfscanner scan workflow.json

# Markdown, ready to paste into a pull request comment
sfscanner scan workflow.json --format markdown

# A directory, SARIF 2.1.0 for GitHub Code Scanning
sfscanner --schema v2 scan ./workflows --format sarif > results.sarif

# The release-gate profile
sfscanner scan workflow.json --profile strict --fail-on HIGH

# Read from stdin
cat workflow.json | sfscanner scan -

# Triage a folder
sfscanner --schema v2 scan ./workflows --min-severity HIGH --min-confidence MEDIUM

# Silence findings already accepted in a previous run
sfscanner --schema v2 scan ./workflows --baseline prior-scan.json

# Approve an internal integration on purpose
sfscanner scan workflow.json --approved-domain internal.example.com

# Read the rule set out of the binary you are running
sfscanner rules --format table
sfscanner explain SSRF_INTERNAL_TARGET
sfscanner profiles --format table
```

`--schema v2` is optional and selects the same versioned grammar the default route uses; it is
required for a directory scan. Output formats are `pretty` (default on a TTY), `markdown`, `table`,
`json` (default when piped), `ndjson` and `sarif`.

---

## What a scan looks like

```text
customer-onboarding.json — CRITICAL (90/100)
Profile: standard@3.0.0 · Findings: 2 (1 Critical · 1 High · 0 Medium)
Analysis: Complete · 11/11 nodes inspected

  [CRITICAL | HIGH] UNAUTHENTICATED_TRIGGER_TO_SINK
    Where: Run Shell (/nodes/4 · /parameters/command)
    Trace: Inbound Webhook -> Normalize Payload -> Build Command -> Run Shell
    Why:   External callers reach a shell sink with no authentication and no human review.
    Fix:   Enable authentication on the webhook, or add a Wait (form) approval before the sink.

  [HIGH | HIGH] SSRF_INTERNAL_TARGET
    Where: Fetch Instance Data (/nodes/2 · /parameters/url)
    Why:   Requests to instance metadata bypass the network boundary and return credentials.
    Fix:   Point the request at a public endpoint, or add the host to an approved-domain list.
```

Every finding carries severity, confidence, rule id, the exact node and parameter pointer, CWE ids,
the hop-by-hop trace where one exists, a plain-English **Why**, and a concrete **Fix**. The prose is
a reviewed table in the package, not model output.

---

## Profiles

| Profile | Status | Behaviour |
| --- | --- | --- |
| `standard@3.0.0` | **default** | All 24 rules: structural policies, cross-node taint, graph reachability, expression, JavaScript, Python, AI-agent and MCP analysis. |
| `strict@3.0.0` | admitted, alias `ci` | The same 24 rules viewed strictly: `SSRF_INTERNAL_TARGET` reports **CRITICAL**, `WEBHOOK_EXPOSURE` **HIGH**, `UNKNOWN_NODE_PACKAGE` **MEDIUM**, and recovered-parse (`POTENTIAL`) findings are scored rather than only reported. |
| `beta-default@2.0.0` | admitted | The v2 structural baseline, kept for parity and comparison. |
| `beta-hardened@2.0.0` | admitted, report-only | The v2 advisory set: findings are visible and filterable without contributing to the risk score. |

Finding identity is profile-independent: `findingId` hashes the rule, evidence class, conclusion,
applicability, subject and evidence references — never severity or effect. A baseline generated
under `standard` therefore stays valid under `strict`, and the two profiles cannot drift apart
silently. The `beta-*@2.0.0` profiles are version-gated away from the three newest rules and keep
their exact manifest digests.

---

## The 24 rules

### RCE & code execution

| Rule | Severity | Confidence | CWE |
| --- | --- | --- | --- |
| `N8N_EXECUTE_COMMAND` | CRITICAL | HIGH | CWE-78 |
| `EXPRESSION_SANDBOX_ESCAPE` | CRITICAL | HIGH | CWE-94 |
| `TAINTED_COMMAND` | CRITICAL | MEDIUM | CWE-78 |
| `JAVASCRIPT_DYNAMIC_EXECUTION` | HIGH | HIGH | CWE-95 |
| `PYTHON_DYNAMIC_EXECUTION` | HIGH | MEDIUM | CWE-95 |
| `TAINTED_CODE_INPUT` | HIGH | MEDIUM | CWE-94 |
| `N8N_CODE_NODE` | LOW | HIGH | CWE-94 |

### Network, SSRF & egress

| Rule | Severity | Confidence | CWE |
| --- | --- | --- | --- |
| `UNAUTHENTICATED_TRIGGER_TO_SINK` | CRITICAL | HIGH | CWE-306 |
| `SSRF_INTERNAL_TARGET` | HIGH (CRITICAL under `strict`) | HIGH | CWE-918 |
| `TAINTED_REQUEST_URL` | HIGH | MEDIUM | CWE-918 |
| `AGENT_EGRESS_UNRESTRICTED` | HIGH | MEDIUM | CWE-918 |
| `TAINTED_REQUEST_HEADER` | MEDIUM | MEDIUM | CWE-113 |
| `UNAPPROVED_DOMAIN` | MEDIUM | HIGH | — |

### AI agents & MCP

| Rule | Severity | Confidence | CWE | OWASP Agentic |
| --- | --- | --- | --- | --- |
| `AI_FROM_AI_INJECTION` | HIGH | MEDIUM | CWE-77 | Prompt Injection |
| `MCP_SECURITY_RISK` | HIGH | MEDIUM | CWE-306 | Tool Poisoning |
| `TAINTED_AI_PROMPT` | MEDIUM | LOW | CWE-77 | Prompt Injection |
| `AI_AGENT_UNGATED_TOOL` | MEDIUM | LOW | CWE-269 | Excessive Agency |

### Secrets, SQL & file access

| Rule | Severity | Confidence | CWE |
| --- | --- | --- | --- |
| `RAW_AUTH_HEADER` | HIGH | MEDIUM | CWE-798, CWE-522 |
| `RAW_SECRET_INDICATOR` | HIGH | MEDIUM | CWE-798 |
| `EXPRESSION_ENV_EXPOSURE` | HIGH | HIGH | CWE-200 |
| `TAINTED_SQL_QUERY` | HIGH | MEDIUM | CWE-89 |
| `TAINTED_FILE_PATH` | HIGH | MEDIUM | CWE-22 |
| `WEBHOOK_EXPOSURE` | MEDIUM | MEDIUM | CWE-306 |

### Supply chain & hygiene

| Rule | Severity | Confidence | CWE |
| --- | --- | --- | --- |
| `UNKNOWN_NODE_PACKAGE` | LOW (MEDIUM under `strict`) | MEDIUM | CWE-1357 |

Generated authority, including each rule's capability owner and profile membership:
[`docs/scanner/generated/rules.md`](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/generated/rules.md).
Reviewed rationale, including mappings this project deliberately narrowed or rejected:
[`docs/scanner/policy-inventory.md`](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/policy-inventory.md).

---

## Exit codes and CI gating

`--fail-on <CRITICAL|HIGH|MEDIUM|LOW|INFO|NONE>` Default: `INFO`. `NONE` exits `0` even when
findings exist, for report-only jobs.

| Exit | Meaning |
| :---: | --- |
| `0` | Clean — nothing met `--fail-on`. |
| `1` | Findings at or above `--fail-on`, or a degraded result under `--require-complete`. |
| `2` | Usage, configuration, or admission error. |
| `3` | Malformed, failed, timed-out, or `INDETERMINATE` input. |
| `4` | Internal error or memory ceiling. |
| `130` | Interrupted or cancelled. |

`--min-severity`, `--min-confidence` and `--baseline` filter what is reported without changing
`--fail-on`. `--include-readiness` adds offline preflight checks to `json`, `ndjson` or `table`.
`--output` writes atomically through a same-directory temp file, so a crash cannot leave a
half-written report.

### GitHub Actions — Code Scanning

```yaml
- name: Scan n8n workflows
  run: npx sfscanner --schema v2 scan ./workflows --profile strict --format sarif --output results.sarif --fail-on HIGH
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

Validate locations with your SARIF consumer before you make the upload job blocking.

### Markdown for a pull request

```bash
sfscanner --schema v2 scan ./workflows --format markdown > sfscanner-report.md
```

The report is a workflow summary table, a flat findings table (severity, confidence, rule, node,
title) and a collapsible `<details>` section per node holding `Where`, `Trace`, `Why` and every
`Fix` step — so a long scan stays readable in a pull request instead of becoming a wall of text.

---

## Offline MCP server (`sfscanner-mcp`)

The package ships a stdio JSON-RPC MCP server exposing `n8n_scan`, so an AI coding agent can audit a
local workflow before importing or editing it:

```json
{
  "mcpServers": {
    "sfscanner": {
      "command": "node",
      "args": ["<npm-root>/sfscanner/dist/mcp.js"]
    }
  }
}
```

`<npm-root>` is the path printed by `npm root -g`. The server accepts local file or directory
`inputs` (stdin `-` is refused) plus optional `format`, `failOn`, `profile`, `include` and `exclude`.
Invalid arguments return JSON-RPC `-32602`. Nothing in the server opens a socket.

---

## Built-in offline boundaries

- **Zero network.** No HTTP, DNS, sockets, telemetry or remote imports. `--rules`, `--catalogue` and
  `--limits` accept only the embedded built-in authority, and `--allow-unsigned-development-rules`
  is refused.
- **Bounded resources.** 1,536,000 bytes per file, 5,000 nodes, 10,000 edges, 30-second worker
  deadline, and explicit operation budgets. Exhausting a budget produces an honest `LIMITED` or
  `INDETERMINATE` result, never a false clean.
- **Static and advisory.** Workflow code is never executed. An unmodeled node type is reported as a
  coverage fact instead of degrading the whole scan, so long-tail community nodes do not drown the
  signal.
- **Redaction is honest.** Findings are redacted before presentation, but redaction is
  pattern-based and is not a guarantee that every secret or personal datum is found.

---

## Documentation

- [CLI contract & supported grammar](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/cli-v2.md)
- [Generated CLI reference](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/generated/cli.md)
- [Threat model](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/threat-model.md) · [Known limitations](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/limitations.md)
- [Architecture](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/architecture-v2.md) · [Result contracts](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/contracts-v2.md)
- [Security disclosure policy](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/scanner/security-and-disclosure.md) · [Licensing](https://github.com/jitwark/n8n-Secureflow/blob/main/docs/LICENSING.md)

---

## Licence

MIT for this package's code and scanner tooling. The community catalogue dataset carries separate
Personal / Non-Commercial terms and is **not** shipped in this package — `sfscanner` reads only the
files you give it.
