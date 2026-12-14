# n8n-Secureflow 🛡️

[![npm version](https://img.shields.io/npm/v/sfscanner.svg)](https://www.npmjs.com/package/sfscanner)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![24 rules](https://img.shields.io/badge/rules-24-0f766e.svg)](docs/scanner/generated/rules.md)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-0f766e.svg)](docs/scanner/cli-v2.md)

> Status: v0.4.0 — 24-rule offline scanner (SSRF/MCP/$fromAI/strict overlay), SARIF 2.1.0, and live workflow hub
> Last verified: 2026-12-14 (v0.4.0 source/CLI/SARIF gates, static export budget, packed CLI contract, doc gates)
> Owner: single maintainer, [@jitwark](https://github.com/jitwark) (see `GOVERNANCE.md`)
> Source of truth: `app/src/catalogue/v03-corpus-metrics.json` for corpus benchmark figures, `data/analytics.json` for catalogue analytics, `docs/perf/budgets.json` for size budgets, and `docs/scanner/generated/` for generated rule/CLI references.

**`sfscanner` — a deterministic, 100% offline security scanner for n8n workflows, plus an interactive community workflow hub.**
Audit any n8n workflow JSON before you import it or deploy it — in your terminal, your CI pipeline, your browser, or an AI coding agent. Zero uploads, zero accounts, zero telemetry, and byte-identical results on every run.

**🌐 Live site & browser scanner:** [jitwark.github.io/n8n-Secureflow](https://jitwark.github.io/n8n-Secureflow/) · **📦 npm:** [npmjs.com/package/sfscanner](https://www.npmjs.com/package/sfscanner)

```bash
npx sfscanner scan my-workflow.json
```

---

## 🎯 Why n8n workflows need their own scanner

n8n is now a general-purpose automation runtime, and the attack surface moved with it. A workflow
is not configuration — it is a program with credentials, network egress, an interpreter, and
increasingly an LLM driving it. The 2025–2026 record is specific:

| Class | What actually happened |
| --- | --- |
| **Expression sandbox escape** | `CVE-2025-68613` (CVSS 9.9) was added to CISA KEV after active exploitation; `CVE-2026-1470` and `CVE-2026-25049` followed. Crafted `{{ ... }}` expressions reached host code execution. |
| **Server-side request forgery** | Metadata-endpoint reachability, plus bypass classes that defeat naive filters: IPv4-mapped IPv6 (`::ffff:a9fe:a9fe`), decimal (`2852039166`), hex (`0xa9fea9fe`), dotted-octal. `CVE-2026-42449`, `CVE-2026-44694` and `CVE-2026-72768` are all in this family. |
| **Model-controlled parameters** | `$fromAI(...)` lets the model fill a parameter. When that parameter is a SQL query, a shell command, a file path or a URL, prompt injection becomes command injection. |
| **MCP surfaces** | An unauthenticated `mcpTrigger` accepts calls from anyone who can reach it; a cleartext remote MCP endpoint exposes tool traffic; a poisoned tool description is an instruction channel straight into the agent. |
| **Cross-node taint** | The dangerous path is rarely one node. Untrusted input enters at a webhook, a form, a chat message or an HTTP response, and reaches `Execute Command`, SQL, file writes, Code nodes or an AI prompt several hops later. |
| **Unauthenticated reachability** | A public webhook that can invoke a privileged sink with no authentication and no human gate is the most common critical pattern in real corpora. |

Most reviews either miss the multi-hop path or hand your private workflow to a third-party API.
`sfscanner` is the opposite trade: one static pass, no network, no LLM in the decision path, and a
trace you can defend in a review.

---

## 🖥️ What a scan looks like

```text
customer-onboarding.json — CRITICAL (100/100)
Profile: standard@3.0.0 · Findings: 3 (1 Critical · 2 High · 0 Medium)
Analysis: Complete · 11/11 nodes inspected

  [CRITICAL | HIGH] UNAUTHENTICATED_TRIGGER_TO_SINK — Unauthenticated external trigger reaches a privileged sink
    Where: Run Shell (/nodes/4 · /parameters/command)
    Trace: Inbound Webhook -> Normalize Payload -> Build Command -> Run Shell
    Why:   External callers can reach a shell sink with no authentication and no human review.
    Fix:   Enable authentication on the webhook, or add a Wait (form) approval before the sink.

  [HIGH | HIGH] SSRF_INTERNAL_TARGET — Static destination points at an internal or metadata address
    Where: Fetch Instance Data (/nodes/2 · /parameters/url)
    Why:   Requests to instance metadata bypass the network boundary and return credentials.
    Fix:   Point the request at a public endpoint, or add the host to an approved-domain list.

  [HIGH | MEDIUM] AI_FROM_AI_INJECTION — Model-controlled value reaches a dangerous tool parameter
    Where: Lookup Customer (/nodes/6 · /parameters/query)
    Why:   A $fromAI placeholder is filled from model output and lands in a SQL interpreter.
    Fix:   Validate or allowlist the model-supplied value before the sink runs.
```

Every finding carries severity, confidence, rule id, exact node and parameter pointer, CWE id,
the hop-by-hop trace where one exists, a plain-English **Why**, and a concrete **Fix**. Nothing is
generated by a model at scan time — the prose is a reviewed table in the package.

---

## ✨ Three products, one deterministic engine

| Product | Package | What you get |
| --- | --- | --- |
| 🧠 Analysis core | `@hub/scanner-core` | Pure TypeScript engine with no Node built-ins — the same bytes in, the same bytes out, in the browser, the CLI and CI. |
| ⌨️ CLI + MCP | `sfscanner` | `sfscanner` and `sfscanner-mcp` on npm. **1.10 MiB** unpacked across 44 files, zero runtime dependencies. |
| 🌐 Static hub | `@hub/app` | Next.js static export — **755 files, 34,961,998 bytes** against a 35 MiB ceiling — with the browser scanner and interactive canvases. |

---

## ⚡ Quickstart

```bash
# One workflow, human-readable output with traces and fixes
npx sfscanner scan workflow.json

# Same scan, GitHub-flavoured Markdown (drop it into a PR comment)
npx sfscanner scan workflow.json --format markdown

# A directory, SARIF 2.1.0 for GitHub Code Scanning
npx sfscanner --schema v2 scan .n8n --format sarif > results.sarif

# The release-gate profile: same rules, stricter severities and POTENTIAL scoring
npx sfscanner scan workflow.json --profile strict --fail-on HIGH

# Triage a folder, or silence findings already accepted in a previous run
npx sfscanner --schema v2 scan ./workflows --min-severity HIGH --min-confidence MEDIUM
npx sfscanner --schema v2 scan ./workflows --baseline prior-scan.json

# Read the rule set straight out of the binary
npx sfscanner rules --format table
npx sfscanner explain SSRF_INTERNAL_TARGET
```

Node **20** or newer. Formats: `pretty` (default on a TTY), `markdown`, `table`, `json` (default
when piped), `ndjson`, and `sarif`.

### ⚙️ GitHub Actions — Code Scanning in one job

```yaml
- name: Scan n8n workflows
  run: npx sfscanner --schema v2 scan ./workflows --profile strict --format sarif --output results.sarif --fail-on HIGH
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

Findings land in the repository's Security → Code scanning tab with the rule's `security-severity`,
`precision`, `help.markdown` and, for taint findings, a typed code-flow you can step through. A
suppressed finding is uploaded as a dismissed alert rather than disappearing, so a baseline change
is auditable.

### 🤖 Offline MCP server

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

`<npm-root>` is `npm root -g`. The server exposes `n8n_scan` over stdio so an agent can audit a
local workflow before importing or editing it — and it refuses stdin, so a workflow cannot be
smuggled in over the transport.

---

## 🧭 Profiles

| Profile | Status | Behaviour |
| --- | --- | --- |
| `standard@3.0.0` | **default** | All 24 rules: structural policies, cross-node taint, graph reachability, expression, JavaScript, Python, AI-agent and MCP analysis. |
| `strict@3.0.0` | admitted, alias `ci` | The same 24 rules under a stricter view: `SSRF_INTERNAL_TARGET` reports **CRITICAL**, `WEBHOOK_EXPOSURE` **HIGH**, `UNKNOWN_NODE_PACKAGE` **MEDIUM**, and recovered-parse (`POTENTIAL`) findings are scored instead of only reported. Built for release gates. |
| `beta-default@2.0.0` | admitted | The v2 structural baseline, kept for parity and comparison. |
| `beta-hardened@2.0.0` | admitted, report-only | The v2 advisory set: findings are visible and filterable but are **not admitted** into the risk score. |

Two properties make the profiles safe to mix:

- **Finding identity is profile-independent.** `findingId` hashes the rule, evidence class,
  conclusion, applicability, subject and evidence references — never severity or effect. A baseline
  taken under `standard` stays valid under `strict`.
- **The version gate is real.** The three v0.4.0 rules are owned only by `3.0.0` capabilities, so
  both `beta-*@2.0.0` profiles emit nothing for them and keep their exact manifest digests.

`npx sfscanner profiles --format table` reads all of this from the binary you are running.

---

## 🔎 The 24 deterministic rules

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

### Secrets & access control

| Rule | Severity | Confidence | CWE |
| --- | --- | --- | --- |
| `RAW_AUTH_HEADER` | HIGH | MEDIUM | CWE-798, CWE-522 |
| `RAW_SECRET_INDICATOR` | HIGH | MEDIUM | CWE-798 |
| `EXPRESSION_ENV_EXPOSURE` | HIGH | HIGH | CWE-200 |
| `WEBHOOK_EXPOSURE` | MEDIUM | MEDIUM | CWE-306 |
| `TAINTED_SQL_QUERY` | HIGH | MEDIUM | CWE-89 |
| `TAINTED_FILE_PATH` | HIGH | MEDIUM | CWE-22 |

### Supply chain & hygiene

| Rule | Severity | Confidence | CWE |
| --- | --- | --- | --- |
| `UNKNOWN_NODE_PACKAGE` | LOW (MEDIUM under `strict`) | MEDIUM | CWE-1357 |

The machine-generated authority — including the exact capability owner and profile membership of
every rule — is [`docs/scanner/generated/rules.md`](docs/scanner/generated/rules.md). Reviewed
rationale, including the mappings this project deliberately narrowed or rejected, lives in
[`docs/scanner/policy-inventory.md`](docs/scanner/policy-inventory.md).

**What `SSRF_INTERNAL_TARGET` actually classifies.** A statically configured destination that
resolves to a cloud metadata endpoint, loopback, or a private range — after decoding the encodings
that defeat naive filters: IPv4-mapped IPv6, decimal, hex, and dotted-octal. It never resolves DNS
and never opens a socket. An `approvedDomains` entry turns an intentional internal integration into
an explicit approval instead of a silent gap.

**What `MCP_SECURITY_RISK` actually classifies.** An `mcpTrigger` with no authentication, a
cleartext or unauthenticated remote MCP endpoint, or a tool description carrying instruction-
injection markers. Descriptions are data: at most 64 of them, 4 KiB each, matched as plain
substrings. Nothing is evaluated.

---

## 🌐 Explore the hub

Nothing to install. [jitwark.github.io/n8n-Secureflow](https://jitwark.github.io/n8n-Secureflow/):

- **🔎 Community library (`/library/`)** — **11,245 searchable** entries out of **11,464** catalogued
  (**11,069** from official sources), with direct-first search and filters for integration, trigger
  type, complexity and live `standard@3.0.0` grade.
- **🗺️ Auto-loaded canvas (`/w/view/?id=...`)** — open a workflow and inspect its node/edge graph
  immediately: zoom, pan, fit, jump to the trigger, toggle sticky notes, click a node for its
  connections. Nothing is imported into n8n.
- **📝 Plain-English pages** — what the automation does, its integrations, complexity, live
  findings with **Why** and **Fix**, and a verified permalink to the upstream source.
- **🛡️ Zero-upload scanner (`/scanner/`)** — paste or drag your workflow; the engine runs in a
  browser Web Worker and the file never leaves the device.
- **📊 Corpus analytics (`/analytics/`)** — trigger mix, top integrations, size distribution and
  live risk grades across the catalogue.

The catalogue is **link-only**: `0 redistributable` workflow bodies are hosted. Every entry keeps
acquired, never inferred, provenance ([`docs/LICENSING.md`](docs/LICENSING.md)).

---

## 📊 Measured corpus benchmark

`standard@3.0.0` over the local deduplicated master corpus of **18,320** templates holding
**298,708** nodes (16.31 on average):

| Measured | Value |
| --- | ---: |
| `COMPLETE` analysis | 15,220 (83.08%) |
| `DEGRADED` analysis | 1,285 (7.01%) |
| `INDETERMINATE` analysis | 1,798 (9.81%) |
| Degraded *solely* for an unmodeled node | **0** (down from 15,477) |
| Findings raised | 63,064 across 14,037 templates |
| Templates with a critical or high finding | 7,210 |

Highest-frequency rules by triggering template: `N8N_CODE_NODE` 7,513 · `WEBHOOK_EXPOSURE` 4,771 ·
`UNAUTHENTICATED_TRIGGER_TO_SINK` 3,319 · `TAINTED_AI_PROMPT` 2,655 · `EXPRESSION_ENV_EXPOSURE`
2,202 · `TAINTED_REQUEST_URL` 2,174.

Scoring is monotonic: a `CRITICAL` finding guarantees a `CRITICAL` grade, and adding a severe
finding can never lower a score.

---

## 🧭 Honest scope

`sfscanner` is deliberately **offline and static**. Three boundaries follow from that, and they are
promises, not caveats:

- **Advisory triage, not runtime proof.** It never executes a workflow and cannot see your live
  instance's credential scopes, VPN, reverse proxy or runtime RBAC.
- **Namespace checks are offline.** `UNKNOWN_NODE_PACKAGE` flags a non-official namespace; it does
  not query a live reputation feed.
- **Read-only.** No workflow is rewritten, no telemetry is emitted, and no external rule pack is
  loaded. `--rules`, `--catalogue` and `--limits` accept only the embedded authority,
  and `--allow-unsigned-development-rules` is refused.

Redaction is pattern-based and is **not** a guarantee that every secret or personal datum is found.
Details: [`docs/scanner/limitations.md`](docs/scanner/limitations.md) and
[`docs/scanner/threat-model.md`](docs/scanner/threat-model.md).

---

## 🗂️ Repository layout

```text
app/         Next.js static hub: browser scanner, search worker, auto-loaded canvas, catalogue pages
packages/    scanner-core (pure engine) and scanner-cli (sfscanner + sfscanner-mcp)
contracts/   versioned result, evidence, limits and diagnostic contracts
pipeline/    acquire -> rights -> scan -> derive -> export
data/        packaged catalogue: stats, analytics, shards, index, manifest
scripts/     build pipeline, quality gates, generators, packed-CLI verification
docs/        architecture, scanner reference, policies, decisions
openspec/    change packages (proposal, design, spec, tasks) that gate every release
```

Every claim in this repository is bound to a gate, not to a paragraph:

```text
npm run check:specs                  OpenSpec packages
npm run check:docs                   prose figures against committed data
npm run check:scanner-authority      one analysis authority
npm run check:scanner-goldens        byte-identical release fixtures
npm run check:scanner-v2-parity      core / browser / pipeline / package agreement
npm run check:regex-safety           no catastrophic backtracking
npm run check:file-size:all          source line ceiling
node scripts/check-export-budget.mjs static export inside its byte and file ceiling
node scripts/verify-packed-cli.mjs   packed npm tarball and offline isolation
```

`npm run gates` runs the full sequence in CI order.

---

## ⚖️ Licence

MIT for the code and scanner tooling. The catalogue dataset carries separate Personal /
Non-Commercial terms and never redistributes workflow bodies — see
[`docs/LICENSING.md`](docs/LICENSING.md). Authors requesting a correction or removal can use the
[removal requests page](https://jitwark.github.io/n8n-Secureflow/takedown/) or
[`SECURITY.md`](SECURITY.md).
