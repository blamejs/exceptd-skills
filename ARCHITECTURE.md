# Architecture

## Overview

exceptd Security is a skills repository. Each skill is a `.md` file with YAML frontmatter that instructs an AI assistant how to perform a specific security analysis task with current threat intelligence.

The repository has three layers:

```text
skills/          Instruction layer — tells the AI what to analyze, how to score, what to output
data/            Intelligence layer — CVE metadata, ATLAS TTPs, framework gap mappings
lib/             Logic layer — scoring algorithms, TTP mapper, framework gap analyzer
```

---

## Skill File Anatomy

```text
skills/
└── <skill-name>/
    └── skill.md          Single file per skill. Frontmatter + body.
```

### Frontmatter

```yaml
---
name: skill-name
version: "1.0.0"
description: One-line description used for skill matching and the manifest index
triggers:
  - exact phrase
  - partial phrase pattern
data_deps:
  - cve-catalog.json          # files in data/ this skill reads
  - atlas-ttps.json
atlas_refs:
  - AML.T0043                 # MITRE ATLAS v2026.11 TTP IDs
  - AML.T0054
attack_refs:
  - T1068                     # MITRE ATT&CK TTP IDs
framework_gaps:
  - NIST-800-53-SI-2          # control IDs documented as insufficient in this skill
  - ISO-27001-2022-A.8.8      # must resolve against data/framework-control-gaps.json
last_threat_review: "2026-05-01"
---
```

### Required Body Sections

Every skill body must have these seven sections in order (canonical list in AGENTS.md §Skill File Format):

1. **Threat Context** — What's actually happening in mid-2026 relevant to this domain. Specific CVEs, observed campaigns, statistics. Not theoretical.
2. **Framework Lag Declaration** — Per-framework table: control ID, what it was designed for, why it fails against current TTPs.
3. **TTP Mapping** — Table: ATLAS/ATT&CK ID, technique name, gap flag (covered/partial/missing), exploitation example.
4. **Exploit Availability Matrix** — Per-CVE: CVSS, RWEP, KEV, PoC, AI-accelerated, patch status, live-patch, reboot required.
5. **Analysis Procedure** — Numbered steps for the AI to follow when performing this analysis. Each procedure threads defense in depth, least privilege, and zero trust.
6. **Output Format** — Exact structure (tables, sections, score formats) the skill should produce.
7. **Compliance Theater Check** — Specific question or test that distinguishes paper compliance from actual security.

Optional 8th section (required for skills shipped on or after 2026-05-11; pre-existing skills exempt until their next minor version bump):

8. **Defensive Countermeasure Mapping** — Maps offensive findings to MITRE D3FEND IDs from `data/d3fend-catalog.json`, with defense-in-depth layer position, least-privilege scope, zero-trust posture, and AI-pipeline applicability per Hard Rule #9.

---

## Data Layer

### `data/cve-catalog.json`

Schema per entry:

```json
{
  "CVE-YYYY-NNNNN": {
    "name": "Common name if applicable",
    "type": "LPE | RCE | information-disclosure | supply-chain | ...",
    "cvss_score": 7.8,
    "cvss_vector": "CVSS:3.1/...",
    "cisa_kev": true,
    "cisa_kev_date": "YYYY-MM-DD",
    "poc_available": true,
    "poc_description": "Public PoC description — no direct exploit links",
    "ai_discovered": false,
    "ai_assisted_weaponization": false,
    "active_exploitation": "confirmed | suspected | theoretical | none | unknown",
    "affected": "Human-readable scope description",
    "affected_versions": ["kernel >= 4.14", "kernel < 6.8.10"],
    "vector": "Attack vector description",
    "complexity": "deterministic | race-condition | heap-spray | ...",
    "patch_available": true,
    "patch_required_reboot": true,
    "live_patch_available": true,
    "live_patch_tools": ["kpatch", "livepatch", "kGraft"],
    "framework_control_gaps": {
      "NIST-800-53-SI-2": "Why this control is insufficient for this CVE",
      "ISO-27001-2022-A.8.8": "Why this control is insufficient"
    },
    "atlas_refs": ["AML.T0043"],
    "attack_refs": ["T1068"],
    "rwep_score": 85,
    "rwep_factors": {
      "cisa_kev": 25,
      "poc_available": 20,
      "ai_factor": 0,
      "active_exploitation": 20,
      "blast_radius": 20,
      "patch_available": 0,
      "live_patch_available": 0,
      "reboot_required": 0
    },
    "last_updated": "YYYY-MM-DD"
  }
}
```

Two invariants the schema cannot express and the validator enforces:
`rwep_factors` must sum to `rwep_score`, and every key must match the weight
names in `lib/scoring.js` — `ai_factor` and `live_patch_available`, not
`ai_assisted` and `live_patch`. The weights are `cisa_kev` 25, `poc_available`
20, `ai_factor` 15, `active_exploitation` 20, `blast_radius` 0–30,
`patch_available` −15, `live_patch_available` −10, `reboot_required` +5.

### `data/atlas-ttps.json`

Schema per entry:

```json
{
  "AML.T0043": {
    "name": "Craft Adversarial Data",
    "tactic": "ML Attack Staging",
    "atlas_version": "2026.11",
    "description": "...",
    "framework_coverage": {
      "NIST-800-53": {"covered": false, "nearest_control": null, "gap_description": "..."},
      "ISO-27001-2022": {"covered": false, "nearest_control": null, "gap_description": "..."},
      "NIS2": {"covered": false, "gap_description": "..."}
    },
    "exploitation_examples": ["CVE-2025-53773"],
    "detection_methods": ["..."],
    "last_updated": "2026-01-01"
  }
}
```

### `data/framework-control-gaps.json`

Schema per entry:

```json
{
  "NIST-800-53-SI-2": {
    "framework": "NIST 800-53 Rev 5",
    "control_id": "SI-2",
    "control_name": "Flaw Remediation",
    "designed_for": "Network-centric environments with predictable patch cycles (2013 original, 2020 rev5)",
    "misses": [
      "Deterministic LPEs with no race condition — 'timely' is undefined when exploit takes seconds",
      "AI-assisted exploit development compressing weaponization timelines",
      "Live kernel patching as a required compensating control for critical systems"
    ],
    "real_requirement": "...",
    "status": "open",
    "opened_date": "2026-03-15",
    "evidence_cves": ["CVE-2026-31431"]
  }
}
```

### `data/global-frameworks.json`

Maps jurisdiction to framework to current coverage and lag assessment. Currently covers 35 jurisdictions including EU member states, UK, AU, SG, IN, JP, CA, and major sectoral regulators (DORA, NIS2, EU AI Act, EU CRA at the EU layer; APRA CPS 234, MAS TRM, CERT-In, SEBI, OSFI B-10 at the national layer). See the schema in `data/global-frameworks.json`.

### `data/zeroday-lessons.json`

The zero-day learning loop output. Each entry maps: CVE → attack vector → what control should have caught it → which framework covers that control → whether the control is adequate → what new control requirement the zero-day implies.

### `data/exploit-availability.json`

Tracks PoC status, weaponization stage, and AI-assist factor per CVE. Updated when PoC availability changes.

### `data/cwe-catalog.json`

241 CWE entries pinned to **CWE v5.0**. Covers the Top 25 Most Dangerous Software Weaknesses (2024 and 2025 releases) plus AI- and supply-chain-relevant weakness classes (prompt-injection-as-trust-boundary failure, training data integrity, dependency confusion, untrusted artifact ingestion). Each entry records root-cause description, common consequences, mitigation patterns, and the CVEs in `cve-catalog.json` that instantiate the weakness. Skills cite CWE IDs in `cwe_refs` to anchor a finding to a stable weakness taxonomy rather than to a single CVE.

`name` is the official name in the pinned release, and `synonyms` holds common names such as "SQL Injection".

`_meta.cwe_version` pins the version; on a CWE release, audit IDs for renames or deprecations, bump `last_threat_review` on affected skills, and update `_meta`. `scripts/check-cwe-catalog-currency.js` compares ids, names, abstractions, Top 25 ranks and view memberships with the pinned release. It reads accepted differences, such as a deprecated id or a grouping that the catalog keeps, from `tests/.cwe-divergence-baseline.json`.

### `data/d3fend-catalog.json`

466 MITRE D3FEND defensive technique entries pinned to **D3FEND v1.6.0**. Each entry records the defensive technique ID (for example, `D3-EAL` Executable Allowlisting), the tactic / artifact it defends, the offensive ATLAS / ATT&CK TTPs it counters, defense-in-depth layer position, least-privilege scope assumptions, zero-trust posture compatibility, and AI-pipeline applicability per Hard Rule #9. Skills cite D3FEND IDs in `d3fend_refs` to map offensive findings to a defensive countermeasure rather than to abstract control language. The `defensive-countermeasure-mapping` skill is the canonical consumer; any skill shipped on or after 2026-05-11 includes a Defensive Countermeasure Mapping section referencing this catalog.

`_meta.d3fend_version` pins the version; D3FEND ontology additions are tracked in skill `forward_watch` fields.

### `data/rfc-references.json`

8889 IETF RFC / Internet-Draft references — the full RFC index, including obsoleted and Historic entries so that a superseded RFC still resolves offline. Coverage spans the security-relevant standards skills depend on — authentication and authorization (OAuth 2.0 Security BCP RFC 9700, JWT BCP, FIDO/WebAuthn-related drafts), cryptography (TLS 1.3 RFC 8446, hybrid PQC drafts), disclosure (security.txt RFC 9116) — alongside the rest of the published RFC series. Each entry tracks: title, status (Internet Standard / Proposed Standard / Best Current Practice / Internet-Draft / Historic), errata count, replaces / replaced-by chains, IESG / IRTF stream, and a `last_verified` date. Skills cite RFC IDs in `rfc_refs`. Per Hard Rule #12, RFC references are version-pinned: when an RFC is obsoleted or a draft is published as an RFC, the catalog entry's `replaced_by` field is updated, `last_verified` is refreshed, and affected skills bump `last_threat_review`. Frameworks lag RFCs; RFCs lag attacker innovation — this catalog makes that middle layer auditable.

### `data/dlp-controls.json`

22 DLP control entries indexed along five axes: **channel** (where data flows — LLM prompt, RAG retrieval, MCP tool response, email, SaaS API, endpoint), **classifier** (how sensitive data is identified — regex, ML, embedding similarity, watermark), **surface** (where enforcement runs — endpoint, network proxy, API gateway, model gateway), **enforcement** mode (block, redact, warn, log-only), and **evidence** type (the audit artifact each control produces). The `dlp-gap-analysis` skill is the canonical consumer; other DLP-relevant skills cite control IDs in `dlp_refs`. Entries explicitly flag classical DLP controls that are architecturally inadequate for LLM/RAG channels (DR-1 framework-as-truth drift, AGENTS.md §Recurring Drift Rules, applied to DLP).

---

## Logic Layer

### `lib/scoring.js`

RWEP (Real-World Exploit Priority) scoring engine.

- `score(cveId)` — Return RWEP score for a CVE in the catalog
- `scoreCustom(factors)` — Score a custom factor set (for CVEs not yet in catalog)
- `validate()` — Schema validation: check all skill data_deps resolve, all CVE entries are complete, all ATLAS refs are valid v2026.11 IDs
- `compare(cveId)` — Return CVSS vs. RWEP comparison with explanation of the delta

RWEP factor weights. The key names here are the ones a catalog entry's
`rwep_factors` must use, and the factors must sum to `rwep_score`:

```text
cisa_kev              +25  binary
poc_available         +20  binary
ai_factor             +15  binary — ai_discovered OR ai_assisted_weaponization
active_exploitation   +20  graded — confirmed 20, suspected 10, unknown 5, none 0
blast_radius          0-30 scaled
patch_available       -15  binary
live_patch_available  -10  binary
reboot_required        +5  binary — the patch exists but needs a reboot
```

### `lib/ttp-mapper.js`

Maps compliance framework control IDs to ATLAS/ATT&CK TTPs and produces gap analysis.

- `map(controlId)` — Return TTPs relevant to a control ID and gap status
- `gapsFor(attackPattern)` — Return framework controls that fail to cover an attack pattern
- `coverage(frameworkId, ttpId)` — Return coverage status for a specific framework/TTP pair

### `lib/framework-gap.js`

Framework lag scoring and gap report generation.

- `lagScore(frameworkId, controlGaps, globalFrameworks)` returns `{ score, label, breakdown }` for a framework against the current threat landscape, where `score` runs from 0 to 100.
- `gapReport(frameworkIds, threatScenario, controlGaps, cveCatalog, opts)` builds the gap report for one or more frameworks against a CVE id or a free-text scenario (for example "kernel LPE"). For a catalog CVE, `cve_analysis` lists the entry's per-control statements with the zero-day lesson's covered and adequate verdicts; `opts.lessons` also supplies `new_control_requirements`.
- `theaterCheck(controlGaps, cveCatalog)` runs the compliance-theater patterns against the control inventory.
- `compareFrameworks(controlGaps, globalFrameworks)` ranks frameworks by lag score.

### `lib/mcp-server.js`

The Model Context Protocol server behind `exceptd mcp`. It has no dependencies, reads the installed package and the plugins that the operator turned on, and offers a fixed list of read-only tools.

- `serve()` connects a session to stdin and stdout, and redirects every other write to stdout to stderr.
- `createSession({ send, schedule, ready, onAnswered })` implements the protocol. It answers MCP 2026-07-28 requests from the version in their `_meta`, and 2025-11-25 and 2025-06-18 requests after `initialize`.
- `createLineReader({ onLine, onOversize, max, ready })` splits the input into lines with a size limit. `serve()` stops reading stdin while 64 requests are waiting.
- `toolDefinitions()` returns the `tools/list` entries.

`run_playbook` calls `run()` in `lib/playbook-runner.js` with `readOnly: true`, which reads lock files without creating or removing them and starts no command lookup. A run stops when another live process holds the lock of the playbook or of one in its mutex set.

Each tool call runs inside `trackLoads()` in `lib/cross-ref-api.js`, which reports the catalogs and indexes the call loads that are missing, unreadable or empty. A file that holds only `_meta` is empty. The call then fails. Other tools are not affected, and a repaired file is read again on the next call.

### `lib/plugins.js`

Loads operator plugins. `splitPluginId()` in `lib/id-validation.js` recognizes an id of the form `<plugin id>--<name>`, and `loadPlaybook()` in `lib/playbook-runner.js` passes such an id to this module. `listPlaybooks()` returns built-in ids only.

- `record()` reads `plugins.json` from `EXCEPTD_HOME` or `~/.exceptd`, and refuses it when it is inside a scanned directory or, on POSIX, when another user can write it. On Windows it refuses a record behind a link to a network path without following the link.
- `load(pluginId)` reads every file of the plugin once, compares the SHA-256 hashes with the record, validates the content and keeps the result until `reset()`. `run()` in `lib/playbook-runner.js` calls `reset()` when it starts a plugin playbook, and all phases of that run use the same files.
- `inspect(dir)` validates a directory that is not turned on, for `plugin check` and `plugin enable`.
- `identity(id)` returns the plugin id, version and digest that each result carries.

This module does not write the record and does not run plugin code. `lib/plugin-cli.js` implements the `exceptd plugin` commands and writes the record. `lib/plugin-collector.js` runs an allowed collector in a separate process, `lib/plugin-collector-host.js`, and checks what it returns. The manifest schema is `lib/schemas/plugin.schema.json`.

### `scripts/check-test-coverage.js`

Diff-coverage analyzer. Walks the staged/working-tree diff for the changed-surface shapes Hard Rule #15 enforces (CLI verbs, CLI flags, `module.exports` identifiers, new playbook indicator IDs, CVE `iocs` fields) and asserts that each change has a covering test reference somewhere under `tests/`. Skill bodies, docs, and workflow YAML are allowlisted. Runs as the 13th gate of `npm run predeploy` (and the `Diff coverage` job in `ci.yml`). Direct invocation: `npm run diff-coverage`.

### `scripts/check-sbom-currency.js`

Compares `sbom.cdx.json` against the live `manifest.json` skill count and `data/*.json` catalog counts. Fails the predeploy gate when the SBOM drifts from the shipped surface. Refresh with `npm run refresh-sbom`.

### `scripts/check-incident-citations.js`

Compares every CISA advisory, alert and analysis report id in the shipped text with the reviewed list in `tests/.incident-citations.json`, and every CVE id in a playbook, skill, hand-written data file, index builder or document with `data/cve-catalog.json` and that list. It does not check the CVE ids in `data/cve-catalog.json`, `data/zeroday-lessons.json` and `data/attack-techniques.json`, or in code other than `scripts/builders/` and `scripts/backfill-theater-test.js`. Fails the predeploy gate on an id that neither holds, on a malformed CISA id, and on a list entry that nothing cites. To add an id, open its page, confirm that the title fits the sentence, and record the id, the title and the date.

### `scripts/verify-shipped-tarball.js`

Packs the project with `npm pack`, extracts the tarball, and runs Ed25519 signature verification against the extracted bytes — the same path a downstream `npm install` exercises. Predeploy gate guaranteeing the shipped tarball verifies, independent of source-tree verification.

### `tests/_helpers/cli.js`

Shared test harness for spawning the CLI under tempdir-isolated state. Tests that exercise verb dispatch should consume this helper rather than spawning subprocesses ad hoc — the helper enforces the "no mutation outside the tempdir" contract that prevents CI-vs-local state divergence.

---

## manifest.json

Central skill registry. Each skill entry:

```json
{
  "name": "kernel-lpe-triage",
  "version": "1.0.0",
  "path": "skills/kernel-lpe-triage/skill.md",
  "description": "...",
  "triggers": ["..."],
  "data_deps": ["cve-catalog.json"],
  "last_threat_review": "2026-05-01"
}
```

---

## Skill Composition

Skills can be composed. `framework-gap-analysis` calls out to `threat-model-currency` context; `compliance-theater` uses `exploit-scoring` output; `zeroday-gap-learn` feeds back into `framework-gap-analysis` data.

Composition is explicit: skills declare which other skills they depend on in their frontmatter `skill_deps` field. Circular dependencies are not permitted.

```text
zeroday-gap-learn  →  framework-control-gaps.json (writes)
framework-gap-analysis  →  framework-control-gaps.json (reads)
compliance-theater  →  exploit-scoring (depends on RWEP)
threat-model-currency  →  atlas-ttps.json, cve-catalog.json (reads)
global-grc  →  global-frameworks.json, framework-control-gaps.json (reads)
```
