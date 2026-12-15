<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/blamejs/exceptd-skills/main/public/img/logo/exceptd-logo-dark.svg">
  <img src="https://raw.githubusercontent.com/blamejs/exceptd-skills/main/public/img/logo/exceptd-logo-primary.svg" alt="exceptd" width="220" />
</picture>

# exceptd Security

**AI security skills grounded in mid-2026 threat reality, not framework documentation from 2020.**

[![release](https://img.shields.io/github/v/release/blamejs/exceptd-skills?include_prereleases&sort=semver&label=release)](https://github.com/blamejs/exceptd-skills/releases)
[![npm](https://img.shields.io/npm/v/@blamejs/exceptd-skills.svg?label=npm)](https://www.npmjs.com/package/@blamejs/exceptd-skills)
[![CI](https://img.shields.io/github/actions/workflow/status/blamejs/exceptd-skills/ci.yml?branch=main&label=CI)](https://github.com/blamejs/exceptd-skills/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/blamejs/exceptd-skills/badge)](https://scorecard.dev/viewer/?uri=github.com/blamejs/exceptd-skills)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Skills](https://img.shields.io/badge/skills-51-d946ef)](#skill-inventory)
[![ATLAS](https://img.shields.io/badge/MITRE%20ATLAS-v2026.11-d946ef)](https://atlas.mitre.org)
[![ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v20.1-d946ef)](https://attack.mitre.org)
[![Ed25519-signed](https://img.shields.io/badge/skills-Ed25519--signed-2ea043)](AGENTS.md)
[![Jurisdictions](https://img.shields.io/badge/jurisdictions-35-blue)](data/global-frameworks.json)

</div>

---

**Core premise:** Every major security and compliance tool on the market is still operating on stale threat models. NIST 800-53, ISO 27001, SOC 2, and PCI-DSS were written for network-centric, on-prem or early-cloud environments. They have no controls for AI pipeline integrity, MCP/agent tool trust boundaries, LLM prompt injection as an access control failure, page-cache exploitation bypassing filesystem integrity checks, or ephemeral infrastructure where traditional asset inventory is architecturally impossible.

Every skill explicitly flags where a compliance framework's control is insufficient for current attack patterns. The framework is often the problem, not the org.

## What ships

Pre-1.0. Released on [GitHub](https://github.com/blamejs/exceptd-skills/releases)
and on npm as [`@blamejs/exceptd-skills`](https://www.npmjs.com/package/@blamejs/exceptd-skills),
with npm provenance attestation and an Ed25519 signature on every skill body.

51 skills across kernel LPE, MCP supply chain, AI-as-C2, prompt injection,
post-quantum crypto, SBOM integrity, identity incident response and 35 further
domains.

| | |
|---|---|
| **11 catalogs** | CVE, ATLAS, ATT&CK, CWE, D3FEND, DLP, RFC, framework gaps, global frameworks, zero-day lessons, exploit availability — across 35 jurisdictions |
| **1,323 CVEs** | Each with behavioral indicators, an ATT&CK technique mapping, and a defense-chain zero-day lesson |
| **33 playbooks** | Seven-phase investigations: `kernel`, `mcp`, `ai-api`, `sbom`, `containers`, `crypto`, `secrets` and the rest, through `webhook-callback-abuse`, `cicd-pipeline-compromise`, `identity-sso-compromise`, `llm-tool-use-exfil` and `post-quantum-migration`. `exceptd brief --all` is the live list |
| **A CLI** | `discover → brief → run → attest`, where each run executes the playbook's seven-phase contract |

A nightly job pulls KEV, NVD, EPSS, GHSA, OSV and IETF deltas alongside 15
advisory, vendor-research and tech-press feeds, and opens a pull request for
editorial review rather than merging. A companion watcher flags historical CVEs
re-broken without a new identifier being assigned.

---

## Skill Inventory

Seventeen of the fifty-one shipped skills are described below. Run `exceptd skill`
with no argument for the full list with one-line summaries, or `exceptd skill <name>`
for one skill's description, triggers and data dependencies; the body itself is
`skills/<name>/skill.md`. Skills named elsewhere in this file but absent here —
`pqc-first` and `security-maturity-tiers` among them — ship too; this section is a
selection, not the inventory.

### Triage & Dispatch

**[researcher](skills/researcher/skill.md)**
Front-door triage skill for raw threat intel. Takes a CVE ID, ATLAS TTP, vendor advisory, framework control ID, or incident narrative; cross-joins it across `data/cve-catalog.json`, `data/atlas-ttps.json`, `data/framework-control-gaps.json`, `data/zeroday-lessons.json`, `data/exploit-availability.json`, and `data/global-frameworks.json`; produces a one-page RWEP-anchored dispatch report; routes the operator to the right specialized skill(s). Start here when the input is "here's a thing, tell me what to do with it".

### Kernel & Privilege Escalation

**[kernel-lpe-triage](skills/kernel-lpe-triage/skill.md)**
Assess Linux kernel local privilege escalation exposure. Covers Copy Fail (CVE-2026-31431, CISA KEV, 732-byte deterministic root, all Linux since 2017), Dirty Frag (CVE-2026-43284/CVE-2026-43500, page-cache chain via ESP/IPsec and RxRPC). Outputs: exposure score, live-patch vs. reboot remediation path, compensating controls, framework gap declaration.

### AI-Specific Attack Surface

**[ai-attack-surface](skills/ai-attack-surface/skill.md)**
AI/ML attack surface assessment mapped to MITRE ATLAS v2026.11 with explicit gap flags. Covers prompt injection as enterprise RCE (CVE-2025-53773 CVSS 7.8, 85%+ bypass rate against SOTA defenses), RCE through prompt injection that registers a malicious MCP server (CVE-2026-30615, CVSS 8.0), RAG exfiltration, model poisoning, AI-assisted exploit development, credential theft.

**[mcp-agent-trust](skills/mcp-agent-trust/skill.md)**
Enumerate MCP (Model Context Protocol) trust boundary failures. Covers tool allowlisting gaps, unsigned server manifests, prompt injection via tool responses, supply chain compromise. CVE-2026-30615 (Windsurf, prompt injection to local RCE). Generates: tool allowlist policy, server signing requirements, bearer auth config, output sanitization requirements.

**[rag-pipeline-security](skills/rag-pipeline-security/skill.md)**
RAG-specific threat model with no current framework coverage. Embedding manipulation for data exfiltration, vector store poisoning, chunking attacks, retrieval filter bypass, indirect prompt injection via retrieved documents. ATLAS-mapped. Generates: retrieval audit controls, anomaly detection requirements, output monitoring policy.

**[ai-c2-detection](skills/ai-c2-detection/skill.md)**
Detect adversary use of AI APIs as covert command-and-control (SesameOp case study, ATLAS AML.T0096). Also covers malware that queries an LLM at run time: PROMPTFLUX, an experimental dropper that asks a model to rewrite its own source code, and PROMPTSTEAL, a data miner that asks a model for the Windows commands it runs. Outputs: behavioral baseline model, detection signatures, network monitoring rules, incident response playbook.

### Framework & Compliance

**[framework-gap-analysis](skills/framework-gap-analysis/skill.md)**
Feed a compliance framework control ID and a threat scenario — receive: what the control was designed for, why it is insufficient against current TTPs, which attacker technique exploits the gap, what a real control would require. Built-in gap mappings for NIST 800-53, ISO 27001:2022, SOC 2, PCI-DSS 4.0, NIS2, DORA, CIS v8.

**[compliance-theater](skills/compliance-theater/skill.md)**
Identify where an organization passes an audit but remains exposed. Seven documented compliance theater patterns with specific detection tests. Outputs: theater score per control domain, exposure summary, auditor-facing remediation language, evidence gap list.

**[global-grc](skills/global-grc/skill.md)**
Multi-jurisdiction GRC mapping. Covers EU (GDPR Art. 32, NIS2, DORA, EU AI Act, EU CRA), UK (Cyber Essentials Plus, NCSC CAF), Australia (ISM, ASD Essential 8, APRA CPS 234), Singapore (MAS TRM, CSA CCoP), Japan (METI, NISC), India (CERT-In, SEBI), Canada (OSFI B-10), and global (ISO 27001:2022, CSA CCM v4, CIS Controls v8). Identifies universal gaps that no jurisdiction's framework covers.

**[policy-exception-gen](skills/policy-exception-gen/skill.md)**
Generate defensible policy exceptions for architectural realities frameworks don't accommodate. Templates for: ephemeral/serverless infrastructure (no traditional asset inventory), AI pipelines (continuous opaque model updates), zero trust architecture (no network perimeter), live-system no-reboot patching. Each exception includes compensating controls, risk acceptance language, and auditor-ready justification.

### Risk Intelligence

**[exploit-scoring](skills/exploit-scoring/skill.md)**
Real-World Exploit Priority (RWEP) scoring beyond CVSS. Factors: CISA KEV status (0.25), public PoC (0.20), AI-assisted weaponization (0.15), active exploitation (0.20), patch availability (-0.15), live-patch availability (-0.10), blast radius (0.30). Pre-calculated RWEP scores for all CVEs in `data/cve-catalog.json`. Outputs RWEP alongside CVSS with plain-language priority guidance.

**[threat-model-currency](skills/threat-model-currency/skill.md)**
Score how current an organization's threat model is against 2026 threat reality. Checklist of 14 current threat classes against documented model coverage. Outputs: currency percentage, specific missing threat classes, recommended additions with ATLAS/ATT&CK references, prioritized update roadmap.

**[zeroday-gap-learn](skills/zeroday-gap-learn/skill.md)**
Run the zero-day learning loop: zero-day description → attack vector extraction → control gap identification → framework coverage assessment → new control requirement generation → exposure scoring. Encodes lessons from Copy Fail, Dirty Frag, CVE-2025-53773, CVE-2026-30615, SesameOp. Feeds back into framework-gap-analysis and threat-model-currency.

### Identity, OT, Disclosure & Threat Modeling

**[identity-assurance](skills/identity-assurance/skill.md)**
Identity assurance for mid-2026. NIST 800-63 AAL/IAL/FAL levels, FIDO2/WebAuthn passkey deployment, OIDC/SAML/SCIM federation, agent-as-principal identity for autonomous AI workloads, short-lived workload token issuance, OAuth 2.0 + RFC 9700 (OAuth 2.0 Security BCP) hardening. Outputs: assurance-level gap map, passkey rollout plan, agent identity policy, token-lifetime targets.

**[ot-ics-security](skills/ot-ics-security/skill.md)**
OT / ICS security for mid-2026. NIST 800-82r3, IEC 62443-3-3, NERC CIP, IT/OT convergence risks (flat networks, shared AD, jump-host weaknesses), AI-augmented HMI threats, and ATT&CK for ICS mappings. Outputs: zone/conduit gap map, safety-instrumented-system isolation review, OT-specific patching exception templates.

**[coordinated-vuln-disclosure](skills/coordinated-vuln-disclosure/skill.md)**
Coordinated Vulnerability Disclosure for mid-2026. ISO 29147 (disclosure) + ISO 30111 (handling), VDP and bug bounty design, CSAF 2.0 machine-readable advisories, security.txt (RFC 9116), EU CRA / NIS2 regulator-mandated disclosure timelines, AI-specific vulnerability classes (prompt injection, training data poisoning, model exfiltration). Outputs: VDP policy, advisory template, regulator notification calendar.

**[threat-modeling-methodology](skills/threat-modeling-methodology/skill.md)**
Methodology selection and execution across STRIDE, PASTA, LINDDUN (privacy), Cyber Kill Chain, Diamond Model, MITRE Unified Kill Chain, AI-system threat modeling, and agent-based threat modeling. Outputs: methodology choice with justification, scoped DFD or attack tree, threat-to-control crosswalk against ATLAS / ATT&CK / D3FEND.

---

## Install

Three audience paths. Pick the one that matches how you'll use this.

### 1. AI consumer (read-only — most users)

You want an AI assistant to load the skills + catalogs against a question of yours. Easiest path:

```bash
npx @blamejs/exceptd-skills path
```

That prints the absolute path of the installed package. Point your AI assistant at:

- `<path>/AGENTS.md` — canonical project rules + ground truth for every skill
- `<path>/data/_indexes/summary-cards.json` — 100-word abstract per skill (~95 KB)
- `<path>/data/_indexes/recipes.json` — curated multi-skill chains for common use cases

No clone, no signing keys, no Node 26 required for assistants that read directly from disk. If your assistant needs a local copy as a regular checkout, use `npx degit blamejs/exceptd-skills my-skills` instead.

#### Connect over MCP

`exceptd mcp` serves the playbooks, catalogs and skills as tools to any assistant that supports the Model Context Protocol. Install the package globally, then add the server to your client.

```bash
npm install -g @blamejs/exceptd-skills
```

Claude Code:

```bash
claude mcp add exceptd -- exceptd mcp
```

Clients that read a JSON file with an `mcpServers` object:

```json
{
  "mcpServers": {
    "exceptd": {
      "command": "exceptd",
      "args": ["mcp"]
    }
  }
}
```

On Windows, a client that cannot start `exceptd` directly needs `node` and the full path to the script. `exceptd path` prints the package directory. Replace each backslash in it with a forward slash, because JSON does not accept a single backslash. For example:

```json
{
  "mcpServers": {
    "exceptd": {
      "command": "node",
      "args": ["C:/Users/you/AppData/Roaming/npm/node_modules/@blamejs/exceptd-skills/bin/exceptd.js", "mcp"]
    }
  }
}
```

| Tool | Returns |
|---|---|
| `list_playbooks` | The investigation playbooks, with scope, domain and directives. |
| `brief_playbook` | Jurisdiction obligations, threat context, skills to load first, artifacts to collect, and indicators with their false-positive checks and benign patterns. |
| `run_playbook` | The verdict, RWEP beside CVSS, matched CVEs, framework gaps, remediation and draft notifications for the indicator results the assistant submits. |
| `lookup_cve` | CVSS, RWEP, KEV status, public exploit, AI discovery, exploitation, patch and live-patch status for one CVE. |
| `search_cves` | Catalog CVEs by text, CWE, technique, KEV status or minimum RWEP. |
| `lookup_reference` | A CWE, ATT&CK or ATLAS id with its related CVEs and skills. ATT&CK and ATLAS techniques also list D3FEND countermeasures. |
| `framework_gap` | The compliance controls that fall short for a CVE or threat, with a theater test for each control that has one. |
| `lookup_rfc` | RFC title and status, and whether a claimed title matches. |
| `list_skills`, `read_skill` | The analysis skills. The signature of a built-in skill is checked before its text is returned. |

The server reads the installed package and the [plugins](#plugins) that you turned on. It does not write files, start processes or use the network, and it has no tool that refreshes the catalogs. Run `exceptd refresh` yourself to update them.

The server has no tool that turns a plugin on, and it does not run plugin collectors. Plugin playbooks and skills are listed in `plugin_playbooks` and `plugin_skills`, apart from the built-in ones. Every result for one of them names the plugin and says that exceptd did not sign it.

`run_playbook` differs from `exceptd run` in these ways:

- It does not save anything. With `include_evidence_package` set to true, it returns the complete evidence package of that run in `evidence_package`, and you can review it and save it. A result holds at most 48,000 characters. Other fields are left out when the package needs the room, and `omitted` and `fields_left_out` list them. When the package itself does not fit, `evidence_package` is null and `evidence_package_note` gives its size. To get that package from `exceptd run`, merge the entries of `changes_for_exceptd_run` into the evidence first.
- Every call is a new run with its own session id, timestamps and deadlines, and so is an `exceptd run` with the same evidence. Review the output of the run you save. To keep the notification deadlines of an earlier run for the same incident, add the fields of its `clock_signals` to `signals` in the new run.
- It does not detect preconditions. The assistant submits each one in `precondition_checks`.
- It counts an indicator that was not submitted as inconclusive, so the verdict is `not_detected` only when every indicator is submitted as a miss and every artifact of the playbook is captured. An optional artifact that is one of exceptd's own catalogs is not needed.
- It counts a miss as inconclusive until `artifacts` reports every required artifact of the playbook with `captured` set to true.
- It also counts a miss as inconclusive when any artifact that the indicator names was not captured. `uncaptured_artifacts_by_indicator` lists them.
- It counts the miss of an indicator that names no artifact as inconclusive until every artifact of the playbook is captured. `misses_that_name_no_artifact` lists those indicators and the artifacts that were not captured.
- When every indicator names an artifact, an artifact that none of them names applies to every miss. `uncaptured_artifacts_for_every_miss` lists the ones that were not captured.
- It counts a hit as inconclusive until the assistant confirms, in `<indicator-id>__fp_profile`, that it did each test in the indicator's false-positive profile. `hits_counted_as_inconclusive` lists the missing tests by position. A hit also needs `<indicator-id>__fp_checks` when the indicator lists `false_positive_checks_required`.
- It treats an artifact left out of `artifacts` as not captured.
- For a plugin playbook it needs `plugin_digest`, the digest from the `brief_playbook` result. It refuses the evidence when the plugin changed after that briefing.
- It takes `operator_acknowledged` in place of `--ack`. The assistant sets it to true only after you acknowledge the jurisdiction obligations. The notification clocks that start on a completed phase or a confirmed detection then start at the time of the call.
- It rejects a `clock_started_at_<event>` time when the date does not exist or the playbook has no such event.
- It stops when an `exceptd run` of the same or a conflicting playbook is active in another process. It does not create a lock file, so a later `exceptd run` does not wait for it.

The server supports MCP versions 2026-07-28, 2025-11-25 and 2025-06-18.

### 2. Operator (run commands locally)

You want to refresh CVE/RFC data, run currency checks, or generate reports. Install + invoke via `npx` (no global install needed):

```bash
npx @blamejs/exceptd-skills doctor                                # health check
npx @blamejs/exceptd-skills refresh --apply --swarm               # pull KEV/NVD/EPSS/RFC/GHSA + apply
npx @blamejs/exceptd-skills refresh --advisory CVE-2026-45321     # seed one CVE draft from GHSA
npx @blamejs/exceptd-skills refresh --advisory MAL-2026-3083      # seed via OSV (MAL-/SNYK-/RUSTSEC-/USN-/PYSEC-/GO-/MGASA-/UVI-)
npx @blamejs/exceptd-skills refresh --curate CVE-2026-45321       # surface editorial questions for a draft
npx @blamejs/exceptd-skills refresh --network                     # swap data/ from latest signed npm tarball
```

For frequent use, install globally to skip the `npx` resolution every time:

```bash
npm install -g @blamejs/exceptd-skills
exceptd help
```

First run — verify the signing chain and pin the public-key fingerprint for out-of-band checks:

```bash
exceptd doctor --signatures            # verify Ed25519 chains (51/51 expected)
cat $(exceptd path)/keys/EXPECTED_FINGERPRINT   # pin fingerprint for OOB verify
```

Verify on npm: `npm view @blamejs/exceptd-skills@<version> dist.signatures` shows the SLSA v1 provenance attestation.

Air-gapped operation: run `exceptd refresh --prefetch` on a connected host, copy the resulting `.cache/upstream/` to the airgap, run `exceptd refresh --from-cache <path> --apply` over there. The vendored upstream snapshots replace every network call.

Optional env vars for higher rate budgets:

| Variable | Purpose |
|---|---|
| `NVD_API_KEY` | Lifts NVD 2.0 from 5 → 50 requests per 30s window. Free key at <https://nvd.nist.gov/developers/request-an-api-key>. |
| `GITHUB_TOKEN` | Lifts GitHub Releases + GHSA from 60 → 5000 requests per hour. |
| `EXCEPTD_GHSA_FIXTURE` | Path to a JSON fixture matching the api.github.com/advisories shape. For offline tests + air-gap workflows. |
| `EXCEPTD_OSV_FIXTURE` | Path to a JSON fixture matching the OSV schema (https://ossf.github.io/osv-schema/). For offline tests + air-gap workflows against the OSV source (added v0.12.10). |
| `EXCEPTD_REGISTRY_FIXTURE` | Path to a JSON fixture matching the npm registry response. Used by `doctor --registry-check` + `run --upstream-check` + `refresh --network` for offline testing. |

### 3. Maintainer (extend / sign / publish)

You're adding a skill, updating a catalog, or cutting a release. Clone + bootstrap the full toolchain:

```bash
git clone https://github.com/blamejs/exceptd-skills
cd exceptd-skills
npm run bootstrap          # auto-detects: verify-only / re-sign / first-init
npm run predeploy          # full predeploy gate sequence locally
```

`bootstrap` auto-detects the right mode based on which keys exist on disk:

- **Verify-only** (default on a fresh clone): `keys/public.pem` ships in the repo, no `.keys/private.pem` locally. Checks that every skill verifies against the shipped signature, exits.
- **Re-sign**: `.keys/private.pem` exists locally. Re-signs every skill against current content, verifies.
- **First-init**: no `keys/public.pem` shipped or `--init` passed. Generates a new Ed25519 keypair, signs everything.

Direct invocations also available: `npm run verify`, `node lib/sign.js sign-all`.

## Keeping the catalog current

A CVE reaches the catalog through one of three paths, at different speeds.

**The nightly job** pulls KEV, NVD, EPSS, IETF, GHSA and OSV. They arrive at
different times: KEV takes days and NVD around ten, while GHSA fires within hours
of disclosure across npm, PyPI, Maven, Go and NuGet. OSV layers Snyk, RustSec,
Mageia, Ubuntu USN, the Go vulnerability database, PYSEC and UVI on top, plus the
OSSF Malicious Packages dataset — which is where a compromised package with no
CVE shows up at all. New IDs land as drafts flagged `_auto_imported`, which the
catalog validator reports as warnings rather than errors: the entry is available
immediately and the editorial work follows.

```bash
exceptd refresh --advisory CVE-2026-45321 --apply   # pull one ID now
exceptd refresh --curate CVE-2026-45321             # editorial questions for a draft
exceptd refresh --drift-only --apply                # reconcile what is already held
```

**Primary-source polling** runs ahead of all of them. `exceptd refresh
--check-advisories` reads 15 feeds — eight advisory and coordinated-disclosure
venues (Qualys TRU, Red Hat RHSA, Ubuntu USN, ZDI, kernel.org commits,
oss-security, JFrog SecOps, CISA), four vendor research blogs (Microsoft
Security, Sysdig, Trail of Bits, Embrace the Red), and three press and researcher
trackers. Between them they publish CVE IDs three to fourteen days ahead of NVD
enrichment. The command is report-only: it returns each newly-seen ID with its
sources and advisory URLs and changes nothing. `lib/cve-regression-watcher.js`
reads the same diffs for references to CVEs two or more years old, which is what
a silently re-broken historical flaw looks like before anyone assigns it a new
identifier.

**A nightly workflow** (`.github/workflows/refresh.yml`, 06:00 UTC) compares every
entry with CISA KEV, EPSS and NVD. It opens one pull request that updates fields
on existing entries, which merges once the required checks pass, and a second one
with new KEV entries as drafts, which waits for a curator. Entries whose NVD or
KEV values differ in a way that needs a decision are listed in an issue labeled
`needs-curation`. The changes reach npm with the next release.

**A daily agent** (`routine: exceptd-threat-intake`, 14:00 UTC) chains those
steps — poll, alert, refresh, enrich up to five new IDs, re-sign and rebuild if
the catalog moved — and commits to an `intake/<date>` branch. Managed at
<https://claude.ai/code/routines>.

Once a refresh lands, `exceptd watchlist --alerts` matches the catalog against
five operational patterns — `kernel_lpe_with_poc`, `supply_chain_family`,
`ai_discovered_kev`, `active_exploitation_unpatched`, `recent_poc_no_kev_yet` —
sorted critical-first, then by RWEP, so a refreshed catalog can be triaged
without reading every entry.

## Evidence collection

`exceptd collect <playbook>` walks the working directory, applies the playbook's
cataloged patterns, stats permissions, and emits submission JSON in the shape
`exceptd run --evidence -` accepts:

```bash
exceptd collect <playbook> | exceptd run <playbook> --evidence -
exceptd doctor --collectors            # which playbooks ship one, and which do not
```

`run` refuses the output of a `collect` that failed or that ran for another
playbook. When `collect` ran with `--air-gap`, the run of its output is offline too.

14 of the 33 playbooks ship a collector. The other 19 are deliberately without
one: they are judgement-shaped incident, governance and pure-analyze playbooks
where the evidence is an assessment rather than a file on disk.
`cicd-pipeline-compromise` additionally requires `--attest-ownership`, because
its `operator-owns-ci-fleet` precondition is what stops it being pointed at
someone else's CI.

Two scans sit outside the playbook contract:

- `exceptd watchlist --org-scan --org <login>` searches one GitHub org for
  repositories matching known threat-actor naming patterns. This is the
  detection for the supply-chain class that uses GitHub itself as the exfil
  channel. Set `GITHUB_TOKEN` for private repositories and rate-limit headroom.
- `exceptd doctor --ai-config` checks `~/.claude`, `~/.cursor`, `~/.codeium`,
  `~/.aider` and `~/.continue` for credential-bearing files — `settings.json`,
  `mcp.json`, `api_key*`, `*.token`, `*.credentials` — left readable beyond mode
  0600. Windows has no equivalent bit, so findings there are raised for manual
  ACL review. Opt-in; the bare `doctor` pass does not run it.

## Plugins

A plugin is a local directory with your own playbooks, skills and collectors. exceptd does not load a plugin until you turn it on.

```text
acme/
  exceptd-plugin.json
  playbooks/acme--bucket-exposure.json
  skills/acme--bucket-triage/skill.md
  collectors/acme--bucket-exposure.js
  collectors/lib/
```

A plugin needs the manifest and at least one playbook or skill. Collectors are optional, and each one needs a playbook with the same id. `collectors/lib/` holds `.js` and `.json` files that your collectors load with `require()`. The manifest is `exceptd-plugin.json`:

```json
{
  "schema_version": 1,
  "id": "acme",
  "version": "1.0.0",
  "description": "Storage bucket checks for the Acme platform."
}
```

The plugin id has 2 to 24 characters: lowercase letters, digits and single hyphens. Every playbook, skill and collector has an id of the form `<plugin id>--<name>`, and the file name and the id inside the file must match. No built-in id contains two hyphens in a row, so a plugin cannot replace a built-in playbook, skill or collector.

To start, copy a built-in playbook from `data/playbooks/` in the directory that `exceptd path` prints, and change its `_meta.id`. Plugin playbooks follow `lib/schemas/playbook.schema.json` and plugin skills follow the front matter rules of the built-in skills. An id that the catalogs do not have is a warning. A reference to a playbook or a skill that does not exist is an error. A plugin playbook cannot use the `matches` operator in a condition, and a condition can have at most 2000 characters. A quoted value can contain the word, for example `finding.state == 'no rule matches'`. A `trigger_condition` that exceptd cannot evaluate is a warning, because it is never true.

### Turn a plugin on

Keep the plugin outside of the project that you scan, for example in `~/exceptd-plugins`. A plugin inside the working directory does not load. Windows PowerShell 5.1 and `cmd.exe` do not expand `~`: write the full path there.

```bash
exceptd plugin check ~/exceptd-plugins/acme    # validate it and print its files and digest
exceptd plugin enable ~/exceptd-plugins/acme   # validate it, then turn it on
exceptd plugin list                            # each plugin, whether it loaded, and what it contains
exceptd plugin disable acme                    # turn it off; its files stay as they are

exceptd brief acme--bucket-exposure
exceptd run acme--bucket-exposure --evidence evidence.json
exceptd skill acme--bucket-triage
```

`plugin enable` records the directory and the SHA-256 of every file in it. When a file is added, changed or removed, the plugin stops loading, and commands that use it exit 1 and name the files. Review the change and run `exceptd plugin enable` again. Files that an editor, the operating system or a line-ending conversion changes count too. The directory cannot contain links, `.git` or `node_modules`.

The record is `plugins.json` in `EXCEPTD_HOME`, or in `~/.exceptd`. exceptd does not load a plugin, or a record, from inside the directory that it scans. That is the working directory, a `--cwd` value, and every Git work tree that contains either one. A record is also refused when `EXCEPTD_HOME` is next to the scanned directory or next to a directory that contains it. For example, exceptd refuses `EXCEPTD_HOME=/job/.exceptd` in `/job/src`.

Your home directory, and a directory that contains it, count only when they are a Git work tree. This is the home directory that the operating system has for your account. exceptd does not use `HOME` or `USERPROFILE` for this rule, so a job that sets `HOME` to its workspace cannot load a plugin or a record from the workspace.

exceptd cannot recognize every checkout that has no `.git`. In `/job/src` it accepts `EXCEPTD_HOME=/job/config/home`. It also accepts a record from source code that is unpacked directly into the home directory of the account. In a CI job, set `EXCEPTD_HOME` to a directory outside of the job workspace, or set `EXCEPTD_PLUGINS=off`.

`run --all`, `ci --all`, `--scope`, `ask` and auto-detection select built-in playbooks only. Name a plugin playbook to run it. Every result for a plugin playbook has a `plugin` field with the plugin id, version and digest, and `"signed_by_exceptd": false`.

`reattest` and `run --diff-from-latest` report `plugin_changed: true` and both digests when the prior run used other files of the plugin. `attest list`, `attest verify`, `attest diff` and `attest export` read the field from the stored attestation, and report `null` for a version or a digest that is missing or not well-formed.

Set `EXCEPTD_PLUGINS=off` to turn off every plugin for a command, for example in CI. Plugins stay on only when the variable is empty, `on`, `1`, `true` or `yes`.

### Allow the collectors of a plugin

A collector is a program. It runs with your user permissions, and exceptd does not sandbox it. It can read, change and send anything that you can. Turning a plugin on does not allow its collectors, so read their source before you allow them:

```bash
exceptd plugin allow-collectors acme                            # print what you are about to allow
exceptd plugin allow-collectors acme --digest sha256:<digest>   # allow it
exceptd collect acme--bucket-exposure | exceptd run acme--bucket-exposure --evidence -
```

The permission applies to the files with that digest. `exceptd plugin enable` removes it when the files changed. A plugin collector exports the same `playbook_id` and `collect({ cwd, env, args })` as a [built-in collector](lib/collectors/README.md), and can load Node.js built-in modules and the `.js` and `.json` files under `collectors/`.

[SECURITY.md](SECURITY.md#plugins) describes what the hashes and the checks do not protect against.

## CLI command reference

Every command works the same via `npx @blamejs/exceptd-skills`, a global install (`exceptd`), or a local `node bin/exceptd.js`.

### Canonical verbs

```
exceptd                               First-run welcome — two ways to start
                                      (discover / ask) plus common starting
                                      playbooks for code / Linux / service contexts.

exceptd discover                      Scan cwd → recommend playbooks based on
                                      detected files (.git, package.json,
                                      Dockerfile, requirements.txt, etc) + host
                                      platform. Replaces scan + dispatch.
  --scan-only                         Also include legacy host scan findings.
  --json | --pretty                   Machine output (default is human checklist).

exceptd brief [playbook]              Unified info doc — jurisdictions + threat
                                      context + RWEP thresholds + preconditions
                                      + artifacts + indicators. Replaces plan +
                                      govern + direct + look.
  --all                               Every playbook (replaces `plan`).
  --scope <type>                      system | code | service | cross-cutting.
  --directives                        Expand directive metadata per playbook.
  --phase <name>                      Emit only one phase (legacy compat).

exceptd run [playbook]                Phases 4-7. Auto-detects cwd context when
                                      no playbook positional.
  --evidence <file|->                 Submission JSON (flat or nested shape).
  --evidence-dir <dir>                Per-playbook submission files (cron-friendly).
  --scope <type> | --all              Multi-playbook run.
  --vex <file>                        CycloneDX / OpenVEX filter (drop not_affected).
  --format <fmt> ...                  csaf-2.0 | sarif | openvex | markdown | summary | json.
                                      Repeatable. CSAF is primary; extras go to
                                      close.evidence_package.bundles_by_format.
  --diff-from-latest                  Drift vs prior attestation for same playbook.
  --ci                                Exit-code gate (use `exceptd ci` instead).
  --operator <name>                   Bind attestation to identity.
  --ack                               Explicit jurisdiction-obligation consent.
  --session-id <id>                   Reuse session id (collision refused).
  --force-overwrite                   Override session collision refusal.
  --session-key <hex>                 HMAC sign evidence_package (≥ 16 hex chars).
  --attestation-root <path>           Override ~/.exceptd/attestations/ root.
                                      Alternative: set EXCEPTD_HOME=<dir>
                                      env var (attestations land in
                                      $EXCEPTD_HOME/attestations/). Useful for
                                      multi-tenant shared hosts where each
                                      operator wants a private attestation
                                      root, or for CI runners that should
                                      scope attestations to the job workspace.
  --explain                           Dry-run: preconditions + artifacts +
                                      signal keys + submission skeleton.
  --signal-list                       Lighter than --explain; enumerate signal
                                      keys only.
  --force-stale                       Override threat_currency_score < 50 gate.
  --air-gap                           Honor air_gap_alternative paths.

exceptd ai-run <playbook>             JSONL streaming variant of run. AI emits
                                      evidence events on stdin; runner streams
                                      phase events on stdout. One pipe, no
                                      file handoff. See `exceptd ai-run --help`
                                      for the full stdin event grammar.
  --no-stream                         Single-shot mode (emit one combined JSON).

# Stdin event the host emits (one JSON object per line):
#   {"event":"evidence","payload":{
#     "precondition_checks": {...},  // per-precondition boolean assertions
#     "observations":       {...},   // per-artifact + per-indicator captures
#     "verdict":            {...}    // optional operator-supplied verdict
#   }}
# observations[<key>] carries both artifact captures
# ({ captured: true, value: "..." }) AND indicator overrides
# ({ indicator: "<id>", result: "hit"|"miss" }) — the runner normalizes
# both branches from a single map. The alternative nested shape
# ({ artifacts, signal_overrides, signals }) is also accepted, but do not
# mix the two — if `signal_overrides` is present, `observations` and
# `verdict` are ignored.
# Phases emitted on stdout (in order): govern → direct → look →
# await_evidence → detect → analyze → validate → close → done.
# Errors emit {"event":"error","reason":"..."} and exit non-zero.

exceptd collect <playbook>            Walk cwd + invoke the companion collector
                                      under lib/collectors/<playbook>.js. Emits
                                      a submission JSON ready to pipe into
                                      `exceptd run <playbook> --evidence -`.
                                      14/33 playbooks have collectors; the rest
                                      are AI-driven by design (incident /
                                      governance / pure-analyze — see
                                      AGENTS.md).
  --cwd <path>                        Collect against a different repo / host.
  --pretty                            Indented JSON.
  --attest-ownership                  cicd-pipeline-compromise only — opt-in to
                                      the operator-owns-ci-fleet precondition
                                      so the runner doesn't halt at preflight.

# Canonical operator flow on a freshly-cloned repo:
exceptd discover                      # which playbooks apply here?
exceptd collect <pb> | exceptd run <pb> --evidence -   # full pipe to verdict
exceptd doctor --collectors           # list every collector + which are skipped

exceptd attest <subverb> [<sid>]      Auditor-facing operations.
  attest list                         Inventory all sessions across both
                                      ~/.exceptd and cwd-legacy roots.
  attest show <sid>                   Full (unredacted) attestation.
  attest export <sid>                 Redacted bundle for audit submission.
                                      Strips raw artifact values; preserves
                                      evidence_hash + signature + verdict.
                                      --format csaf wraps in CSAF envelope.
  attest verify <sid>                 Ed25519 .sig sidecar verification.
  attest diff <sid>                   Drift replay (= reattest default).
                                      --against <other-sid> compares two
                                      sessions side-by-side with per-artifact
                                      diff (added / removed / changed).
  --playbook <id>                     Filter (list / diff).
  --since <ISO>                       Filter list / diff to entries after date.

exceptd discover / doctor / ci        See above for doctor and ci.

exceptd doctor                        One-shot health check.
  --signatures                        Only Ed25519 skill verification.
  --currency                          Only skill currency report.
  --cves                              Only CVE catalog drift check.
  --rfcs                              Only RFC catalog drift check.
  --ai-config                         Audit AI-assistant config-file permissions
                                      across ~/.claude, ~/.cursor, ~/.codeium,
                                      ~/.aider, ~/.continue. Flags sensitive
                                      files (settings.json, mcp.json,
                                      *.mcp_config.json, api_key*, *.token,
                                      *.credentials) not at mode 0600 on POSIX;
                                      surfaces an info-level "manual ACL review"
                                      note for each sensitive file on Windows.
                                      Opt-in; not part of the default doctor
                                      pass.
  --fix                               Auto-remediate signing gaps: regenerate
                                      the local Ed25519 private key when
                                      keys/public.pem exists but .keys/private.pem
                                      is absent. No-op when the key is present.
  --registry-check                    Probe the npm registry for the latest
                                      published version + days-since-publish.
                                      Off by default; --air-gap suppresses it.
  --collectors                        Enumerate the per-playbook collector layer:
                                      which playbooks ship a collector, which are
                                      policy-skipped, and which are unwired.
  --shipped-tarball                   Run the pack + extract + verify round-trip
                                      against the tarball operators receive, not
                                      just the source tree.
  --exit-codes                        Print the canonical exit-code table as
                                      JSON for CI / scripting consumers.

exceptd ci                            One-shot CI gate. Exit codes: 0 PASS,
                                      1 framework error, 2 detected/escalate
                                      (or rwep ≥ rwep_threshold.escalate),
                                      3 ran-but-no-evidence, 4 blocked
                                      (ok:false), 5 jurisdiction clock started.
  --all | --scope <type>              Pick playbooks; auto-detect if neither.
  --max-rwep <n>                      Cap below playbook default.
  --block-on-jurisdiction-clock       Fail when notification clock fires.
  --evidence / --evidence-dir         Per-playbook submission files.

exceptd ask "<question>"              Plain-English routing to playbook(s).
                                      Returns ranked playbook IDs based on
                                      keyword overlap with each playbook's
                                      domain.name + attack_class + threat_context.
                                      A question in a domain covered by a skill
                                      rather than a playbook (email-auth, child
                                      safety, HIPAA, DLP) surfaces the skill.

exceptd recipes [<id>]                List the curated multi-skill workflows;
                                      `recipes <id>` expands one into its
                                      ordered skill chain.

exceptd lint <pb> <evidence>          Pre-flight check submission shape vs
                                      playbook (preconditions / artifacts /
                                      indicators) without executing phases 4-7.

exceptd cve <CVE-ID>                  Resolve one CVE citation → status
                                      (published / rejected / disputed /
                                      fabricated / nonexistent / unknown) plus
                                      cvss / kev / product. Order: curated
                                      catalog (offline) → resolved cache
                                      (7-day TTL, warmed by a prior lookup) →
                                      one NVD lookup, then cached. Lets a
                                      fan-out of agents share one answer
                                      instead of each researching the same id.
  --air-gap | --no-network            Offline-only (also EXCEPTD_AIR_GAP=1).
                                      Returns unknown + a reason when the id
                                      isn't in catalog/cache.
  --json | --pretty                   Machine output.
                                      Exit 2 when the citation won't stand up
                                      (rejected / fabricated / nonexistent /
                                      withdrawn).

exceptd rfc <number>                  Resolve an RFC number → title + status
                                      from the local index (whole current
                                      series, fully offline).
  --check "<title>"                   Report title_match true/false; exit 2 on
                                      mismatch (e.g. RFC 9404 cited as the
                                      Sieve spec — it's JMAP Blob Management).
  --air-gap                           Offline-only. Not-found numbers are
                                      likely obsoleted/historic or nonexistent;
                                      with network it disambiguates via the
                                      datatracker.
  --json | --pretty                   Machine output.

exceptd mcp                           Serve the playbooks, catalogs and skills to
                                      an AI assistant over the Model Context
                                      Protocol (stdio). Read-only and offline.
                                      See "Connect over MCP" above for the client
                                      configuration.

exceptd refresh                       Refresh upstream catalogs + indexes.
                                      Replaces prefetch + refresh + build-indexes.
  --apply                             Write diffs back + rebuild indexes.
  --from-cache [<dir>]                Read from prefetch cache.
  --prefetch                          Warm the offline cache by fetching every
                                      upstream artifact now (network required).
                                      Run on a connected host, then point
                                      --from-cache at the result on the air-gap.
  --drift-only                        Reconcile the entries the catalog already
                                      holds; skip discovery of new ones. Use it
                                      to correct stale fields on shipped entries
                                      without pulling in drafts that still need
                                      curation.
  --new-only                          Import entries the catalog does not track
                                      and leave existing entries unchanged.
  --exclude <ids>                     Leave the entries in this comma-separated
                                      list unchanged.
  --no-network                        Report-only dry-run: list what would be
                                      fetched without touching the network.
  --network                           (v0.11.14) Fetch latest signed catalog
                                      snapshot from npm tarball, verify against
                                      local public.pem, swap data/ in place.
  --advisory <CVE-or-GHSA-ID>         (v0.12.0) Seed a single catalog entry from
                                      GitHub Advisory Database. Writes a draft
                                      flagged _auto_imported. --apply commits it.
  --curate <CVE-ID>                   (v0.12.0) Emit editorial questions + ranked
                                      candidates (ATLAS/ATT&CK/CWE/framework) for
                                      a draft catalog entry.
  --check-advisories                  Poll 15 primary-source advisory feeds
                                      (Qualys TRU, Red Hat RHSA, Ubuntu USN,
                                      ZDI, kernel.org commits, oss-security
                                      mailing list, JFrog SecOps, CISA current
                                      advisories, Microsoft Security Blog,
                                      Sysdig, Trail of Bits, Embrace the Red,
                                      BleepingComputer, The Hacker News,
                                      researcher activity-feed tracker) for
                                      CVE IDs disclosed at T+0 to T+1 —
                                      days ahead of NVD enrichment.
                                      Report-only: emits structured diffs[]
                                      with {cve_id, sources[], advisory_urls[],
                                      disclosed_at, title}; does NOT mutate the
                                      catalog. Route promising IDs through
                                      `refresh --advisory <CVE-ID>` to enrich.
  --indexes-only                      Rebuild data/_indexes/*.json only.

Sources (default = all): kev | epss | nvd | rfc | pins | ghsa | osv.
GHSA covers npm, PyPI, Maven, Go, NuGet, etc.; OSV layers Snyk, RustSec,
Mageia, Ubuntu USN, Go Vuln DB, PYSEC, UVI, plus the OSSF Malicious
Packages dataset (`MAL-*` keys). New IDs land as drafts that the catalog
validator treats as warnings, not errors — editorial review (framework
gaps, IoCs, ATLAS/ATT&CK refs) is still required.

exceptd watchlist                     Default mode: aggregate every skill's
                                      forward_watch entries (upcoming standards,
                                      RFC publications, new TTPs to monitor) in
                                      one shot.
                                      `--by-skill` inverts the grouping.
  --alerts                            Switch to CVE-catalog pattern alerts.
                                      Five patterns ship:
                                        - kernel_lpe_with_poc (high) — kernel
                                          LPE class with public PoC + blast
                                          radius >= 25
                                        - supply_chain_family (high) — MAL-*
                                          entries or `type: malicious-*`
                                        - ai_discovered_kev (high) — AI-
                                          discovered AND CISA KEV-listed
                                        - active_exploitation_unpatched
                                          (critical) — confirmed in-the-wild
                                          + no patch available
                                        - recent_poc_no_kev_yet (medium) —
                                          public PoC verified within 14 days,
                                          not yet KEV-listed
                                      Sorted critical-severity first, then by
                                      RWEP descending. JSON or human output.
  --org-scan --org <login>            Probe GitHub Search for repositories
                                      matching known threat-actor naming
                                      patterns ("A Gift From TeamPCP",
                                      "Shai-Hulud", "TeamPCP") scoped to one
                                      org. Custom patterns via repeatable
                                      `--pattern <s>`. Set GITHUB_TOKEN for
                                      private-repo coverage + higher rate
                                      limit; without it, public-repo search
                                      only.

exceptd watch                         Long-running forward-watch daemon. Blocks
                                      and listens for KEV additions, ATLAS
                                      updates, CVE drops, and framework
                                      amendments, with scheduled currency /
                                      validation checks. Ctrl-C (or SIGTERM /
                                      SIGHUP / SIGBREAK) to stop. For one-shot
                                      aggregation, pattern alerts, or org-scan,
                                      use `exceptd watchlist`.

exceptd plugin <command>              Use your own playbooks, skills and
                                      collectors from a local directory.
  check <directory>                   Validate a plugin without turning it on.
  enable <directory>                  Validate it, record its SHA-256 hashes and
                                      turn it on.
  allow-collectors <id>               Let its collectors run with your user
                                      permissions. Needs --digest <sha256:...>.
  disable <id>                        Turn it off.
  list                                Each plugin and whether it loaded.

exceptd skill <name>                  Show context for one skill.
exceptd framework-gap <FW> <ref>      One framework + one CVE/scenario, JSON
                                      or human. (Operates outside the seven-
                                      phase contract for ad-hoc gap analysis.)
exceptd report [executive]            Structured posture report. Bare `report`
                                      emits the full posture; the optional
                                      `executive` argument emits the
                                      executive-summary view.
exceptd path                          Absolute path to the installed package.
exceptd version                       Package version.
exceptd help                          This help.
exceptd <verb> --help                 Most verbs print per-verb usage with flag
                                      descriptions.
```

### Deprecated and removed verbs

Five verbs removed in v0.13.0 after deprecation since v0.11.0. Invoking any of these now returns a structured `ok:false` refusal pointing at the replacement; pre-v0.13 scripts must migrate.

| Removed verb | Replacement |
|---|---|
| `plan` | `brief --all` |
| `govern <pb>` | `brief <pb> --phase govern` |
| `direct <pb>` | `brief <pb> --phase direct` |
| `look <pb>` | `brief <pb> --phase look` |
| `ingest` | `run` |

The remaining v0.10.x verbs are still functional, no banner, no removal scheduled. Two shapes:

**Canonical-equivalent aliases** — same output shape as the canonical verb; safe to use interchangeably:

| Alias | Canonical | Output shape |
|---|---|---|
| `verify` | `doctor --signatures` | matches canonical |
| `validate-cves` | `doctor --cves` | matches canonical |
| `validate-rfcs` | `doctor --rfcs` | matches canonical |
| `list-attestations` | `attest list` | matches canonical |
| `reattest <sid>` | `attest diff <sid>` | matches canonical |
| `prefetch` | `refresh --prefetch` | matches canonical |
| `build-indexes` | `refresh --indexes-only` | matches canonical |

**Legacy passthrough verbs** — dispatch to the v0.10.x orchestrator script. The output shape is **NOT** identical to the canonical verb — it's the legacy `{timestamp, host, findings}` envelope. Use the canonical verb when you want the v0.11+ structured envelope contract; the passthrough is kept only for scripts that depend on the legacy output:

| Passthrough | Canonical (different output shape) |
|---|---|
| `scan` | `discover --scan-only` |
| `dispatch` | `discover` |
| `currency` | `doctor --currency` |

### Result envelope contract

Every `run` (and every per-playbook result inside a `ci` body) hoists the headline summary fields to the top of the JSON envelope so machine consumers do not have to walk `phases.*` to find them:

| Field | Type | Meaning |
|---|---|---|
| `ok` | boolean | `true` on success, `false` on blocked-at-preflight or persistence failure |
| `playbook_id` | string | Playbook id (present on blocked results too, so a `results[]` iterator can identify the row without joining against `playbooks_run[]` by index) |
| `directive_id` | string | Directive within the playbook |
| `session_id` | string | Run id (used by `attest verify <sid>` / `attest diff <sid>`) |
| `verdict` | string | One of `detected` / `not_detected` / `inconclusive` / `pending` / `skipped` / `blocked` |
| `rwep_score` | number \| null | `phases.analyze.rwep.adjusted`, or `null` on blocked / catalog-baseline-zero runs |
| `top_finding` | string \| null | First matched CVE id, or the indicator classification when no CVE correlated |
| `summary_line` | string | One-line human summary (~240 chars) — `<playbook>: <verdict> (rwep=<n>, <finding>, evidence=<state>)` |
| `evidence_completeness` | string | One of `complete` / `partial` / `missing` / `unknown` / `not-evaluated` |
| `indicators_evaluated` | number \| null | Indicators that produced a verdict |
| `indicators_known` | number \| null | Indicators declared by the playbook |
| `evidence_hash` | string | SHA-256 of the normalized submission |
| `submission_digest` | string | SHA-256 of the structured envelope |
| `attestation_path` | string | Absolute path to the persisted attestation JSON (success path only) |
| `preflight_issues` | array | Preconditions evaluated, with per-precondition `on_fail` + `check` |
| `precondition_check_source` | object | Per-precondition: `submission` / `runOpts` / `merged` |
| `phases` | object | Full per-phase outputs — `govern`, `direct`, `look`, `detect`, `analyze`, `validate`, `close` |

On a blocked result (preflight halt, missing precondition), `ok` is `false` and the envelope additionally carries `blocked_by` / `reason` / `remediation` / `phase: 'preflight'` / `verdict: 'blocked'`. `evidence_completeness` reports `not-evaluated`. In default human output a blocked result renders as a one-line `[blocked]` summary with the reason and a next step; `--json` / `--pretty` return the full envelope.

### Default terminal output vs `--json` / `--pretty`

By default `ci`, `run`, `attest verify`, `attest diff`, and `discover` emit a human-readable digest at the terminal — verdict line, per-playbook table (for `ci`), next-step block keyed on verdict (BLOCKED → `exceptd lint <pb> -`; NO_EVIDENCE → lint + `--evidence-dir`; FAIL → `--format markdown` / `--format csaf-2.0` per detected playbook; CLOCK_STARTED → CSAF advisory), pending jurisdiction obligations grouped by `clock_start_event`, deduped session warnings, framework-gap rollup.

Pass `--json` (compact) or `--pretty` (indented) to reach the structured envelope when automating. Setting `EXCEPTD_RAW_JSON=1` in the environment has the same effect. `--quiet` keeps human output but drops advisory stderr notes (and the deprecation / unsigned-attestation banners) so `run … 2>&1 | jq` stays clean; `--json-stdout-only` goes further and silences all stderr.

## Invoking a skill from your AI assistant

Once your assistant has loaded `AGENTS.md`, type a trigger phrase or skill name:

```
kernel-lpe-triage
ai-attack-surface
framework-gap-analysis NIST-800-53-SI-2 CVE-2026-31431
compliance-theater
global-grc NIS2
exploit-scoring CVE-2026-31431
zeroday-gap-learn CVE-2026-30615
security-maturity-tiers
pqc-first
```

## AI assistant configuration

The canonical agent-agnostic project rules live in `AGENTS.md` — the **only** project-rules file in this repo. The project does not ship per-vendor mirrors; each tool is configured to load `AGENTS.md` directly.

| Assistant | How it picks up the rules |
|-----------|---------------------------|
| OpenAI Codex CLI, Sourcegraph amp, Aider, Continue, Cline, Roo Code, Q Developer, and any tool that follows the cross-vendor `AGENTS.md` convention | Auto-loads `AGENTS.md` from the project root. |
| Cursor | Auto-loads `.cursorrules` (a short stub pointing at `AGENTS.md`). |
| GitHub Copilot | Auto-loads `.github/copilot-instructions.md` (stub pointing at `AGENTS.md`). |
| Windsurf | Auto-loads `.windsurfrules` (stub pointing at `AGENTS.md`). |
| Anthropic Claude Code | Doesn't auto-load `AGENTS.md`. Load it manually with `@AGENTS.md` on the first turn, or add your own per-machine `~/.claude/CLAUDE.md` that references it. The project intentionally does not ship a `CLAUDE.md` mirror. |
| Google Gemini CLI, JetBrains AI, Replit Agent, anything else | Point the tool at `AGENTS.md` via its config, or load `CONTEXT.md` manually for a shorter orientation. |

If your tool has a conventional auto-load filename not listed here and you'd like first-class support, open an issue — we'll add a pointer stub.

## Pre-computed indexes

`data/_indexes/` ships 17 derived files so AI consumers can answer cross-reference questions without scanning every skill + catalog. Highlights:

- **`summary-cards.json`** — 100-word abstract per skill; what to load when planning a multi-skill workflow.
- **`recipes.json`** — 8 curated skill sequences for common use cases (AI red team prep, PCI audit defense, federal IR, DORA TLPT, K-12 EdTech review, ransomware tabletop, new-CVE triage, OSS dep triage).
- **`chains.json`** — pre-hydrated cross-walks per CVE and per CWE: which skills cite this, which framework gaps it surfaces, which D3FEND countermeasures back it.
- **`token-budget.json`** — approximate token cost per skill + per section for context budgeting.
- **`jurisdiction-clocks.json`** — normalized jurisdiction × obligation × hours matrix (breach notification, patch SLA) across 35 jurisdictions.
- **`did-ladders.json`** — canonical defense-in-depth ladders per attack class (prompt injection, kernel LPE, AI-as-C2, ransomware, supply chain, BOLA, model exfiltration, BEC).
- **`theater-fingerprints.json`** — structured records for the 7 compliance theater patterns: claim, audit evidence, reality, fast detection test, controls implicated.
- **`_meta.json`** — sha256 of every source file. The `validate-indexes` predeploy gate fails if any source changed after the last build; `build-indexes --changed` reads this to know what to rebuild.

Regenerate with `exceptd refresh --indexes-only`.

## For skill authors — `agents/`

The `agents/` directory ships markdown role cards documenting authoring conventions for contributors writing new skills or playbooks. The cards are reference material for humans and AI assistants editing the repo; the CLI runtime does not load them. Operators consuming `@blamejs/exceptd-skills` can ignore the directory.

## Data catalogs

All skills pull from `data/`. Cross-validated against canonical upstream sources via `exceptd refresh` / `exceptd doctor --cves` / `exceptd doctor --rfcs`.

To resolve a single citation rather than refresh the whole catalog, `exceptd cve <CVE-ID>` and `exceptd rfc <number>` return a status verdict for one id (catalog → resolved cache → one NVD / datatracker lookup, offline-capable). The lookup caches, so a fan-out of agents shares the answer instead of each independently re-researching the same citation.

- `cve-catalog.json` — CVE metadata with RWEP scores, CISA KEV status, PoC availability, live-patch info
- `atlas-ttps.json` — MITRE ATLAS v2026.11 TTPs with gap flags and exploitation examples. Each TTP now carries a `cve_refs[]` back-edge — operators reading an ATLAS entry see the cataloged CVEs that cite it without grepping `cve-catalog.json`. The same back-edge is populated on `attack-techniques.json`, and each playbook carries a `_meta.fed_by[]` reverse field naming the upstream playbooks that chain into it.
- `attack-techniques.json` — MITRE ATT&CK enterprise and ICS techniques, each carrying the cataloged CVEs that cite it in `cve_refs[]`
- `framework-control-gaps.json` — Per-framework, per-control: what it was designed for vs. what it misses
- `exploit-availability.json` — PoC locations, weaponization status, AI-assist factor
- `global-frameworks.json` — All major global compliance frameworks (35 jurisdictions) with control inventories and lag scores
- `zeroday-lessons.json` — Zero-day → control gap → framework gap → new control requirement mappings
- `cwe-catalog.json` — CWE entries pinned to CWE v5.0 (Top 25 + AI- / supply-chain-relevant additions)
- `d3fend-catalog.json` — MITRE D3FEND defensive technique entries pinned to D3FEND v1.6.0
- `rfc-references.json` — IETF RFC / Internet-Draft references with status, errata, replaces / replaced-by, `last_verified`
- `dlp-controls.json` — DLP control entries indexed by channel / classifier / surface / enforcement / evidence

---

## Philosophy

**Compliance is not security.** A SOC 2 Type II report confirms that controls existed and operated effectively during the audit period. It says nothing about whether those controls are adequate for current attack patterns. When NIST 800-53 SI-2 says "apply security patches in a timely manner" and Copy Fail is a 732-byte deterministic root with a public PoC and no race condition, "timely" is the wrong frame entirely.

**Framework lag is measured in months.** MITRE ATLAS v2026.11 (November 2026) is the most current AI threat framework available. It still lags real exploitation by 3-6 months. NIST AI RMF lags by years. ISO 27001:2022 has no AI-specific controls. These skills explicitly flag every place where framework coverage ends and real attacker capability begins.

**AI changed the exploit development timeline.** An AI system discovered Copy Fail in approximately one hour. On 2026-05-11 Google Threat Intelligence Group reported the first zero-day exploit that it believes was developed with AI. The time between vulnerability introduction and reliable exploitation is compressing faster than patch management processes can adapt. Risk scoring must reflect this.

**Every org has a compliance theater problem.** The question is not whether paper controls map to audit requirements. The question is whether those controls would actually detect or prevent an attack. These skills answer the second question.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Key rules:

- No new CVE reference without a complete `data/cve-catalog.json` entry
- No new framework gap claim without a `data/framework-control-gaps.json` entry
- No skill uses CVSS as the sole risk metric
- Every new zero-day triggers a `data/zeroday-lessons.json` entry

---

## License

Apache 2.0. See [LICENSE](LICENSE).

Community at [exceptd.com](https://exceptd.com).
