"use strict";


// ---- routed from doc-playbook-count-currency ----
require("node:test").describe("doc-playbook-count-currency", () => {
const __t = require("node:test"); const __preEnv = Object.assign({}, process.env); const __preCwd = process.cwd();
/**
 * tests/doc-playbook-count-currency.test.js
 *
 * v0.13.10 regression pin. README.md + AGENTS.md include prose like
 * "23 investigation playbooks" or "Grouped-by-scope summary of all 23
 * playbooks". When new playbooks land, the count must move in lockstep
 * with data/playbooks/*.json -- otherwise operators reading the README
 * believe the surface is smaller than it actually is.
 *
 * The pin: every prose number-of-playbooks claim in README.md /
 * AGENTS.md must match the live count of data/playbooks/*.json files.
 * If a future release adds a playbook without bumping the count in
 * docs, this test fires.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

function livePlaybookCount() {
  return fs.readdirSync(path.join(ROOT, 'data', 'playbooks'))
    .filter((f) => f.endsWith('.json'))
    .length;
}

function findClaims(filePath) {
  const text = fs.readFileSync(filePath, 'utf8');
  // Match "<N> playbook(s)" and "<N> investigation playbook(s)" patterns.
  const re = /\b(\d{1,3})\s+(?:investigation\s+)?playbooks?\b/gi;
  const claims = [];
  let m;
  while ((m = re.exec(text)) !== null) {
    const n = Number(m[1]);
    const start = Math.max(0, m.index - 40);
    const end = Math.min(text.length, m.index + 60);
    claims.push({ n, snippet: text.slice(start, end).replace(/\s+/g, ' ').trim() });
  }
  return claims;
}

test('README + AGENTS playbook-count claims match live catalog count', () => {
  const live = livePlaybookCount();
  assert.ok(live >= 23, `expected live count >= 23; got ${live}`);

  const docs = ['README.md', 'AGENTS.md'];
  const mismatches = [];
  for (const rel of docs) {
    const claims = findClaims(path.join(ROOT, rel));
    for (const c of claims) {
      // Numbers 1-14 are almost certainly grammatical ("five-phase",
      // "two of the playbooks", etc.) -- only assert against the high
      // range that genuinely talks about the catalog total.
      if (c.n < 15) continue;
      if (c.n !== live) {
        mismatches.push(`${rel}: claim "${c.n} playbooks" disagrees with live count ${live} (context: ...${c.snippet}...)`);
      }
    }
  }
  assert.deepEqual(mismatches, [],
    `doc playbook-count drift:\n  - ${mismatches.join('\n  - ')}\n` +
    `Update the claim to "${live} playbooks" in the named file(s).`);
});
;{ const __postEnv = Object.assign({}, process.env); try { process.chdir(__preCwd); } catch (e) {}
  for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv);
  __t.before(() => { for (const k of Object.keys(__postEnv)) if (__postEnv[k] !== __preEnv[k]) process.env[k] = __postEnv[k]; });
  __t.after(() => { for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv); try { process.chdir(__preCwd); } catch (e) {}
    const __ROOT = require("path").resolve(__dirname, ".."); for (const k of Object.keys(require.cache)) { if (k.startsWith(__ROOT) && !k.includes("node_modules")) delete require.cache[k]; } });
}
});


// ---- routed from catalog-data-integrity ----
require("node:test").describe("catalog-data-integrity", () => {
const __t = require("node:test"); const __preEnv = Object.assign({}, process.env); const __preCwd = process.cwd();
/**
 * Regression suite for a catalog data-integrity / curation pass:
 *
 *   - The AI supply-chain families (ShadowMQ, Triton auth-bypass) carry ATLAS
 *     mappings — they were unmapped while sibling family entries carried
 *     AML.T0049 (Hard Rule #7 coherence).
 *   - The active_exploitation "theoretical" status is an explicit entry in the
 *     RWEP scoring ladder (not an incidental `?? 0` fall-through).
 *   - The jurisdiction count is consistent across the stale-content and
 *     catalog-summaries builders and the README badge (all count GLOBAL → 35).
 *   - framework-control-gaps _meta.entry_count matches the actual entry count
 *     (a gate now enforces this).
 *   - Shipped playbook threat_currency_score stays within the documented band.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");
const cve = require(path.join(ROOT, "data", "cve-catalog.json"));
const atlas = require(path.join(ROOT, "data", "atlas-ttps.json"));
const gaps = require(path.join(ROOT, "data", "framework-control-gaps.json"));
const gf = require(path.join(ROOT, "data", "global-frameworks.json"));
const scoring = require(path.join(ROOT, "lib", "scoring.js"));

test("shipped playbooks' threat_currency_score stays within the documented 92-96 band", () => {
  const fs = require("fs");
  const dir = path.join(ROOT, "data", "playbooks");
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    const pb = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    const score = pb._meta && pb._meta.threat_currency_score;
    assert.ok(score >= 92 && score <= 96, `${f}: threat_currency_score ${score} must be in 92-96`);
  }
});

test("an indicator adds the weight that its evidence supports to the score", () => {
  const runner = require(path.join(ROOT, "lib", "playbook-runner.js"));
  const applied = (playbook, id) => {
    const pb = runner.loadPlaybook(playbook);
    const checks = pb.phases.detect.indicators.find((i) => i.id === id).false_positive_checks_required || [];
    const result = runner.run(playbook, pb.directives[0].id, {
      signal_overrides: { [id]: "hit", [`${id}__fp_checks`]: Object.fromEntries(checks.map((_, i) => [String(i), true])) },
      precondition_checks: Object.fromEntries((pb._meta.preconditions || []).map((p) => [p.id, true])),
    }, {});
    return result.phases.analyze.rwep.breakdown.filter((b) => b.fired && b.signal_id === id)
      .map((b) => [b.rwep_factor, b.weight_applied]);
  };
  for (const id of ["auto-approve-on-high-impact-tool", "instruction-coercion-in-tool-response", "agent-egress-to-non-allowlisted-destination"]) {
    assert.deepEqual(applied("llm-tool-use-exfil", id).filter(([f]) => f !== "blast_radius"), [["public_poc", 15]], id);
  }
  assert.deepEqual(applied("webhook-callback-abuse", "long-lived-callback-token-in-ci-log"), [["active_exploitation", 25]]);
  assert.deepEqual(applied("supply-chain-recovery", "long-lived-token-in-compromised-ci-log"), [["active_exploitation", 20]]);
});

test("the malicious Nx Console release has one date in the whole entry", () => {
  const entry = cve["CVE-2026-48027"];
  assert.ok(/2026-05-18/.test(JSON.stringify(entry.iocs)));
  assert.equal(/2026-05-19|May 19/.test(JSON.stringify([entry.iocs, entry.remediation, entry.vendor_advisories, entry])), false);
});

test("the AI egress indicator covers every provider that the playbook collects", () => {
  const pb = JSON.parse(require("fs").readFileSync(path.join(ROOT, "data", "playbooks", "ai-api.json"), "utf8"));
  const hosts = (s) => [...new Set(s.match(/(?:[a-z]+\.)+(?:com|co)\b/g))].sort();
  const collected = hosts(pb.phases.look.artifacts.find((a) => a.id === "ai-api-egress-baseline").source);
  assert.equal(collected.length, 6);
  assert.deepEqual(hosts(pb.phases.detect.indicators.find((i) => i.id === "ai-api-egress-from-unexpected-process").value), collected);
});

test("supply-chain recovery does not start a suspect Python environment", () => {
  const text = require("fs").readFileSync(path.join(ROOT, "data", "playbooks", "supply-chain-recovery.json"), "utf8");
  assert.equal(/pip (?:freeze|list|show|download)/.test(text), false);
});

test("a paired password reset does not clear an unverified MFA factor swap", () => {
  const pb = JSON.parse(require("fs").readFileSync(path.join(ROOT, "data", "playbooks", "idp-incident.json"), "utf8"));
  const { value } = pb.phases.detect.indicators.find((i) => i.id === "mfa-factor-swap-without-password-reset");
  assert.equal(/no paired password-reset/.test(value), false);
  assert.match(value, /identity-verification record/);
});

test("supply-chain recovery covers every install hook and clears a host on complete logs only", () => {
  const pb = JSON.parse(require("fs").readFileSync(path.join(ROOT, "data", "playbooks", "supply-chain-recovery.json"), "utf8"));
  const indicator = (id) => pb.phases.detect.indicators.find((i) => i.id === id);
  const audit = pb.phases.validate.remediation_paths.find((r) => r.id === "install-window-audit-and-remediation");
  for (const text of [indicator("credential-store-touched-during-window").value, indicator("compromised-install-on-host").false_positive_checks_required[0], audit.description]) {
    for (const hook of ["preinstall", "postinstall", "prepare", "build script", "import", ".pth"]) assert.ok(text.includes(hook), `${hook}: ${text}`);
  }
  assert.match(audit.description, /every host where the malicious code ran as compromised/);
  assert.match(audit.description, /record the result as inconclusive, isolate the host/);
  assert.match(audit.description, /clean only when complete logs show that the malicious code did not run\.$/);
});
;{ const __postEnv = Object.assign({}, process.env); try { process.chdir(__preCwd); } catch (e) {}
  for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv);
  __t.before(() => { for (const k of Object.keys(__postEnv)) if (__postEnv[k] !== __preEnv[k]) process.env[k] = __postEnv[k]; });
  __t.after(() => { for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv); try { process.chdir(__preCwd); } catch (e) {}
    const __ROOT = require("path").resolve(__dirname, ".."); for (const k of Object.keys(require.cache)) { if (k.startsWith(__ROOT) && !k.includes("node_modules")) delete require.cache[k]; } });
}
});
