"use strict";
/**
 * scripts/refresh-fields.js: choosing which entries a failed gate holds back,
 * and the text it writes for the pull request and the review issue.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const SCRIPT = path.join(ROOT, "scripts", "refresh-fields.js");
const { changedIds, idsNamedIn, renderPrBody, renderReview, parseArgs, curatorOverdue, isComplete, failureLines } = require(SCRIPT);

test("only entries a gate fails are named, not the ones it passes or warns about", () => {
  const catalog = Object.fromEntries([1, 2, 3, 4, 5].map((n) => [`CVE-2026-000${n}`, {}]));
  const output = ["PASS  CVE-2026-0001", "FAIL  CVE-2026-0002", "        - CVE-2026-0002: cvss_score is a string",
    "        - [warn] shares a name with CVE-2026-0005", "WARN  CVE-2026-0003", "        - [warn] CVE-2026-0003: short note",
    "DRAFT CVE-2026-0004 (auto-imported)", "", "4/5 CVE entries validated, 1 failed."].join("\n");
  assert.deepEqual(idsNamedIn(failureLines(output), Object.keys(catalog), catalog), ["CVE-2026-0002"]);
  assert.match(failureLines("Skill catalog facts: FAIL\n  skills/a/skill.md:1 CVE-2026-0001"), /CVE-2026-0001/);
});

test("isComplete needs all three CVE sources and an ok status from each requested source", () => {
  const ok = { kev: { status: "ok" }, epss: { status: "ok" }, nvd: { status: "ok" } };
  assert.equal(isComplete(["kev", "epss", "nvd"], ok), true);
  assert.equal(isComplete(["kev", "epss", "nvd"], { ...ok, nvd: { status: "partial" } }), false);
  assert.equal(isComplete(["kev", "epss", "nvd", "rfc"], ok), false);
  assert.equal(isComplete(["rfc"], { rfc: { status: "ok" } }), false);
});

test("an automated NVD and KEV match does not clear an overdue curator check", () => {
  const overdue = curatorOverdue({
    _meta: {}, "CVE-1": { source_verified: "2026-01-02", nvd_kev_verified: "2026-12-01" }, "CVE-2": { source_verified: "2026-11-01" },
    "CVE-3": { source_verified: "2026-01-01" }, "CVE-4": { source_verified: "2026-01-01", _auto_imported: true }, "CVE-5": {},
  }, Date.parse("2026-12-14"));
  assert.deepEqual(overdue.map((o) => o.id), ["CVE-5", "CVE-3", "CVE-1"]);
  const text = renderReview([], {}, overdue);
  assert.match(text, /## Entries due for a curator check/);
  assert.match(text, /- `CVE-1`: `2026-01-02`/);
});

test("changedIds lists entries that differ and ignores _meta", () => {
  const before = { _meta: { last_updated: "a" }, "CVE-1": { x: 1 }, "CVE-2": { x: 1 } };
  const after = { _meta: { last_updated: "b" }, "CVE-1": { x: 1 }, "CVE-2": { x: 2 } };
  assert.deepEqual(changedIds(before, after), ["CVE-2"]);
  const dated = { "CVE-1": { x: 1, nvd_kev_verified: "b" }, "CVE-2": { x: 2 } };
  assert.deepEqual(changedIds(before, dated), ["CVE-1", "CVE-2"]);
  assert.deepEqual(changedIds(before, dated, "nvd_kev_verified"), ["CVE-2"]);
});

test("the SBOM is refreshed after the last step that can roll the catalogs back", () => {
  const src = fs.readFileSync(SCRIPT, "utf8");
  const sbom = src.indexOf('must(["scripts/refresh-sbom.js"])');
  assert.ok(sbom > src.indexOf('reverify(opts.cacheDir, ["--older-than", "0"])'));
  assert.equal(src.indexOf('must(["scripts/refresh-sbom.js"])', sbom + 1), -1);
});

test("idsNamedIn matches whole ids and aliases only", () => {
  const catalog = { "CVE-2026-1234": {}, "CVE-2026-12345": {}, "MAL-2026-X": { aliases: ["CVE-2026-9999"] } };
  const ids = Object.keys(catalog);
  assert.deepEqual(idsNamedIn("skills/a/skill.md:12 CVE-2026-12345: RWEP 80", ids, catalog), ["CVE-2026-12345"]);
  assert.deepEqual(idsNamedIn("row (CVE-2026-9999, 40)", ids, catalog), ["MAL-2026-X"]);
  assert.deepEqual(idsNamedIn("nothing here", ids, catalog), []);
});

test("the pull request body counts by source and keeps feed values inside code spans", () => {
  const body = renderPrBody({
    diffs: [
      { source: "kev", id: "CVE-2026-1", field: "cisa_kev", before: false, after: true },
      { source: "kev", id: "CVE-2026-1", field: "cisa_kev_date", before: null, after: "2026-10-27 | `@someone`\n# x" },
      { source: "epss", id: "CVE-2026-2", field: "epss_score", before: 0.1, after: 0.5 },
    ],
    dated: 12, held: [{ id: "CVE-2026-3", gate: "g" }],
  });
  assert.match(body, /KEV fields changed: 2/);
  assert.match(body, /EPSS fields changed: 1/);
  assert.match(body, /dated: 12/);
  assert.match(body, /rejected the update: 1/);
  assert.match(body, /^@coderabbitai ignore$/m);
  const row = body.split("\n").find((l) => l.includes("cisa_kev_date"));
  assert.equal(row.split("|").length, 7, "a pipe in a value must not add a table cell");
  assert.equal((row.match(/`/g) || []).length, 8, "a backtick in a value must not close the code span");
});

test("the review text lists held entries and differences, and is empty without either", () => {
  assert.equal(renderReview([], {}), "");
  assert.match(renderReview([], {}, [], [{ id: "MAL-2026-X", via_alias: "CVE-2026-5", field: "cvss_score", before: 9.8, after: 9.3 }]),
    /\| `MAL-2026-X` \| `CVE-2026-5` \| `cvss_score` \| `9\.8` \| `9\.3` \|/);
  const text = renderReview([{ id: "CVE-2026-3", gate: "scripts/check-skill-catalog-facts.js" }],
    { "CVE-2026-4": [{ code: "cvss-mismatch", detail: "catalog 5; NVD 9.8 (nvd@nist.gov)" }] });
  assert.match(text, /## Updates held back/);
  assert.match(text, /`CVE-2026-3`: `scripts\/check-skill-catalog-facts\.js`/);
  assert.match(text, /\| `CVE-2026-4` \| `cvss-mismatch` `catalog 5; NVD 9\.8 \(nvd@nist\.gov\)` \|/);
});

test("parseArgs keeps only field sources and rejects unknown arguments", () => {
  assert.deepEqual(parseArgs(["--out-dir", "x", "--source", "kev,ghsa,rfc"]).sources, ["kev", "rfc"]);
  assert.deepEqual(parseArgs(["--out-dir", "x"]).sources, ["kev", "epss", "nvd"]);
  assert.throws(() => parseArgs([]), /--out-dir is required/);
  assert.throws(() => parseArgs(["--out-dir", "x", "--aply"]), /unrecognized/);
});

test("a run that cannot read the cache exits 1 and leaves the catalog unchanged", (t) => {
  const out = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "fields-"));
  t.after(() => fs.rmSync(out, { recursive: true, force: true }));
  const file = path.join(ROOT, "data", "cve-catalog.json");
  const before = fs.readFileSync(file);
  const r = spawnSync(process.execPath, [SCRIPT, "--out-dir", out, "--cache-dir", path.join(out, "absent")], { encoding: "utf8" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /does not exist/);
  assert.ok(fs.readFileSync(file).equals(before));
  assert.equal(fs.existsSync(path.join(out, "summary.json")), false);
});
