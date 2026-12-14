"use strict";

require("node:test").describe("check-incident-citations", () => {
/**
 * Tests for the incident citation gate (scripts/check-incident-citations.js).
 *
 * The gate compares each CISA advisory id in the shipped text, and each CVE id
 * in the playbooks, skills, hand-written data files, index builders and
 * documents, with tests/.incident-citations.json and the CVE catalog.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const SCRIPT = path.join(ROOT, "scripts", "check-incident-citations.js");
const { ADVISORY, CVE, findCitations, advisoryUrl, listProblems, checkCitations, scanFiles } = require(SCRIPT);

const entry = (id, title = "A title") => ({ id, title, checked: "2026-12-14" });
const CATALOG = {
  _meta: {},
  "CVE-2026-0001": { name: "A" },
  "BUG-2026-EXAMPLE": { aliases: ["CVE-2026-0002"] },
};
const LISTED = { advisories: [entry("AA23-320A")], cves: [] };
const CITES_LISTED = { path: "README.md", text: "see AA23-320A" };

test("findCitations reads each advisory form with its line", () => {
  const text = "AA23-320A\nnone\nICSA-23-348-15 and ICSMA-18-058-02\nAA23-108";
  assert.deepEqual(findCitations(text, ADVISORY), [
    { id: "AA23-320A", line: 1 },
    { id: "ICSA-23-348-15", line: 3 },
    { id: "ICSMA-18-058-02", line: 3 },
    { id: "AA23-108", line: 4 },
  ]);
});

test("findCitations reads an advisory id in a URL and in a registry key", () => {
  const text = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a\nCISA-AA24-038A-Key";
  assert.deepEqual(findCitations(text, ADVISORY).map((c) => c.id), ["AA23-320A", "AA24-038A"]);
});

test("findCitations ignores an advisory shape that starts inside a longer token or a UUID", () => {
  assert.deepEqual(findCitations("BAA23-320A 1aa23-320a attack-pattern--0f20e3cb-aa47-4331-986b-8c9a51a91103", ADVISORY), []);
});

test("findCitations reads analysis reports, alerts and ICS ids with a revision letter", () => {
  const text = "AR21-112A TA14-268A ICS-ALERT-13-004-01 ICSA-14-353-01C icsma-18-058-02a";
  assert.deepEqual(findCitations(text, ADVISORY).map((c) => c.id),
    ["AR21-112A", "TA14-268A", "ICS-ALERT-13-004-01", "ICSA-14-353-01C", "ICSMA-18-058-02A"]);
});

test("findCitations reads a Unicode hyphen or dash as a hyphen", () => {
  for (const code of [0xAD, 0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xFE58, 0xFE63, 0xFF0D]) {
    const dash = String.fromCodePoint(code);
    const text = "AA24-174A ICSA-23-348-15 CVE-2026-9999".replaceAll("-", dash);
    assert.deepEqual(findCitations(text, ADVISORY).map((c) => c.id), ["AA24-174A", "ICSA-23-348-15"], code.toString(16));
    assert.deepEqual(findCitations(text, CVE).map((c) => c.id), ["CVE-2026-9999"], code.toString(16));
  }
});

test("checkCitations rejects each kind of advisory that the list does not hold", () => {
  for (const id of ["AR99-999A", "TA99-999A", "ICS-ALERT-99-999-01", "ICSA-14-353-01C", "ICSMA-99-999-01"]) {
    const r = checkCitations([CITES_LISTED, { path: "data/x.json", text: id }], LISTED, CATALOG);
    assert.equal(r.problems.length, 1, id);
    assert.ok(r.problems[0].startsWith(`data/x.json:1: ${id} is not in the reviewed list. Open https://`), r.problems[0]);
  }
});

test("checkCitations reports a malformed advisory id", () => {
  for (const id of ["AA24-1740A", "AA23-3201", "AA24-17A", "AR21-112AB", "ICSA-23-348-151", "ICSA-23-348", "ICSMA-2018-058-02", "AA25--239A", "AA2024-038A", "ICSA--23-348-15"]) {
    const r = checkCitations([CITES_LISTED, { path: "data/x.json", text: `see ${id}.` }], LISTED, CATALOG);
    assert.equal(r.problems.length, 1, id);
    assert.ok(r.problems[0].startsWith(`data/x.json:1: ${id} does not have the shape of a CISA advisory id`), r.problems[0]);
  }
});

test("checkCitations reports a malformed CVE id, also when its start is a catalogued id", () => {
  for (const id of ["CVE-2026-123", "CVE-2026-0001X", "CVE--2026-0001", "CVE-206-0001"]) {
    const r = checkCitations([CITES_LISTED, { path: "skills/a/skill.md", text: `see ${id}.` }], LISTED, CATALOG);
    assert.deepEqual(r.problems, [`skills/a/skill.md:1: ${id} does not have the shape of a CVE id, such as CVE-2026-12345. Correct the citation`], id);
  }
});

test("advisoryUrl names the CISA section for each kind of id", () => {
  assert.equal(advisoryUrl("AA23-320A"), "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a");
  assert.equal(advisoryUrl("AR21-112A"), "https://www.cisa.gov/news-events/analysis-reports/ar21-112a");
  assert.equal(advisoryUrl("TA14-268A"), "https://www.us-cert.gov/ncas/alerts/TA14-268A");
  assert.equal(advisoryUrl("ICS-ALERT-13-004-01"), "https://www.cisa.gov/news-events/ics-alerts/ics-alert-13-004-01");
  assert.equal(advisoryUrl("ICSA-23-348-15"), "https://www.cisa.gov/news-events/ics-advisories/icsa-23-348-15");
  assert.equal(advisoryUrl("ICSMA-18-058-02"), "https://www.cisa.gov/news-events/ics-medical-advisories/icsma-18-058-02");
});

test("checkCitations accepts a listed advisory", () => {
  const r = checkCitations([CITES_LISTED], LISTED, CATALOG);
  assert.deepEqual(r.problems, []);
  assert.equal(r.advisoryCitations, 1);
});

test("checkCitations rejects an advisory that the list does not hold", () => {
  const r = checkCitations([CITES_LISTED, { path: "data/x.json", text: "a\nsee AA24-174A" }], LISTED, CATALOG);
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /^data\/x\.json:2: AA24-174A is not in the reviewed list\. Open https:\/\/www\.cisa\.gov\/news-events\/cybersecurity-advisories\/aa24-174a,/);
});

test("checkCitations rejects a listed advisory cited without its letter", () => {
  const r = checkCitations([CITES_LISTED, { path: "README.md", text: "AA23-320" }], LISTED, CATALOG);
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /AA23-320 is not in the reviewed list/);
});

test("checkCitations accepts a CVE that is a catalog key or an alias", () => {
  const r = checkCitations([CITES_LISTED, { path: "skills/a/skill.md", text: "CVE-2026-0001 cve-2026-0002" }], LISTED, CATALOG);
  assert.deepEqual(r.problems, []);
  assert.equal(r.cveCitations, 2);
});

test("checkCitations rejects an unknown CVE in every checked file and in no other", () => {
  const text = "CVE-2026-9999";
  const checked = [
    "skills/a/skill.md", "data/playbooks/b.json", "data/framework-control-gaps.json", "data/atlas-ttps.json",
    "data/rfc-references.json", "data/global-frameworks.json", "data/d3fend-catalog.json",
    "scripts/builders/c.js", "scripts/backfill-theater-test.js", "README.md",
  ];
  const unchecked = ["data/cve-catalog.json", "data/zeroday-lessons.json", "data/attack-techniques.json", "lib/d.js", "scripts/e.js"];
  const files = [CITES_LISTED, ...[...checked, ...unchecked].map((p) => ({ path: p, text }))];
  const r = checkCitations(files, LISTED, CATALOG);
  assert.deepEqual(r.problems.map((p) => p.split(" ")[0]), checked.map((p) => `${p}:1:`));
  assert.match(r.problems[0], /CVE-2026-9999 is neither in data\/cve-catalog\.json nor in the reviewed list/);
});

test("checkCitations accepts an uncatalogued CVE that the list describes", () => {
  const listed = { ...LISTED, cves: [entry("CVE-2026-9999", "Example product path traversal")] };
  assert.deepEqual(checkCitations([CITES_LISTED, { path: "skills/a/skill.md", text: "CVE-2026-9999" }], listed, CATALOG).problems, []);
});

test("checkCitations rejects list entries that nothing cites or the catalog holds", () => {
  const listed = {
    advisories: [entry("AA23-320A"), entry("AA23-108")],
    cves: [entry("CVE-2026-9999"), entry("CVE-2026-0001")],
  };
  const r = checkCitations([CITES_LISTED, { path: "skills/a/skill.md", text: "CVE-2026-0001" }], listed, CATALOG);
  assert.deepEqual(r.problems, [
    "reviewed list: nothing cites AA23-108, so remove it",
    "reviewed list: no checked file cites CVE-2026-9999, so remove it",
    "reviewed list: CVE-2026-0001 is in data/cve-catalog.json, so remove it",
  ]);
});

test("listProblems rejects a bad id, a duplicate, an empty title and a bad date", () => {
  const p = listProblems({
    advisories: [
      entry("aa23-320a"),
      entry("AA23-320A"), entry("AA23-320A"),
      entry("AA23-108", " "),
      { id: "AA24-038A", title: "t", checked: "2026-02-30" },
    ],
    cves: [entry("CVE-2026-1", "x"), entry("CVE-2026-9999", "two\nlines")],
  });
  assert.deepEqual(p, [
    'reviewed list: "aa23-320a" is not a valid id for advisories',
    "reviewed list: AA23-320A is listed twice",
    "reviewed list: AA23-108 needs a one-line title",
    "reviewed list: AA24-038A needs a checked date in the form YYYY-MM-DD",
    'reviewed list: "CVE-2026-1" is not a valid id for cves',
    "reviewed list: CVE-2026-9999 needs a one-line title",
  ]);
});

test("listProblems rejects a list with a missing group", () => {
  assert.deepEqual(listProblems({ advisories: [] }), ["reviewed list: cves is not an array"]);
});

test("scanFiles reads the shipped text and leaves out the changelog and the indexes", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "incident-citations-"));
  try {
    const put = (rel) => {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), "x");
    };
    const read = ["README.md", "agents/a.md", "bin/b.js", "data/c.json", "data/playbooks/d.json", "lib/e.js", "manifest.json", "orchestrator/f.js", "scripts/g.js", "skills/h/skill.md", "sources/validators/k.js"];
    for (const rel of [...read, "CHANGELOG.md", "CLAUDE.md", "data/_indexes/i.json", "scripts/check-incident-citations.js", "tests/j.js"]) put(rel);
    assert.deepEqual(scanFiles(dir).map((f) => f.path).sort(), [...read].sort());
    fs.rmSync(path.join(dir, "skills"), { recursive: true });
    assert.throws(() => scanFiles(dir), /ENOENT/, "an absent directory must not pass unread");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("the shipped text passes, and the run reads both kinds of citation", () => {
  const r = spawnSync(process.execPath, [SCRIPT, "--json"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, true);
  assert.ok(out.advisoryCitations >= 100, `read ${out.advisoryCitations} advisory citations`);
  assert.ok(out.cveCitations >= 500, `read ${out.cveCitations} CVE citations`);
});

test("an advisory with only_in is accepted in that file alone", () => {
  const reviewed = { advisories: [{ ...entry("TA18-068A"), only_in: "data/attack-techniques.json" }], cves: [] };
  const cite = (p) => ({ path: p, text: "see TA18-068A" });
  assert.deepEqual(checkCitations([cite("data/attack-techniques.json")], reviewed, CATALOG).problems, []);
  const { problems } = checkCitations([cite("data/attack-techniques.json"), cite("skills/a/skill.md")], reviewed, CATALOG);
  assert.equal(problems.length, 1);
  assert.match(problems[0], /^skills\/a\/skill\.md:1: TA18-068A is accepted in data\/attack-techniques\.json only/);
  assert.match(listProblems({ advisories: [{ ...entry("AA23-320A"), only_in: 1 }], cves: [] })[0], /only_in of AA23-320A/);
  assert.match(listProblems({ advisories: [], cves: [{ ...entry("CVE-2026-0009"), only_in: "a" }] })[0], /only an advisory can have it/);
});

test("git tracks the reviewed list", () => {
  const gi = fs.readFileSync(path.join(ROOT, ".gitignore"), "utf8");
  assert.match(gi, /^!tests\/\.incident-citations\.json$/m, "the .* rule hides the file without this negation");
  assert.ok(findCitations("CVE-2026-0001", CVE).length === 1);
});
});
