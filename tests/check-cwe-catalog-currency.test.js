"use strict";
/**
 * Regression for the CWE catalog currency gate
 * (scripts/check-cwe-catalog-currency.js), against a synthetic CWE list so no
 * network is needed. Pins reading the list out of the zip file MITRE
 * publishes, reading names, abstractions, views and ranks out of the XML, each
 * problem class checkCatalog reports, and the exit code, cache and download
 * behavior of the script itself.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const zlib = require("node:zlib");
const { spawnSync } = require("node:child_process");

const { readXmlFromZip, parseRelease, topLists, findDivergences, checkCatalog, readRelease } =
  require(path.resolve(__dirname, "..", "scripts", "check-cwe-catalog-currency.js"));

const FIXTURE = `<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog Name="CWE" Version="9.1" Date="2031-02-03" xmlns="http://cwe.mitre.org/cwe-8">
  <Weaknesses>
    <!-- <Weakness ID="999" Name="Inside A Comment" Abstraction="Base" Status="Draft"></Weakness> -->
    <Weakness ID="10" Name="Improper Handling of &lt;Tags&gt; &amp; Text" Abstraction="Class" Structure="Simple" Status="Stable">
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="30" View_ID="1000" Ordinal="Primary"/>
      </Related_Weaknesses>
    </Weakness>
    <Weakness ID="11" Name="Missing Check" Abstraction="Base" Structure="Simple" Status="Draft">
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="10" View_ID="1000" Ordinal="Primary">
          <Rationale>A relationship can have content.</Rationale>
        </Related_Weakness>
        <Related_Weakness Nature="CanPrecede" CWE_ID="10" View_ID="1003"/>
      </Related_Weaknesses>
    </Weakness>
    <Weakness ID="12" Name="DEPRECATED: Old Weakness" Abstraction="Base" Structure="Simple" Status="Deprecated"></Weakness>
    <Weakness ID="30" Name="Top Weakness" Abstraction="Pillar" Structure="Simple" Status="Stable"></Weakness>
  </Weaknesses>
  <Groupings>
    <Grouping ID="20" Name="A Grouping" Status="Draft">
      <Relationships>
        <Has_Member CWE_ID="11" View_ID="699"/>
      </Relationships>
    </Grouping>
  </Groupings>
  <Views>
    <View ID="699" Name="Development View" Type="Graph" Status="Draft">
      <Members><Has_Member CWE_ID="20" View_ID="699"/></Members>
    </View>
    <View ID="1000" Name="Full Tree" Type="Graph" Status="Draft">
      <Members><Has_Member CWE_ID="30" View_ID="1000"/></Members>
    </View>
    <View ID="1003" Name="Mapping View" Type="Graph" Status="Draft">
      <Members><Has_Member CWE_ID="10" View_ID="1003"/></Members>
    </View>
    <View ID="1448" Name="AI View" Type="Graph" Status="Draft"></View>
    <View ID="1500" Name="Weaknesses in the 2030 CWE Top 25 Most Dangerous Software Weaknesses" Type="Graph" Status="Draft">
      <Members>
        <Has_Member CWE_ID="11" View_ID="1500"/>
        <Has_Member CWE_ID="10" View_ID="1500"/>
      </Members>
    </View>
    <View ID="2000" Name="Comprehensive Dictionary" Type="Implicit" Status="Draft"></View>
    <View ID="677" Name="Base Weaknesses" Type="Implicit" Status="Draft"></View>
  </Views>
</Weakness_Catalog>
`;

const release = parseRelease(FIXTURE);

// Builds a zip archive that holds one deflated file.
function zipOf(name, text, { crc } = {}) {
  const data = Buffer.from(text, "utf8");
  const packed = zlib.deflateRawSync(data);
  const file = Buffer.from(name, "utf8");
  const sum = crc === undefined ? zlib.crc32(data) : crc;
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(8, 8);
  local.writeUInt32LE(sum, 14);
  local.writeUInt32LE(packed.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(file.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(8, 10);
  central.writeUInt32LE(sum, 16);
  central.writeUInt32LE(packed.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(file.length, 28);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + file.length, 12);
  end.writeUInt32LE(local.length + file.length + packed.length, 16);
  return Buffer.concat([local, file, packed, central, file, end]);
}

const TOP_2030 = "Weaknesses in the 2030 CWE Top 25 Most Dangerous Software Weaknesses";

function catalogOf(entries = {}, meta = {}) {
  return {
    _meta: {
      cwe_version: "9.1",
      cwe_version_release_date: "2031-02-03",
      view_research: "CWE View 1000 (Full Tree)",
      view_general: "CWE View 1003 (Mapping View)",
      view_ai_ml: "CWE View 1448 (AI View)",
      view_top_25_2030: `CWE View 1500 (${TOP_2030})`,
      ...meta,
    },
    "CWE-10": {
      id: "CWE-10", name: "Improper Handling of <Tags> & Text", abstraction: "Class",
      top_25_rank_2030: 2, view_memberships: ["CWE-1000", "CWE-1003", "CWE-1500"],
    },
    "CWE-11": {
      id: "CWE-11", name: "Missing Check", abstraction: "Base",
      top_25_rank_2030: 1, view_memberships: ["CWE-1000", "CWE-1500", "CWE-2000"],
    },
    ...entries,
  };
}

const check = (catalog, baseline = null) => checkCatalog(catalog, release, baseline, "9.1", "tests/b.json").problems;
const with11 = (change) => catalogOf({ "CWE-11": { ...catalogOf()["CWE-11"], ...change } });

test("an id that a tracked Top 25 list ranks must be in the catalog", () => {
  const catalog = catalogOf();
  delete catalog["CWE-11"];
  assert.deepEqual(check(catalog), ["CWE-11 has rank 1 in the 2030 CWE Top 25, and the catalog has no entry for it"]);
});

test("parseRelease reads the version, the date and every entry outside comments", () => {
  assert.equal(release.version, "9.1");
  assert.equal(release.date, "2031-02-03");
  assert.deepEqual([...release.entries.keys()], [
    "CWE-10", "CWE-11", "CWE-12", "CWE-30", "CWE-20",
    "CWE-699", "CWE-1000", "CWE-1003", "CWE-1448", "CWE-1500", "CWE-2000", "CWE-677",
  ]);
  assert.equal(release.entries.get("CWE-10").name, "Improper Handling of <Tags> & Text");
  assert.equal(release.entries.get("CWE-10").abstraction, "Class");
  assert.equal(release.entries.get("CWE-20").kind, "grouping");
  assert.equal(release.entries.get("CWE-1000").kind, "view");
});

test("parseRelease reads a list that names its groupings Category", () => {
  const older = parseRelease(FIXTURE.replace("<Grouping ", "<Category ").replace("</Grouping>", "</Category>"));
  assert.equal(older.entries.get("CWE-20").kind, "grouping");
  assert.ok(older.memberOf.get("CWE-11").has("CWE-699"));
});

test("a weakness belongs to a view through a parent, a view list or a grouping", () => {
  assert.deepEqual([...release.memberOf.get("CWE-11")].sort(), ["CWE-1000", "CWE-1500", "CWE-699"],
    "a relationship with content counts, and a CanPrecede relationship does not");
  assert.ok(release.memberOf.get("CWE-10").has("CWE-1003"));
  assert.ok(release.memberOf.get("CWE-20").has("CWE-699"));
});

test("a truncated list is an error", () => {
  assert.throws(() => parseRelease(FIXTURE.slice(0, FIXTURE.indexOf("<Views>"))), /not a complete CWE list/);
  assert.throws(() => parseRelease("<html></html>"), /not a complete CWE list/);
});

test("topLists reads the rank order of each Top 25 view", () => {
  const lists = topLists(release);
  assert.deepEqual([...lists.keys()], ["2030"]);
  assert.deepEqual(lists.get("2030"), ["CWE-11", "CWE-10"]);
});

test("readXmlFromZip returns the one .xml file", () => {
  assert.equal(readXmlFromZip(zipOf("cwec_v9.1.xml", FIXTURE)).toString("utf8"), FIXTURE);
});

test("readXmlFromZip rejects a damaged, truncated or unexpected archive", () => {
  const good = zipOf("cwec_v9.1.xml", FIXTURE);
  assert.throws(() => readXmlFromZip(good.subarray(0, good.length - 30)), /not a complete zip archive/);
  assert.throws(() => readXmlFromZip(Buffer.from("<html>not a zip</html>")), /not a complete zip archive/);
  assert.throws(() => readXmlFromZip(zipOf("cwec_v9.1.xml", FIXTURE, { crc: 1 })), /recorded size and checksum/);
  assert.throws(() => readXmlFromZip(zipOf("readme.txt", FIXTURE)), /holds 0 \.xml files/);
});

test("readRelease rejects a file of another version and a list with no weaknesses", () => {
  const zip = zipOf("cwec_v9.1.xml", FIXTURE);
  assert.equal(readRelease(zip, "9.1").version, "9.1");
  assert.throws(() => readRelease(zip, "9.2"), /holds CWE 9\.1, not CWE 9\.2/);
  const empty = '<Weakness_Catalog Version="9.1" Date="2031-02-03"></Weakness_Catalog>';
  assert.throws(() => readRelease(zipOf("cwec_v9.1.xml", empty), "9.1"), /lists no weaknesses/);
});

test("a clean catalog produces no problems", () => {
  const r = checkCatalog(catalogOf(), release, null, "9.1");
  assert.deepEqual(r.problems, []);
  assert.equal(r.checked, 2);
});

test("an empty catalog fails", () => {
  const { _meta } = catalogOf();
  assert.deepEqual(check({ _meta }), [
    "CWE-11 has rank 1 in the 2030 CWE Top 25, and the catalog has no entry for it",
    "CWE-10 has rank 2 in the 2030 CWE Top 25, and the catalog has no entry for it",
    "the catalog has no entries",
  ]);
});

test("the gate fails on a wrong name, including a change of case or an added common name", () => {
  for (const name of ["Missing check", "Missing Check ('Common Name')", ""]) {
    const problems = check(with11({ name }));
    assert.equal(problems.length, 1, name);
    assert.equal(problems[0], `CWE-11 is named ${JSON.stringify(name)}; CWE 9.1 names it "Missing Check"`);
  }
});

test("the gate fails on a wrong abstraction", () => {
  assert.deepEqual(check(with11({ abstraction: "Class" })),
    ['CWE-11 has abstraction "Class"; CWE 9.1 gives "Base"']);
});

const withGrouping = (abstraction) => catalogOf({
  "CWE-20": { id: "CWE-20", name: "A Grouping", abstraction, top_25_rank_2030: null, view_memberships: ["CWE-699"] },
});

test("a grouping has the abstraction Grouping", () => {
  const baseline = { grouping_ids: ["CWE-20"] };
  assert.deepEqual(check(withGrouping("Grouping"), baseline), []);
  assert.deepEqual(check(withGrouping("Category"), baseline), ['CWE-20 has abstraction "Category"; CWE 9.1 gives "Grouping"']);
});

test("the gate fails on a grouping unless the baseline records it", () => {
  assert.deepEqual(check(withGrouping("Grouping")), ['CWE-20 ("A Grouping") is a grouping, not a weakness, in CWE 9.1']);
  assert.deepEqual(check(withGrouping("Grouping"), { grouping_ids: ["CWE-20"] }), []);
  assert.deepEqual(check(catalogOf(), { grouping_ids: ["CWE-20"] }),
    ["CWE-20 is recorded as a grouping in the catalog, which is no longer the case; remove it from tests/b.json"]);
});

test("the gate fails on an absent id and on the id of a view", () => {
  const entry = (id) => ({ id, name: "Full Tree", abstraction: "Base", top_25_rank_2030: null, view_memberships: [] });
  assert.deepEqual(check(catalogOf({ "CWE-77777": entry("CWE-77777") })),
    ['CWE-77777 ("Full Tree") does not exist in CWE 9.1']);
  assert.deepEqual(check(catalogOf({ "CWE-1000": entry("CWE-1000") })),
    ['CWE-1000 ("Full Tree") is the view "Full Tree" in CWE 9.1']);
});

test("the gate fails on a key that differs from the entry id", () => {
  const problems = check(with11({ id: "CWE-10" }));
  assert.equal(problems.length, 1);
  assert.match(problems[0], /^CWE-11 has id "CWE-10"/);
});

test("the gate fails on a deprecated id unless the baseline records it", () => {
  const catalog = catalogOf({
    "CWE-12": { id: "CWE-12", name: "DEPRECATED: Old Weakness", abstraction: "Base", top_25_rank_2030: null, view_memberships: ["CWE-2000"] },
  });
  assert.deepEqual(check(catalog), ['CWE-12 ("DEPRECATED: Old Weakness") is deprecated in CWE 9.1']);
  assert.deepEqual(check(catalog, { deprecated_ids: ["CWE-12"] }), []);
});

test("the gate fails on a wrong, missing or invented Top 25 rank", () => {
  for (const rank of [2, null, "1"]) {
    assert.deepEqual(check(with11({ top_25_rank_2030: rank })),
      [`CWE-11 has top_25_rank_2030 ${JSON.stringify(rank)}; the release gives 1`]);
  }
  assert.deepEqual(check(with11({ top_25_rank_2030: undefined })), ["CWE-11 has no top_25_rank_2030; the release gives 1"]);
  const invented = check(with11({ top_25_rank_2031: null }));
  assert.ok(invented.includes("entries carry top_25_rank_2031, and the release has no 2031 CWE Top 25 view"));
});

test("the gate fails when every entry lacks the rank of a tracked year", () => {
  const catalog = catalogOf({
    "CWE-30": { id: "CWE-30", name: "Top Weakness", abstraction: "Pillar", view_memberships: ["CWE-1000"] },
  });
  delete catalog["CWE-10"].top_25_rank_2030;
  delete catalog["CWE-11"].top_25_rank_2030;
  assert.deepEqual(check(catalog), [
    "CWE-10 has no top_25_rank_2030; the release gives 2",
    "CWE-11 has no top_25_rank_2030; the release gives 1",
    "CWE-30 has no top_25_rank_2030; the release gives null",
  ]);
});

test("the gate fails when a required _meta view field is absent or names another view", () => {
  for (const [field, view] of [["view_general", "CWE-1003"], ["view_research", "CWE-1000"], ["view_ai_ml", "CWE-1448"]]) {
    const catalog = catalogOf();
    delete catalog._meta[field];
    assert.deepEqual(check(catalog), [`_meta.${field} is undefined; it must name ${view}`]);
  }
  assert.deepEqual(check(catalogOf({}, { view_ai_ml: "CWE View 1000 (Full Tree)" })),
    ['_meta.view_ai_ml is "CWE View 1000 (Full Tree)"; it must name CWE-1448']);
});

test("the gate fails when no _meta field names the newest Top 25 view, or one that entries have ranks for", () => {
  const untracked = (catalog) => { delete catalog._meta.view_top_25_2030; return catalog; };
  const problem = "no _meta.view_* field names CWE-1500, the 2030 CWE Top 25 view";
  assert.deepEqual(check(untracked(catalogOf())), [problem]);

  const bare = untracked(catalogOf());
  delete bare["CWE-10"].top_25_rank_2030;
  delete bare["CWE-11"].top_25_rank_2030;
  assert.deepEqual(check(bare), [problem]);

  const newer = parseRelease(FIXTURE.replace('<View ID="2000"',
    '<View ID="1600" Name="Weaknesses in the 2031 CWE Top 25 Most Dangerous Software Weaknesses" Type="Graph" Status="Draft"></View>\n    <View ID="2000"'));
  assert.deepEqual(checkCatalog(bare, newer, null, "9.1").problems,
    ["no _meta.view_* field names CWE-1600, the 2031 CWE Top 25 view"], "an older year without ranks can be left out");
  assert.deepEqual(checkCatalog(untracked(catalogOf()), newer, null, "9.1").problems,
    [problem, "no _meta.view_* field names CWE-1600, the 2031 CWE Top 25 view"]);
});

test("the gate fails when the release has no Top 25 view it can read", () => {
  const renamed = parseRelease(FIXTURE.replace(TOP_2030, "Most Dangerous Weaknesses"));
  const problems = checkCatalog(catalogOf(), renamed, null, "9.1").problems;
  assert.ok(problems.includes("the release has no CWE Top 25 view that this check can read, so the ranks cannot be checked"));
});

test("the gate fails when a Top 25 view has no members or lists an id twice", () => {
  const problem = "the 2030 CWE Top 25 view of the release is empty or lists an id twice, so its ranks cannot be checked";
  const noMembers = parseRelease(FIXTURE.replace(/<Has_Member CWE_ID="1[01]" View_ID="1500"\/>/g, ""));
  const unranked = catalogOf();
  delete unranked["CWE-10"].top_25_rank_2030;
  delete unranked["CWE-11"].top_25_rank_2030;
  for (const catalog of [catalogOf(), unranked]) {
    assert.ok(checkCatalog(catalog, noMembers, null, "9.1").problems.includes(problem));
  }
  const repeated = parseRelease(FIXTURE.replace('<Has_Member CWE_ID="10" View_ID="1500"/>', '<Has_Member CWE_ID="11" View_ID="1500"/>'));
  assert.ok(checkCatalog(catalogOf(), repeated, null, "9.1").problems.includes(problem));
});

test("the gate fails on a view the id is not in, and on a missing tracked view", () => {
  assert.deepEqual(check(with11({ view_memberships: ["CWE-1000", "CWE-1500", "CWE-1003"] })),
    ["CWE-11 lists CWE-1003 in view_memberships; the release does not put it in that view"]);
  assert.deepEqual(check(with11({ view_memberships: ["CWE-699", "CWE-1500"] })),
    ["CWE-11 belongs to CWE-1000 in the release, but view_memberships does not list it"]);
  assert.match(check(with11({ view_memberships: ["CWE-1000", "CWE-20"] })).join(), /lists CWE-20 in view_memberships, which is not a view/);
  assert.match(check(with11({ view_memberships: ["CWE-1000", "CWE-677"] })).join(), /does not enumerate the members of that view/);
  assert.deepEqual(check(with11({ view_memberships: undefined })), ["CWE-11 has no view_memberships list"]);
});

test("the gate fails on a wrong release date and on a wrong view in _meta", () => {
  assert.deepEqual(check(catalogOf({}, { cwe_version_release_date: "2031-02-04" })),
    ['_meta.cwe_version_release_date is "2031-02-04"; CWE 9.1 is dated "2031-02-03"']);
  assert.match(check(catalogOf({}, { view_research: "CWE View 1000 (Old Tree)" })).join(), /_meta\.view_research names CWE-1000 "Old Tree"; the release names it "Full Tree"/);
  assert.match(check(catalogOf({}, { view_ai_ml: "CWE View 4444 (None)" })).join(), /_meta\.view_ai_ml names CWE-4444, which is not a view/);
  assert.match(check(catalogOf({}, { view_ai_ml: "1003" })).join(), /write it as "CWE View <number> \(<name>\)"/);
});

test("a recorded divergence is allowed for that value only", () => {
  const baseline = { names: { "CWE-11": "Absent Check" }, abstractions: { "CWE-11": "Class" } };
  assert.deepEqual(check(with11({ name: "Absent Check", abstraction: "Class" }), baseline), []);
  assert.equal(check(with11({ name: "No Check", abstraction: "Class" }), baseline).length, 2,
    "a different wrong name fails, and the stale record is reported");
});

test("a recorded divergence that has been repaired is an error", () => {
  const problems = check(catalogOf(), {
    names: { "CWE-11": "Absent Check" },
    abstractions: { "CWE-10": "Base" },
    missing_ids: ["CWE-77777"],
    deprecated_ids: ["CWE-12"],
  });
  assert.equal(problems.length, 4);
  assert.ok(problems.includes("CWE-11 is recorded as a name divergence, which is no longer the case; remove it from tests/b.json"));
  assert.ok(problems.some((p) => /CWE-10 is recorded as an abstraction divergence/.test(p)));
  assert.ok(problems.some((p) => /CWE-77777 is recorded as absent/.test(p)));
  assert.ok(problems.some((p) => /CWE-12 is recorded as a deprecated id/.test(p)));
});

test("underscore keys are not checked", () => {
  assert.deepEqual(findDivergences(catalogOf(), release).ids, ["CWE-10", "CWE-11"]);
});

// Replaces https.get in the child process. SERVE_STATUS and SERVE_FILE give the
// response; without SERVE_FILE every request fails as it does with no network.
// Each requested URL is appended to REQUEST_LOG.
const HTTPS_STUB = `"use strict";
const { EventEmitter } = require("node:events");
const { Readable } = require("node:stream");
const fs = require("node:fs");
require("node:https").get = (url, options, onResponse) => {
  fs.appendFileSync(process.env.REQUEST_LOG, url + "\\n");
  const req = new EventEmitter();
  req.setTimeout = () => req;
  req.destroy = (e) => { if (e) req.emit("error", e); return req; };
  setImmediate(() => {
    if (!process.env.SERVE_FILE) return req.emit("error", new Error("getaddrinfo ENOTFOUND cwe.mitre.org"));
    const res = Readable.from([fs.readFileSync(process.env.SERVE_FILE)]);
    res.statusCode = Number(process.env.SERVE_STATUS || 200);
    res.headers = {};
    onResponse(res);
  });
  return req;
};
`;

// Runs a copy of the script in a temporary project. cache and serve are the
// bytes of the cached file and of the download; null means there is none.
function runGate(t, { catalog = catalogOf(), baseline = {}, cache = null, serve = null, status = 200, args = [] } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "cwe-gate-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const at = (...parts) => path.join(root, ...parts);
  for (const dir of ["scripts", "data", "tests"]) fs.mkdirSync(at(dir));
  const script = at("scripts", "check-cwe-catalog-currency.js");
  fs.copyFileSync(path.resolve(__dirname, "..", "scripts", "check-cwe-catalog-currency.js"), script);
  fs.writeFileSync(at("data", "cwe-catalog.json"), JSON.stringify(catalog));
  fs.writeFileSync(at("tests", ".cwe-divergence-baseline.json"), typeof baseline === "string" ? baseline : JSON.stringify(baseline));
  fs.writeFileSync(at("stub.js"), HTTPS_STUB);
  fs.writeFileSync(at("requests.log"), "");
  const cached = at(".cache", "upstream", "cwe", "cwec_v9.1.xml.zip");
  if (cache) {
    fs.mkdirSync(path.dirname(cached), { recursive: true });
    fs.writeFileSync(cached, cache);
  }
  if (serve) fs.writeFileSync(at("download.zip"), serve);
  const r = spawnSync(process.execPath, ["-r", at("stub.js"), script, ...args], {
    encoding: "utf8",
    timeout: 60000,
    env: { ...process.env, REQUEST_LOG: at("requests.log"), SERVE_FILE: serve ? at("download.zip") : "", SERVE_STATUS: String(status) },
  });
  return {
    status: r.status,
    stdout: r.stdout,
    stderr: r.stderr,
    requests: fs.readFileSync(at("requests.log"), "utf8").split("\n").filter(Boolean),
    cached: fs.existsSync(cached) ? fs.readFileSync(cached) : null,
  };
}

const GOOD_ZIP = zipOf("cwec_v9.1.xml", FIXTURE);
const RELEASE_URL = "https://cwe.mitre.org/data/xml/cwec_v9.1.xml.zip";

test("the script exits 0 on a clean catalog and reads a good cache without a request", (t) => {
  const r = runGate(t, { cache: GOOD_ZIP });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /CWE 9\.1 \(cache\)/);
  assert.match(r.stdout, /PASS/);
  assert.deepEqual(r.requests, []);
});

test("the script downloads the pinned release once and caches it", (t) => {
  const r = runGate(t, { serve: GOOD_ZIP });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /CWE 9\.1 \(network\)/);
  assert.deepEqual(r.requests, [RELEASE_URL]);
  assert.ok(r.cached && r.cached.equals(GOOD_ZIP), "the cache holds the downloaded bytes");
});

test("the script exits 1 on a wrong name", (t) => {
  const r = runGate(t, { catalog: with11({ name: "Absent Check" }), cache: GOOD_ZIP });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /FAIL: 1 problem\(s\)/);
  assert.match(r.stderr, /CWE-11 is named "Absent Check"; CWE 9\.1 names it "Missing Check"/);
  assert.doesNotMatch(r.stdout, /PASS/);
});

test("the script applies the baseline file, and exits 1 when it cannot read it", (t) => {
  const catalog = withGrouping("Grouping");
  assert.equal(runGate(t, { catalog, cache: GOOD_ZIP }).status, 1);
  const recorded = runGate(t, { catalog, cache: GOOD_ZIP, baseline: { grouping_ids: ["CWE-20"] } });
  assert.equal(recorded.status, 0, recorded.stderr);
  const broken = runGate(t, { cache: GOOD_ZIP, baseline: "{" });
  assert.equal(broken.status, 1);
  assert.match(broken.stderr, /cannot read the baseline/);
});

test("the script exits 1 when the catalog has no pin", (t) => {
  const r = runGate(t, { catalog: catalogOf({}, { cwe_version: undefined }), cache: GOOD_ZIP });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /has no _meta\.cwe_version/);
});

test("the script exits 2 with no cache and no network", (t) => {
  const r = runGate(t);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /COULD NOT VERIFY: getaddrinfo ENOTFOUND/);
  assert.doesNotMatch(r.stdout, /PASS/);
  assert.deepEqual(r.requests, [RELEASE_URL]);
});

test("a damaged cache exits 2 without a network, and is replaced with one", (t) => {
  const damaged = GOOD_ZIP.subarray(0, GOOD_ZIP.length - 30);
  const offline = runGate(t, { cache: damaged });
  assert.equal(offline.status, 2);
  assert.match(offline.stderr, /COULD NOT VERIFY/);
  const online = runGate(t, { cache: damaged, serve: GOOD_ZIP });
  assert.equal(online.status, 0, online.stderr);
  assert.ok(online.cached.equals(GOOD_ZIP));
});

test("the script exits 2 on a download it cannot use, and does not cache it", (t) => {
  const other = zipOf("cwec_v9.1.xml", FIXTURE.replace('Version="9.1"', 'Version="9.0"'));
  for (const [options, message] of [
    [{ serve: GOOD_ZIP, status: 404 }, /COULD NOT VERIFY: HTTP 404/],
    [{ serve: Buffer.from("<html>not a zip</html>") }, /COULD NOT VERIFY: the file is not a complete zip archive/],
    [{ serve: other }, /COULD NOT VERIFY: the file holds CWE 9\.0, not CWE 9\.1/],
  ]) {
    const r = runGate(t, options);
    assert.equal(r.status, 2, String(message));
    assert.match(r.stderr, message);
    assert.equal(r.cached, null);
  }
});

test("--json prints one JSON object that lists the problems", (t) => {
  const clean = runGate(t, { cache: GOOD_ZIP, args: ["--json"] });
  assert.equal(clean.status, 0, clean.stderr);
  assert.equal(JSON.parse(clean.stdout).ok, true);
  const bad = runGate(t, { catalog: with11({ name: "Absent Check" }), cache: GOOD_ZIP, args: ["--json"] });
  assert.equal(bad.status, 1);
  const out = JSON.parse(bad.stdout);
  assert.equal(out.ok, false);
  assert.deepEqual(out.problems, ['CWE-11 is named "Absent Check"; CWE 9.1 names it "Missing Check"']);
});

test("the divergence baseline ships and names the pin it was taken against", () => {
  const p = path.resolve(__dirname, ".cwe-divergence-baseline.json");
  assert.ok(fs.existsSync(p), "tests/.cwe-divergence-baseline.json must ship (see the .gitignore negation)");
  const b = JSON.parse(fs.readFileSync(p, "utf8"));
  const catalog = JSON.parse(fs.readFileSync(path.resolve(__dirname, "..", "data", "cwe-catalog.json"), "utf8"));
  assert.equal(b.pinned_release, catalog._meta.cwe_version);
  for (const field of ["names", "abstractions"]) {
    assert.equal(Object.prototype.toString.call(b[field]), "[object Object]", field);
    for (const id of Object.keys(b[field])) assert.ok(catalog[id], `${field} records ${id}, which the catalog does not have`);
  }
  for (const field of ["missing_ids", "deprecated_ids", "grouping_ids"]) {
    assert.ok(Array.isArray(b[field]), field);
    for (const id of b[field]) assert.ok(catalog[id], `${field} records ${id}, which the catalog does not have`);
  }
});
