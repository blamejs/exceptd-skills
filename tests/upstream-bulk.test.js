"use strict";
/**
 * lib/upstream-bulk.js reads NVD yearly feeds and the EPSS CSV, and
 * lib/prefetch.js stores what it reads as the per-CVE cache files. Runs against
 * synthetic files, so no network is needed.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const zlib = require("node:zlib");

const ROOT = path.resolve(__dirname, "..");
const { feedYear, RecordSplitter, readNvdFeed, download, loadNvdRecords, loadEpssRows } = require(path.join(ROOT, "lib", "upstream-bulk.js"));
const { SOURCES, prefetch } = require(path.join(ROOT, "lib", "prefetch.js"));
const { readCachedJson } = require(path.join(ROOT, "lib", "refresh-external.js"));

const record = (id) => ({ id, vulnStatus: "Analyzed", descriptions: [{ lang: "en", value: 'A "quoted" brace } and { in text, and a ] bracket.' }] });
const feedText = (records) => JSON.stringify({ format: "NVD_CVE", vulnerabilities: records.map((cve) => ({ cve })) }, null, 1);
const CSV = "#model_version:v2026.06.15,score_date:2026-12-13T12:00:20Z\ncve,epss,percentile\nCVE-2020-0001,0.5,0.9\nCVE-2020-0002,1e-05,0.01\n";

const QUICK = { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 2 };

function tmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bulk-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("download tries again after a timeout, and not once the retry window has passed", async (t) => {
  const saved = global.fetch;
  const realNow = Date.now;
  t.after(() => { global.fetch = saved; Date.now = realNow; });
  // Seconds that pass during each try, seconds that pass while waiting after it, and the number of tries made.
  for (const [during, after, tries] of [[180, 0, 2], [10, 0, 3], [180, 40, 1], [300, 0, 1]]) {
    let clock = realNow();
    Date.now = () => clock;
    let calls = 0;
    global.fetch = async () => {
      calls++;
      clock += during * 1000;
      setImmediate(() => { clock += after * 1000; });
      throw new DOMException("timed out", "TimeoutError");
    };
    await assert.rejects(download("https://feeds.example/f", path.join(tmpDir(t), "f"), 1000, { maxAttempts: 3, baseDelayMs: 40, maxDelayMs: 40 }), /timed out/);
    assert.equal(calls, tries, `${during}s per try, ${after}s of waiting`);
  }
});

test("feedYear maps ids before 2002 to the 2002 feed and returns null for non-CVE ids", () => {
  assert.equal(feedYear("CVE-1999-0001"), 2002);
  assert.equal(feedYear("CVE-2026-123456"), 2026);
  assert.equal(feedYear("MAL-2026-0001"), null);
});

test("RecordSplitter returns whole records for every chunk size", () => {
  const bytes = Buffer.from(feedText([record("CVE-2020-0001"), record("CVE-2020-0002")]), "utf8");
  for (const size of [1, 7, 64, bytes.length]) {
    const ids = [];
    const s = new RecordSplitter((b) => ids.push(JSON.parse(b.toString("utf8")).cve.id));
    for (let i = 0; i < bytes.length; i += size) s.write(bytes.subarray(i, i + size));
    assert.deepEqual(ids, ["CVE-2020-0001", "CVE-2020-0002"], `chunk size ${size}`);
    assert.equal(s.ended, true);
  }
});

test("readNvdFeed rejects a truncated feed", async (t) => {
  const file = path.join(tmpDir(t), "cut.json");
  const text = feedText([record("CVE-2020-0001"), record("CVE-2020-0002")]);
  fs.writeFileSync(file, text.slice(0, text.length - 40));
  await assert.rejects(readNvdFeed(file, new Set(["CVE-2020-0001"])), /incomplete/);
});

test("loadNvdRecords reads each year's feed and omits ids the feeds do not hold", async (t) => {
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, "nvdcve-2.0-2020.json.gz"), zlib.gzipSync(feedText([record("CVE-2020-0001")])));
  fs.writeFileSync(path.join(dir, "nvdcve-2.0-2021.json"), feedText([record("CVE-2021-0001")]));
  const got = await loadNvdRecords(["CVE-2020-0001", "CVE-2020-9999", "CVE-2021-0001", "MAL-2026-1"], { feedDir: dir });
  assert.deepEqual([...got.keys()], ["CVE-2020-0001", "CVE-2021-0001"]);
  assert.equal(got.get("CVE-2021-0001").vulnStatus, "Analyzed");
  await assert.rejects(loadNvdRecords(["CVE-2019-0001"], { feedDir: dir }), /nvdcve-2\.0-2019\.json is not in/);
});

test("loadEpssRows returns the API row shape with the file's score date", async (t) => {
  const dir = tmpDir(t);
  fs.writeFileSync(path.join(dir, "epss_scores-current.csv.gz"), zlib.gzipSync(CSV));
  const got = await loadEpssRows(["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-9999"], { feedDir: dir });
  assert.equal(got.size, 2);
  assert.deepEqual(got.get("CVE-2020-0001"), { cve: "CVE-2020-0001", epss: "0.5", percentile: "0.9", date: "2026-12-13" });
  assert.equal(Number(got.get("CVE-2020-0002").epss), 0.00001);
});

test("loadEpssRows rejects a file with no score date or a cut-off last line", async (t) => {
  const dir = tmpDir(t);
  const file = path.join(dir, "epss_scores-current.csv");
  fs.writeFileSync(file, "cve,epss,percentile\nCVE-2020-0001,0.5,0.9\n");
  await assert.rejects(loadEpssRows(["CVE-2020-0001"], { feedDir: dir }), /score_date/);
  fs.writeFileSync(file, CSV.slice(0, -4));
  await assert.rejects(loadEpssRows(["CVE-2020-0001"], { feedDir: dir }), /incomplete/);
});

test("the loaders do not fetch under EXCEPTD_AIR_GAP=1", async (t) => {
  const saved = process.env.EXCEPTD_AIR_GAP;
  const savedFetch = global.fetch;
  let calls = 0;
  global.fetch = async () => { calls++; throw new Error("network used"); };
  process.env.EXCEPTD_AIR_GAP = "1";
  try {
    await assert.rejects(loadEpssRows(["CVE-2020-0001"], { cacheDir: tmpDir(t) }), /EXCEPTD_AIR_GAP=1/);
    await assert.rejects(loadNvdRecords(["CVE-2020-0001"], { cacheDir: tmpDir(t) }), /EXCEPTD_AIR_GAP=1/);
  } finally {
    global.fetch = savedFetch;
    if (saved === undefined) delete process.env.EXCEPTD_AIR_GAP; else process.env.EXCEPTD_AIR_GAP = saved;
  }
  assert.equal(calls, 0);
});

test("download reuses a fresh file, and a failed fetch leaves the cached file as it was", async (t) => {
  const dest = path.join(tmpDir(t), "feed.bin");
  const savedFetch = global.fetch;
  let calls = 0;
  try {
    global.fetch = async () => { calls++; return new Response("one"); };
    await download("https://example.test/feed.bin", dest, 60_000);
    await download("https://example.test/feed.bin", dest, 60_000);
    assert.equal(calls, 1);
    assert.equal(fs.readFileSync(dest, "utf8"), "one");
    fs.utimesSync(dest, 1, 1);

    let canceled = 0;
    global.fetch = async () => { calls++; return new Response(new ReadableStream({ cancel() { canceled++; } }), { status: 503 }); };
    await assert.rejects(download("https://example.test/feed.bin", dest, 0, QUICK), /HTTP 503/);
    assert.equal(canceled, QUICK.maxAttempts, "the body of every failed response is released");
    assert.equal(calls, 1 + QUICK.maxAttempts);
    global.fetch = async () => { calls++; return new Response("gone", { status: 404 }); };
    await assert.rejects(download("https://example.test/feed.bin", dest, 0, QUICK), /HTTP 404/);
    assert.equal(calls, 2 + QUICK.maxAttempts, "a missing file is not requested again");
    global.fetch = async () => new Response(new ReadableStream({
      start(c) { c.enqueue(new TextEncoder().encode("tw")); },
      pull(c) { c.error(new Error("connection lost")); },
    }));
    await assert.rejects(download("https://example.test/feed.bin", dest, 0, QUICK));
    assert.equal(fs.readFileSync(dest, "utf8"), "one");
    assert.deepEqual(fs.readdirSync(path.dirname(dest)), ["feed.bin"]);
  } finally {
    global.fetch = savedFetch;
  }
});

test("download retries a server error and a lost connection", async (t) => {
  const dest = path.join(tmpDir(t), "feed.bin");
  const savedFetch = global.fetch;
  const answers = [
    () => new Response("down", { status: 503 }),
    () => { throw new TypeError("fetch failed"); },
    () => new Response("two"),
  ];
  try {
    global.fetch = async () => answers.shift()();
    await download("https://example.test/feed.bin", dest, 0, QUICK);
    assert.equal(fs.readFileSync(dest, "utf8"), "two");
    assert.equal(answers.length, 0);
  } finally {
    global.fetch = savedFetch;
  }
});

test("a local file error is not retried, and missing local feeds do not hide the ones that exist", async (t) => {
  const dir = tmpDir(t);
  const savedFetch = global.fetch;
  let calls = 0;
  try {
    global.fetch = async () => { calls++; throw Object.assign(new Error("disk full"), { code: "ENOSPC", syscall: "write" }); };
    await assert.rejects(download("https://example.test/feed.bin", path.join(dir, "feed.bin"), 0, QUICK), /disk full/);
    assert.equal(calls, 1);
  } finally {
    global.fetch = savedFetch;
  }
  fs.writeFileSync(path.join(dir, "nvdcve-2.0-2023.json"), feedText([record("CVE-2023-0001")]));
  const failed = [];
  const ids = ["CVE-2019-0001", "CVE-2020-0001", "CVE-2021-0001", "CVE-2022-0001", "CVE-2023-0001"];
  const got = await loadNvdRecords(ids, { feedDir: dir, onFeedError: (name) => failed.push(name) });
  assert.deepEqual([[...got.keys()], failed.length], [["CVE-2023-0001"], 4]);
});

test("a feed that fails leaves out only its own ids", async (t) => {
  const savedFetch = global.fetch;
  const ids = ["CVE-2020-0001", "CVE-2021-0001", "CVE-2022-0001", "CVE-2023-0001"];
  const load = async (broken, cached = []) => {
    const failed = [];
    const read = [];
    const cacheDir = tmpDir(t);
    for (const y of cached) fs.writeFileSync(path.join(cacheDir, `nvdcve-2.0-${y}.json.gz`), zlib.gzipSync(JSON.stringify({ vulnerabilities: [{ cve: { id: `CVE-${y}-0001` } }] })));
    global.fetch = async (url) => {
      const year = /2\.0-(\d{4})\.json/.exec(String(url))[1];
      if (broken.includes(year)) return new Response("down", { status: 503 });
      return new Response(zlib.gzipSync(JSON.stringify({ vulnerabilities: [{ cve: { id: `CVE-${year}-0001` } }] })));
    };
    const got = await loadNvdRecords(ids, { cacheDir, retry: QUICK, onFeedError: (name) => failed.push(name), onFile: (f) => read.push(f) });
    assert.equal(read.length, got.size, "only a file that was read counts towards the age of the records");
    return { ids: [...got.keys()], failed };
  };
  try {
    for (const [year, rest] of [["2021", ["2020", "2022", "2023"]], ["2020", ["2021", "2022", "2023"]]]) {
      assert.deepEqual(await load([year]), { ids: rest.map((y) => `CVE-${y}-0001`), failed: [`nvdcve-2.0-${year}.json`] });
    }
    await assert.rejects(load(["2020", "2021", "2022"]), /HTTP 503 .*2020/, "three failures in a row end the downloads");
    ids.push("CVE-2024-0001", "CVE-2025-0001");
    const names = (...years) => years.map((y) => `nvdcve-2.0-${y}.json`);
    assert.deepEqual(await load(["2021", "2022", "2023"]), { ids: ["CVE-2020-0001"], failed: names("2021", "2022", "2023", "2024", "2025") });
    assert.deepEqual(await load(["2020", "2022", "2024"], ["2021", "2023"]), { ids: ["CVE-2021-0001", "CVE-2023-0001"], failed: names("2020", "2022", "2024", "2025") },
      "a cached feed between failed downloads does not restart the count");
    assert.deepEqual(await load(["2020", "2021", "2022"], ["2023", "2025"]), { ids: ["CVE-2023-0001", "CVE-2025-0001"], failed: names("2020", "2021", "2022", "2024") },
      "a cached feed is still read after the downloads stop, and does not start them again");
    const unknownAge = await loadNvdRecords(["CVE-2020-0001", "CVE-2023-0001"], {
      cacheDir: tmpDir(t), retry: QUICK, onFeedError: () => {},
      onFile: (f) => { if (f.includes("2020")) throw new Error("the file is gone"); },
    });
    assert.deepEqual([...unknownAge.keys()], ["CVE-2023-0001"], "records of a feed whose age is unknown are not returned");
    const cacheDir = tmpDir(t);
    for (const y of ["2020", "2021", "2022"]) fs.writeFileSync(path.join(cacheDir, `nvdcve-2.0-${y}.json.gz`), "damaged");
    const damaged = [];
    const got = await loadNvdRecords(ids, { cacheDir, retry: QUICK, onFeedError: (name) => damaged.push(name) });
    assert.deepEqual([[...got.keys()], damaged], [["CVE-2023-0001", "CVE-2024-0001", "CVE-2025-0001"], names("2020", "2021", "2022")],
      "damaged files on disk do not stop the downloads");
    ids.length = 1;
    await assert.rejects(load(["2020"]), /HTTP 503/, "a load with no feed read fails");
  } finally {
    global.fetch = savedFetch;
  }
});

// Replaces a source's id list and the network for one prefetch() run.
async function prefetchWith(source, ids, cacheDir, bulkFeedDir) {
  const saved = { ...SOURCES[source] };
  const savedFetch = global.fetch;
  const requested = [];
  SOURCES[source].rate = SOURCES[source].rate_with_key = { tokens: 10_000, windowMs: 1000 };
  SOURCES[source].expand = () => ids.map((id) => ({ id, url: `https://example.test/${id}` }));
  global.fetch = async (url) => {
    requested.push(String(url));
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ data: [] }) };
  };
  try {
    const result = await prefetch({ source, cacheDir, bulkFeedDir, quiet: true, maxAgeMs: 3_600_000 });
    return { result, requested };
  } finally {
    if (!("rate_with_key" in saved)) delete SOURCES[source].rate_with_key;
    Object.assign(SOURCES[source], saved);
    global.fetch = savedFetch;
  }
}

const idList = (n) => Array.from({ length: n }, (_, i) => `CVE-2020-${String(i + 1).padStart(4, "0")}`);
const csvFor = (ids) => `#model_version:v1,score_date:2026-12-13T00:00:00Z\ncve,epss,percentile\n${ids.map((id) => `${id},0.5,0.9\n`).join("")}`;

test("prefetch stores bulk rows as indexed cache files and requests only the ids the file lacks", async (t) => {
  const feeds = tmpDir(t);
  const cache = tmpDir(t);
  const ids = idList(120);
  fs.writeFileSync(path.join(feeds, "epss_scores-current.csv"), csvFor(ids.slice(0, 119)));
  const { result, requested } = await prefetchWith("epss", ids, cache, feeds);
  assert.deepEqual(requested, ["https://example.test/CVE-2020-0120"]);
  assert.equal(result.errors, 0);
  assert.equal(result.by_source.epss.fetched, 120);
  // readCachedJson verifies the index hash, so a mismatch would throw here.
  assert.equal(readCachedJson(cache, "epss", "CVE-2020-0001").data[0].date, "2026-12-13");

  const again = await prefetchWith("epss", ids, cache, feeds);
  assert.equal(again.requested.length, 0);
  assert.equal(again.result.by_source.epss.skipped_fresh, 120);
});

test("prefetch dates entries by when the bulk file was fetched, not when it was read", async (t) => {
  const feeds = tmpDir(t);
  const cache = tmpDir(t);
  const ids = idList(100);
  const file = path.join(feeds, "epss_scores-current.csv");
  fs.writeFileSync(file, csvFor(ids));
  const fetched = new Date(Date.now() - 1_800_000);
  fs.utimesSync(file, fetched, fetched);
  await prefetchWith("epss", ids, cache, feeds);
  const { entries } = JSON.parse(fs.readFileSync(path.join(cache, "_index.json"), "utf8"));
  assert.ok(Math.abs(Date.parse(entries["epss/CVE-2020-0001"].fetched_at) - fetched.getTime()) < 2000);
});

test("prefetch stores NVD records in the per-CVE API's payload shape", async (t) => {
  const feeds = tmpDir(t);
  const cache = tmpDir(t);
  const ids = idList(100);
  fs.writeFileSync(path.join(feeds, "nvdcve-2.0-2020.json.gz"), zlib.gzipSync(feedText(ids.map(record))));
  const { requested } = await prefetchWith("nvd", ids, cache, feeds);
  assert.equal(requested.length, 0);
  assert.equal(readCachedJson(cache, "nvd", "CVE-2020-0100").vulnerabilities[0].cve.id, "CVE-2020-0100");
});

test("prefetch requests every id when the bulk file cannot be read, and for short lists", async (t) => {
  const missing = await prefetchWith("epss", idList(100), tmpDir(t), tmpDir(t));
  assert.equal(missing.requested.length, 100);
  const feeds = tmpDir(t);
  fs.writeFileSync(path.join(feeds, "epss_scores-current.csv"), csvFor(idList(5)));
  const short = await prefetchWith("epss", idList(5), tmpDir(t), feeds);
  assert.equal(short.requested.length, 5);
});
