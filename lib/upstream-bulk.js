"use strict";
/**
 * Reads many CVEs from the publishers' bulk files: one NVD JSON 2.0 feed per
 * publication year, and one FIRST EPSS CSV holding every scored CVE. The per-CVE
 * APIs need one rate-limited request for each id.
 *
 * Feeds are cached under `cacheDir` and reused for `maxAgeMs`. With `feedDir`
 * they are read from that directory and nothing is fetched. Both loaders refuse
 * to fetch under EXCEPTD_AIR_GAP=1.
 */

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { Readable } = require("stream");
const { pipeline } = require("stream/promises");
const { renameWithRetry } = require("./fs-atomic.js");
const { withRetry, isRetryable } = require("../vendor/blamejs/retry.js");

const NVD_FEED_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0/";
const EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const EPSS_FILE = "epss_scores-current.csv";
const USER_AGENT = "exceptd-security/bulk-feeds (+https://exceptd.com)";
const FETCH_TIMEOUT_MS = 180_000;
// A failed download is not tried again once this much time has passed since the
// first try. One request that times out is still tried again.
const RETRY_WINDOW_MS = FETCH_TIMEOUT_MS + 30_000;
const DOWNLOAD_RETRY =Object.freeze({ maxAttempts: 5, baseDelayMs: 3_000, maxDelayMs: 30_000 });
// No more feeds are downloaded once this many fail in a row.
const FAILED_FEEDS_LIMIT = 3;
const DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const FIRST_FEED_YEAR = 2002;
const CVE_ID = /^CVE-(\d{4})-\d{4,}$/;

// The feed year for a CVE id, or null for any other id. CVEs numbered before
// 2002 are published in the 2002 feed.
function feedYear(id) {
  const m = CVE_ID.exec(id);
  return m ? Math.max(FIRST_FEED_YEAR, Number(m[1])) : null;
}

/**
 * Splits the objects of a feed's top-level "vulnerabilities" array out of a byte
 * stream. The larger yearly feeds exceed the maximum string length, so a feed is
 * never held as one string.
 */
class RecordSplitter {
  constructor(onRecord) {
    this.onRecord = onRecord;
    this.head = Buffer.alloc(0);
    this.started = false;
    this.ended = false;
    this.depth = 0;
    this.inString = false;
    this.escaped = false;
    this.parts = [];
  }

  write(chunk) {
    if (this.ended) return;
    let buf = chunk;
    if (!this.started) {
      buf = this.head.length ? Buffer.concat([this.head, chunk]) : chunk;
      const key = buf.indexOf('"vulnerabilities"');
      const open = key < 0 ? -1 : buf.indexOf("[", key);
      if (open < 0) { this.head = buf; return; }
      this.started = true;
      this.head = Buffer.alloc(0);
      buf = buf.subarray(open + 1);
    }
    let from = this.depth > 0 ? 0 : -1;
    for (let i = 0; i < buf.length; i++) {
      const c = buf[i];
      if (this.inString) {
        if (this.escaped) this.escaped = false;
        else if (c === 0x5c) this.escaped = true;
        else if (c === 0x22) this.inString = false;
      } else if (c === 0x22) {
        this.inString = true;
      } else if (c === 0x7b) {
        if (this.depth++ === 0) from = i;
      } else if (c === 0x7d) {
        if (--this.depth === 0) {
          this.parts.push(buf.subarray(from, i + 1));
          this.onRecord(Buffer.concat(this.parts));
          this.parts = [];
          from = -1;
        }
      } else if (c === 0x5d && this.depth === 0) {
        this.ended = true;
        return;
      }
    }
    if (this.depth > 0) this.parts.push(Buffer.from(buf.subarray(from)));
  }
}

async function eachChunk(file, onChunk) {
  const stages = [fs.createReadStream(file)];
  if (file.endsWith(".gz")) stages.push(zlib.createGunzip());
  stages.push(async (source) => { for await (const chunk of source) onChunk(chunk); });
  await pipeline(stages);
}

// Reads the wanted ids out of one NVD feed file (.json or .json.gz).
async function readNvdFeed(file, wanted) {
  const found = new Map();
  const splitter = new RecordSplitter((bytes) => {
    const m = /"id"\s*:\s*"(CVE-\d+-\d+)"/.exec(bytes.toString("latin1", 0, 512));
    if (m && wanted.has(m[1])) found.set(m[1], JSON.parse(bytes.toString("utf8")).cve);
  });
  await eachChunk(file, (chunk) => splitter.write(chunk));
  if (!splitter.ended) throw new Error(`${path.basename(file)} is incomplete: the vulnerabilities array does not end`);
  return found;
}

// A lost connection and a timeout carry neither a statusCode nor the syscall of a
// local file error, and are retried.
const isTransient = (err) => (err.statusCode === undefined ? err.syscall === undefined : isRetryable(err));

/**
 * Downloads `url` to `dest` unless the file there is younger than `maxAgeMs`.
 * A server error, a rate limit or a lost connection is retried with a growing
 * wait, as `retry` states. With `cachedOnly`, throws instead of downloading.
 * `onDownload()` is called after a download, and not for a file that is fresh.
 */
async function download(url, dest, maxAgeMs, retry = DOWNLOAD_RETRY, cachedOnly = false, onDownload = () => {}) {
  const stat = fs.statSync(dest, { throwIfNoEntry: false });
  if (stat && Date.now() - stat.mtimeMs < maxAgeMs) return dest;
  if (cachedOnly) throw new Error(`not fetching ${url}: the downloads before it failed`);
  if (process.env.EXCEPTD_AIR_GAP === "1") throw new Error(`EXCEPTD_AIR_GAP=1: not fetching ${url}`);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const start = Date.now();
  const inWindow = () => Date.now() - start < RETRY_WINDOW_MS;
  let failure = null;
  await withRetry(async () => {
    // The wait before this try can end after the window does.
    if (failure && !inWindow()) throw failure;
    try { await fetchTo(url, dest); } catch (err) { failure = err; throw err; }
  }, { ...retry, isRetryable: (err) => inWindow() && isTransient(err) });
  onDownload();
  return dest;
}

async function fetchTo(url, dest) {
  const res = await fetch(url, { headers: { "User-Agent": USER_AGENT }, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!res.ok && res.body) await res.body.cancel().catch(() => {});
  if (!res.ok || !res.body) throw Object.assign(new Error(`HTTP ${res.status} for ${url}`), { statusCode: res.status });
  const tmp = `${dest}.tmp.${process.pid}`;
  try {
    await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(tmp));
    renameWithRetry(tmp, dest);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  return dest;
}

// The local file for a feed, from feedDir when given and otherwise downloaded.
async function feedFile(name, url, opts) {
  if (opts.feedDir) {
    const file = [name, `${name}.gz`].map((n) => path.join(opts.feedDir, n)).find((p) => fs.existsSync(p));
    if (!file) throw new Error(`${name} is not in ${opts.feedDir}`);
    return file;
  }
  return download(url, path.join(opts.cacheDir, path.basename(new URL(url).pathname)), opts.maxAgeMs ?? DEFAULT_MAX_AGE_MS, opts.retry, opts.cachedOnly, opts.onDownload);
}

/**
 * NVD records for the given CVE ids, as a Map of id to the record's `cve`
 * object. Ids NVD does not publish, and ids that are not CVE ids, are absent.
 * `opts.onFile(file)` receives each file that was read. Throws when a feed cannot
 * be read. With `opts.onFeedError(name, err)`, a failed feed is reported there
 * and its ids are absent. After FAILED_FEEDS_LIMIT failed downloads in a row, only
 * fresh feeds that are already on disk are read. The call throws when no feed was read.
 */
async function loadNvdRecords(ids, opts) {
  const byYear = new Map();
  for (const id of ids) {
    const y = feedYear(id);
    if (y === null) continue;
    if (!byYear.has(y)) byYear.set(y, new Set());
    byYear.get(y).add(id);
  }
  const out = new Map();
  let feedsRead = 0;
  let failedInARow = 0;
  let cachedOnly = false;
  const failures = [];
  for (const year of [...byYear.keys()].sort()) {
    const name = `nvdcve-2.0-${year}.json`;
    let file = null;
    try {
      file = await feedFile(name, `${NVD_FEED_BASE}${name}.gz`, { ...opts, cachedOnly, onDownload: () => { failedInARow = 0; } });
      const records = await readNvdFeed(file, byYear.get(year));
      if (opts.onFile) opts.onFile(file);
      for (const [id, record] of records) out.set(id, record);
      feedsRead++;
    } catch (err) {
      failures.push(err);
      if (!opts.onFeedError) throw err;
      opts.onFeedError(name, err);
      // With a file, the error is in its content and not in the download.
      if (!file && ++failedInARow >= FAILED_FEEDS_LIMIT) cachedOnly = true;
    }
  }
  if (failures.length && feedsRead === 0) throw failures[0];
  return out;
}

/**
 * EPSS rows for the given CVE ids, as a Map of id to { cve, epss, percentile,
 * date } in the per-CVE API's row shape. Throws when the file cannot be read,
 * states no score date, or is cut off.
 */
async function loadEpssRows(ids, opts) {
  const wanted = new Set(ids);
  const file = await feedFile(EPSS_FILE, EPSS_URL, opts);
  const chunks = [];
  await eachChunk(file, (chunk) => chunks.push(chunk));
  const text = Buffer.concat(chunks).toString("utf8");
  const date = /^#[^\n]*score_date:(\d{4}-\d{2}-\d{2})/.exec(text);
  if (!date) throw new Error(`${path.basename(file)} states no score_date`);
  if (!text.endsWith("\n")) throw new Error(`${path.basename(file)} is incomplete`);
  if (opts.onFile) opts.onFile(file);
  const out = new Map();
  for (const line of text.split("\n")) {
    const m = /^(CVE-\d+-\d+),([\d.eE-]+),([\d.eE-]+)\r?$/.exec(line);
    if (m && wanted.has(m[1])) out.set(m[1], { cve: m[1], epss: m[2], percentile: m[3], date: date[1] });
  }
  return out;
}

module.exports = { feedYear, RecordSplitter, readNvdFeed, download, loadNvdRecords, loadEpssRows };
