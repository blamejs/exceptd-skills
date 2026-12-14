#!/usr/bin/env node
"use strict";
/**
 * Updates the upstream-owned fields of entries the catalog already holds, and
 * leaves a tree that passes the data gates without a curator.
 *
 *   1. Applies KEV, EPSS, NVD and (when selected) RFC drift from the prefetch
 *      cache. New entries are not added.
 *   2. Dates the entries that still match NVD and KEV
 *      (scripts/reverify-cve-sources.js), when both sources are selected.
 *   3. Rebuilds the indexes, then runs the data gates and the test files that
 *      name a changed entry. When a failure names an entry this run changed, the
 *      run starts over without that entry. A KEV listing for a CVE whose old
 *      status a skill states is held this way until the skill is edited.
 *   4. Refreshes the SBOM.
 *
 * Writes to --out-dir: summary.json, pr-body.md, and, when step 2 ran,
 * review.md, which lists the held entries, the entries that differ from NVD or
 * KEV, and the entries due for a curator check. held.md lists the held entries
 * alone and is written whenever there are any.
 *
 * Usage: node scripts/refresh-fields.js --out-dir <dir> [--source kev,epss,nvd,rfc]
 *          [--cache-dir <dir>]
 *
 * Exit 0: the tree passes the gates; summary.json `changed` says whether any
 * entry moved. Exit 1: a gate failed for a reason no changed entry explains, or
 * a step could not run. The catalogs are restored in that case.
 */

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const FIELD_SOURCES = ["kev", "epss", "nvd", "rfc"];
const CATALOGS = ["cve-catalog.json", "rfc-references.json"].map((f) => path.join(ROOT, "data", f));
const TEST_DIR = path.join(ROOT, "tests");
const TESTS_PER_RUN = 200;
const DATE_AFTER_DAYS = 60;
const CURATOR_CHECK_DAYS = 180;
const FULL_SCOPE = ["kev", "epss", "nvd"];
const MAX_ROUNDS = 5;
const MAX_ROWS = 60;

const GATES = [
  ["lib/validate-cve-catalog.js", "--strict"],
  ["scripts/check-skill-catalog-facts.js"],
  ["scripts/check-epss-consistency.js"],
  ["scripts/check-catalog-gap-budget.js"],
  ["scripts/check-framework-gap-coverage.js"],
  ["lib/lint-skills.js"],
  ["lib/validate-playbooks.js"],
  ["lib/validate-indexes.js"],
];

/**
 * Ids whose entry differs between two catalogs, `_meta` excluded. `ignore`
 * names one field whose change does not count.
 */
function changedIds(before, after, ignore) {
  const text = (e) => JSON.stringify(e, (k, v) => (k === ignore ? undefined : v));
  return Object.keys(after).filter((id) => id !== "_meta" && text(before[id]) !== text(after[id]));
}

/**
 * A gate's output without the PASS, WARN and DRAFT items, each a header line
 * followed by indented detail, and without the warnings listed under a failure.
 */
function failureLines(output) {
  let keep = true;
  return output.split(/\r?\n/).filter((line) => {
    if (/^\S/.test(line)) keep = !/^(?:PASS|WARN|DRAFT)\s/.test(line);
    return keep && !/^\s+- \[warn\]/.test(line);
  }).join("\n");
}

/** The ids, by key or alias, that a gate's output names as whole tokens. */
function idsNamedIn(output, ids, catalog) {
  const tokens = new Set(output.match(/[A-Za-z0-9][A-Za-z0-9-]*/g) || []);
  return ids.filter((id) => [id, ...((catalog[id] && catalog[id].aliases) || [])].some((n) => tokens.has(n)));
}

// A value from an upstream feed, safe inside a Markdown code span and table cell.
const code = (v) => "`" + String(typeof v === "string" ? v : JSON.stringify(v)).replace(/[`|\r\n]/g, " ").slice(0, 160) + "`";

function renderPrBody({ diffs, dated, held }) {
  const count = (s) => diffs.filter((d) => d.source === s).length;
  const lines = [
    "Updates upstream-owned fields on entries the catalog already holds. It adds no entries and edits no skills.", "",
    `- KEV fields changed: ${count("kev")}`,
    `- EPSS fields changed: ${count("epss")}`,
    `- NVD fields changed: ${count("nvd")}`,
    `- RFC statuses changed: ${count("rfc")}`,
    `- Entries compared with NVD and KEV, found equal, and dated: ${dated}`,
    `- Entries left unchanged because a data gate rejected the update: ${held.length}`,
  ];
  const rows = diffs.filter((d) => d.source !== "epss");
  if (rows.length) {
    lines.push("", "| Source | Entry | Field | Before | After |", "|---|---|---|---|---|");
    for (const d of rows.slice(0, MAX_ROWS)) lines.push(`| ${d.source} | ${code(d.id)} | ${code(d.field)} | ${code(d.before)} | ${code(d.after)} |`);
    if (rows.length > MAX_ROWS) lines.push("", `${rows.length - MAX_ROWS} more rows are in the refresh report artifact.`);
  }
  lines.push("", "The pull request merges by itself once the required checks pass.", "", "@coderabbitai ignore", "");
  return lines.join("\n");
}

/** Curated ids whose source_verified date is more than CURATOR_CHECK_DAYS old, oldest first. */
function curatorOverdue(catalog, now) {
  const date = (id) => catalog[id].source_verified || "";
  return Object.keys(catalog)
    .filter((id) => id !== "_meta" && catalog[id]._auto_imported !== true && !(now - Date.parse(date(id)) <= CURATOR_CHECK_DAYS * 86_400_000))
    .sort((a, b) => (date(a) < date(b) ? -1 : date(a) > date(b) ? 1 : 0))
    .map((id) => ({ id, date: date(id) }));
}

/**
 * True when the run asked for KEV, EPSS and NVD and every requested source
 * returned a record for every entry. Without both, an empty diff does not show
 * that the catalogs match upstream.
 */
function isComplete(requested, reportSources) {
  return FULL_SCOPE.every((s) => requested.includes(s)) && requested.every((s) => reportSources[s] && reportSources[s].status === "ok");
}

function renderReview(held, needsCuration, overdue = [], aliasDiffs = []) {
  const lines = [];
  if (aliasDiffs.length) {
    lines.push("## Differences read through an alias", "",
      "The entry's own key is not a CVE id, so its values were compared with a CVE it lists as an alias. They are not applied, because an alias can cover only part of an entry.", "",
      "| Entry | Alias | Field | Catalog | Upstream |", "|---|---|---|---|---|");
    for (const d of aliasDiffs) lines.push(`| ${[d.id, d.via_alias, d.field, d.before, d.after].map(code).join(" | ")} |`);
    lines.push("");
  }
  if (held.length) {
    lines.push("## Updates held back", "",
      "A data gate rejected the upstream value for these entries. The usual cause is a skill or test that states the old value.", "");
    for (const h of held) lines.push(`- ${code(h.id)}: ${code(h.gate)}`);
    lines.push("");
  }
  const ids = Object.keys(needsCuration);
  if (ids.length) {
    lines.push("## Entries that differ from NVD or KEV", "", "| Entry | Difference |", "|---|---|");
    for (const id of ids) lines.push(`| ${code(id)} | ${needsCuration[id].map((p) => `${code(p.code)} ${code(p.detail)}`).join("; ")} |`);
    lines.push("");
  }
  if (overdue.length) {
    lines.push("## Entries due for a curator check", "",
      `${overdue.length} entries have a \`source_verified\` date more than ${CURATOR_CHECK_DAYS} days old. The nightly run compares their CVSS and KEV fields only. Exploit availability, exploitation outside KEV and patch status need a curator.`, "");
    for (const o of overdue.slice(0, MAX_ROWS)) lines.push(`- ${code(o.id)}: ${code(o.date || "no date")}`);
    if (overdue.length > MAX_ROWS) lines.push("", `The ${MAX_ROWS} oldest are listed.`);
    lines.push("");
  }
  return lines.join("\n");
}

function node(args, env) {
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 256 * 1024 * 1024, env: { ...process.env, ...env } });
  if (r.error) throw r.error;
  return { status: r.status, stdout: r.stdout, output: `${r.stdout}\n${r.stderr}` };
}

function must(args, env) {
  const r = node(args, env);
  if (r.status !== 0) throw new Error(`${args[0]} exited ${r.status}\n${r.output.slice(-4000)}`);
  return r;
}

/**
 * Runs the test files that name one of `ids` and returns the failing runs.
 * A test that pins an entry's old value fails here, before the pull request is
 * opened. Returns [] in a tree that ships no tests.
 */
function runTestsNaming(ids, catalog) {
  if (!ids.length || !fs.existsSync(TEST_DIR)) return [];
  const files = fs.readdirSync(TEST_DIR)
    .filter((f) => f.endsWith(".test.js") && f !== "refresh-fields.test.js")
    .filter((f) => idsNamedIn(fs.readFileSync(path.join(TEST_DIR, f), "utf8"), ids, catalog).length)
    .map((f) => `tests/${f}`);
  const failed = [];
  for (let i = 0; i < files.length; i += TESTS_PER_RUN) {
    const r = node(["--test", "--test-concurrency=1", "--test-reporter=tap", ...files.slice(i, i + TESTS_PER_RUN)]);
    if (r.status === 0) continue;
    // Passing tests name their ids too, so only the failure blocks are kept.
    const blocks = r.output.split(/^(?=\s*(?:not )?ok \d)/m).filter((b) => /^\s*not ok/.test(b));
    failed.push({ gate: "tests", r: { ...r, output: blocks.join("") || r.output } });
  }
  return failed;
}

// Exit 1 means some entries differ, which is a result rather than a failure.
// --cache-dir: the comparison reads the snapshots the fields were updated from.
function reverify(cacheDir, args) {
  const r = node(["scripts/reverify-cve-sources.js", "--json", "--cache-dir", cacheDir, "--force-stale", ...args]);
  if (r.status !== 0 && r.status !== 1) throw new Error(`scripts/reverify-cve-sources.js exited ${r.status}\n${r.output.slice(-4000)}`);
  return JSON.parse(r.stdout);
}

function parseArgs(argv) {
  const opts = { outDir: null, cacheDir: path.join(".cache", "upstream"), sources: ["kev", "epss", "nvd"] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--out-dir" && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (argv[i] === "--cache-dir" && argv[i + 1]) opts.cacheDir = argv[++i];
    else if (argv[i] === "--source" && argv[i + 1]) opts.sources = argv[++i].split(",").filter((s) => FIELD_SOURCES.includes(s));
    else throw new Error(`unrecognized or incomplete argument: ${argv[i]}`);
  }
  if (!opts.outDir) throw new Error("--out-dir is required");
  return opts;
}

function main(argv) {
  const opts = parseArgs(argv);
  fs.mkdirSync(opts.outDir, { recursive: true });
  const reportPath = path.join(opts.outDir, "refresh-fields-report.json");
  const originals = CATALOGS.map((f) => fs.readFileSync(f));
  const restore = () => CATALOGS.forEach((f, i) => fs.writeFileSync(f, originals[i]));
  const before = JSON.parse(originals[0]);
  const held = [];
  const compares = ["kev", "nvd"].every((s) => opts.sources.includes(s));

  try {
    for (let round = 1; ; round++) {
      let diffs = [], reportSources = {};
      if (opts.sources.length) {
        // --force-stale: the job fetched this cache itself and holds no signing key.
        const args = ["lib/refresh-external.js", "--apply", "--drift-only", "--from-cache", opts.cacheDir, "--force-stale",
          "--source", opts.sources.join(","), "--report-out", reportPath, "--quiet"];
        if (held.length) args.push("--exclude", held.map((h) => h.id).join(","));
        must(args);
        const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
        reportSources = report.sources;
        diffs = Object.entries(report.sources).flatMap(([source, s]) =>
          (s.report_only ? [] : s.diffs || []).filter((d) => !d.review_only).map((d) => ({ source, ...d })));
      }
      const dated = compares ? reverify(opts.cacheDir, ["--older-than", String(DATE_AFTER_DAYS), "--apply"]).matched : 0;
      must(["scripts/build-indexes.js"]);

      const after = JSON.parse(fs.readFileSync(CATALOGS[0], "utf8"));
      const touched = changedIds(before, after);
      let failed = GATES.map((g) => ({ gate: g[0], r: node(g) })).filter((x) => x.r.status !== 0);
      if (!failed.length) failed = runTestsNaming(changedIds(before, after, "nvd_kev_verified"), after);
      if (!failed.length) {
        const differs = compares ? reverify(opts.cacheDir, ["--older-than", "0"]).needs_curation : {};
        for (const id of Object.keys(differs)) {
          // A non-CVE id has no upstream record; it is listed once its date is old.
          if (differs[id][0].code === "no-cve-id" && Date.now() - Date.parse(after[id].source_verified) < 150 * 86_400_000) delete differs[id];
        }
        const changed = touched.length > 0 || diffs.length > 0;
        const full_scope = FULL_SCOPE.every((s) => opts.sources.includes(s));
        const complete = isComplete(opts.sources, reportSources);
        fs.writeFileSync(path.join(opts.outDir, "summary.json"), JSON.stringify({ changed, full_scope, complete, entries_changed: touched.length,
          fields_changed: diffs.length, dated, held, needs_curation: Object.keys(differs).length }, null, 2) + "\n");
        fs.writeFileSync(path.join(opts.outDir, "pr-body.md"), renderPrBody({ diffs, dated, held }));
        if (compares) fs.writeFileSync(path.join(opts.outDir, "review.md"), renderReview(held, differs, curatorOverdue(after, Date.now()),
          // EPSS moves daily and is not a reason to re-curate an entry.
          ["kev", "nvd"].flatMap((s) => (reportSources[s]?.diffs || []).filter((d) => d.review_only && d.via_alias))));
        if (held.length) fs.writeFileSync(path.join(opts.outDir, "held.md"), renderReview(held, {}));
        // Last, because the rollback below restores the catalogs and not the SBOM.
        must(["scripts/refresh-sbom.js"]);
        process.stdout.write(`[refresh-fields] ${touched.length} entries changed, ${held.length} held, ${Object.keys(differs).length} differ from upstream\n`);
        return;
      }

      const already = new Set(held.map((h) => h.id));
      const found = failed.flatMap(({ gate, r }) => idsNamedIn(failureLines(r.output), touched, after).filter((id) => !already.has(id)).map((id) => ({ id, gate })));
      const unique = [...new Map(found.map((h) => [h.id, h])).values()];
      if (!unique.length || round === MAX_ROUNDS) {
        throw new Error(failed.map(({ gate, r }) => `${gate} failed:\n${r.output.slice(-3000)}`).join("\n"));
      }
      held.push(...unique);
      process.stdout.write(`[refresh-fields] round ${round}: holding ${unique.map((h) => h.id).join(", ")}\n`);
      restore();
    }
  } catch (err) {
    const wrote = CATALOGS.some((f, i) => !fs.readFileSync(f).equals(originals[i]));
    restore();
    if (wrote) node(["scripts/build-indexes.js"]);
    throw err;
  }
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`[refresh-fields] ${err.message}\n`);
    process.exitCode = 1;
  }
}

module.exports = { changedIds, idsNamedIn, renderPrBody, renderReview, parseArgs, curatorOverdue, isComplete, failureLines };
