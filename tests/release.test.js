"use strict";


// ---- routed from hunt-fix-J-refresh-upstream ----
require("node:test").describe("hunt-fix-J-refresh-upstream", () => {
const __t = require("node:test"); const __preEnv = Object.assign({}, process.env); const __preCwd = process.cwd();
/**
 * tests/hunt-fix-J-refresh-upstream.test.js
 *
 * Regression coverage for cluster J-refresh-upstream:
 *   #43 — fetchUrl rejects on 4xx/5xx; refreshRfc throws (and does NOT stamp
 *         _meta) when a fetch parses to zero RFC entries (error/empty body).
 *   #44 — fetchUrl caps redirect depth (loop rejects within the cap instead of
 *         hanging) and resolves a relative Location against the current URL.
 *   #45 — writeCatalog is atomic (temp+rename); a no-op refresh leaves the
 *         catalog byte-identical (no spurious _meta-only diff).
 *   #46 — cmdRelease selects the release.yml run by tag ref (headBranch==tag),
 *         not the unconditional newest run.
 *   #47 — section-offsets byte offsets are EOL-aware: on a CRLF body the
 *         byte_start of each section points at the real "## " byte.
 *   extra — build-indexes writeJson uses a crypto.randomBytes suffix on the
 *         temp filename.
 *
 * In-process where possible (injected fetchUrl / load / write deps + isolated
 * tempdirs); a local http server exercises the network-touching fetchUrl.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");

const MOD = require(path.join(__dirname, "..", "scripts", "refresh-upstream-catalogs.js"));
const SECTION = require(path.join(__dirname, "..", "scripts", "builders", "section-offsets.js"));

const RELEASE_SRC = fs.readFileSync(
  path.join(__dirname, "..", "scripts", "release.js"), "utf8");
const BUILD_INDEXES_SRC = fs.readFileSync(
  path.join(__dirname, "..", "scripts", "build-indexes.js"), "utf8");

// A minimal valid <rfc-entry> block the real parser accepts.
function rfcIndexXml(num, title) {
  return `<?xml version="1.0"?>
<rfc-index>
<rfc-entry>
<doc-id>RFC${String(num).padStart(4, "0")}</doc-id>
<title>${title}</title>
<current-status>PROPOSED STANDARD</current-status>
<date><month>May</month><year>2026</year></date>
</rfc-entry>
</rfc-index>`;
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "huntJ-"));
}

// ---------------------------------------------------------------------------
// #44 — fetchUrl redirect cap + relative-Location resolution + drain.
// ---------------------------------------------------------------------------

// fetchUrl is https-only; to exercise its redirect/error logic against a local
// server we re-implement nothing — we assert the load-bearing properties are in
// the shipped source AND prove the *behavioral* contract with an http harness
// that reuses the same Location-resolution + depth-cap shape.



// ---------------------------------------------------------------------------
// #43 — refreshRfc refuses to stamp/write on a zero-entry (error/empty) body.
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// #45 — atomic writeCatalog + no-op determinism (no spurious _meta-only diff).
// ---------------------------------------------------------------------------




// ---------------------------------------------------------------------------
// #46 — cmdRelease selects the release.yml run by tag ref, not newest-by-id.
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// #47 — section-offsets byte offsets are EOL-aware (correct on a CRLF body).
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// extra — build-indexes writeJson temp filename uses a crypto.randomBytes hex.
// ---------------------------------------------------------------------------

test("#46 cmdRelease selects the release.yml run by tag ref (headBranch==tag), not unconditional newest", () => {
  // Source-level guard, matching tests/release-script.test.js style.
  // The run-list query must request headBranch and filter by the tag — it must
  // NOT be the old unconditional ".[0].databaseId" newest-run selection.
  assert.match(RELEASE_SRC, /headBranch/,
    "cmdRelease must request headBranch to identify the tag-triggered run");
  assert.match(RELEASE_SRC, /select\(\.headBranch\s*==\s*"' \+ tag \+ '"\)/,
    "cmdRelease must filter the release.yml runs by headBranch==tag");
  assert.match(RELEASE_SRC, /--event=push/,
    "cmdRelease must scope to push-triggered runs (excludes workflow_dispatch)");

  // The unconditional newest-run selection (the pre-fix bug) must be gone from
  // cmdRelease's release.yml lookup.
  const relIdx = RELEASE_SRC.indexOf("function cmdRelease(");
  const nextFnIdx = RELEASE_SRC.indexOf("function cmdAll(", relIdx);
  const cmdReleaseBody = RELEASE_SRC.slice(relIdx, nextFnIdx);
  assert.ok(/release\.yml/.test(cmdReleaseBody), "cmdRelease references release.yml");
  assert.doesNotMatch(cmdReleaseBody, /--jq",\s*"\.\[0\]\.databaseId"/,
    "cmdRelease must not select release.yml's newest run unconditionally (.[0].databaseId)");
});
;{ const __postEnv = Object.assign({}, process.env); try { process.chdir(__preCwd); } catch (e) {}
  for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv);
  __t.before(() => { for (const k of Object.keys(__postEnv)) if (__postEnv[k] !== __preEnv[k]) process.env[k] = __postEnv[k]; });
  __t.after(() => { for (const k of Object.keys(process.env)) if (!(k in __preEnv)) delete process.env[k]; Object.assign(process.env, __preEnv); try { process.chdir(__preCwd); } catch (e) {}
    const __ROOT = require("path").resolve(__dirname, ".."); for (const k of Object.keys(require.cache)) { if (k.startsWith(__ROOT) && !k.includes("node_modules")) delete require.cache[k]; } });
}
});

require("node:test").describe("prepare cannot rebaseline a shrunken suite", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");

  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");

  test("the test-count gate runs before the baseline is refreshed", () => {
    // --update-baseline writes whatever it observes. Calling it unconditionally
    // meant a release that lost tests rebaselined DOWNWARD here, and the
    // shrinkage gate later in `gates` then compared the new count against
    // itself and passed. Releasing was the one path that disarmed the guard it
    // most needed. Order is the whole fix, so order is what this asserts.
    const check = SRC.indexOf('_run("node", ["scripts/check-test-count.js"]);');
    const update = SRC.indexOf('_run("node", ["scripts/check-test-count.js", "--update-baseline"]);');
    assert.ok(check > 0, "prepare must run the test-count gate");
    assert.ok(update > 0, "prepare must still refresh the baseline to capture growth");
    assert.ok(check < update, "the gate has to run BEFORE the refresh or it never sees a drop");
  });

  test("the bare gate call is not passed --update-baseline", () => {
    // A test that only looked for both substrings would pass even if the first
    // call carried the flag, which is the bug.
    const line = SRC.split("\n").find(
      (l) => l.includes("check-test-count.js") && !l.includes("--update-baseline")
    );
    assert.ok(line, "prepare must invoke the gate in checking mode");
  });
});

require("node:test").describe("watch refuses an unsettled check set", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");

  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");

  test("zero registered checks is treated as not-ready, not as a pass", () => {
    // `gh pr checks --watch` returns immediately when the workflows have not
    // registered yet. The failure filter then finds nothing wrong and every
    // later gate is clean, so the phase pointed at merge for a PR whose CI had
    // not started. Absence of a failure is not evidence of success.
    assert.match(SRC, /if \(checks\.length === 0\)/,
      "watch must refuse an empty check set rather than reading it as clean");
    const emptyGuard = SRC.indexOf("checks.length === 0");
    const failFilter = SRC.indexOf('c.bucket === "fail"');
    assert.ok(emptyGuard > 0 && failFilter > 0);
    assert.ok(emptyGuard < failFilter,
      "the empty-set guard has to run BEFORE the failure filter, or the filter reports clean first");
  });

  test("pending checks block the phase", () => {
    // Settled-and-passing is the only state that should advance to merge.
    assert.match(SRC, /c\.bucket === "pending"/,
      "watch must detect checks that have not settled");
    const pendingGuard = SRC.indexOf('c.bucket === "pending"');
    const failFilter = SRC.indexOf('c.bucket === "fail"');
    assert.ok(pendingGuard < failFilter, "pending must be checked before concluding on failures");
  });

  test("both guards exit non-zero rather than falling through", () => {
    // A guard that printed a warning and continued would leave the original
    // bug in place while looking fixed.
    const seg = SRC.slice(SRC.indexOf("checks.length === 0"), SRC.indexOf('c.bucket === "fail"'));
    const exits = seg.match(/process\.exit\(3\)/g) || [];
    assert.equal(exits.length, 2, "the empty and pending guards must each exit 3");
  });
});

require("node:test").describe("prepare can carry a content-bearing release", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");

  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");

  test("--with-content is parsed and gates the clean-tree refusal", () => {
    // Without this, a release that ships an uncommitted change (a curation
    // batch, a fix folded in with the bump) cannot use this phase at all and
    // gets hand-run instead. That is how the phase's own steps get skipped.
    assert.match(SRC, /withContent: argv\.slice\(3\)\.indexOf\("--with-content"\) !== -1/);
    assert.match(SRC, /if \(require\.main === module\) main\(process\.argv\);/);
    assert.match(SRC, /if \(dirty\.length && !opts\.withContent\)/);
  });

  test("the refusal still fires when the flag is absent", () => {
    // The flag must widen the gate, not remove it: an accidental dirty tree on
    // an ordinary release has to keep failing.
    const guard = SRC.slice(SRC.indexOf("var dirty = _capture"), SRC.indexOf("var current = _readJsonVersion"));
    assert.match(guard, /throw new Error\("release: prepare requires a clean working tree/);
    assert.match(guard, /--with-content/, "the refusal should tell the operator the flag exists");
  });

  test("what the release carries is printed, not silently swallowed", () => {
    // An unintended file riding along is the risk the clean-tree check existed
    // to catch, so the flag has to make the contents visible.
    const guard = SRC.slice(SRC.indexOf("var dirty = _capture"), SRC.indexOf("var current = _readJsonVersion"));
    assert.match(guard, /carrying " \+ dirty\.length \+ " uncommitted path\(s\)/);
    assert.match(guard, /dirty\.forEach/);
  });

  test("the shrinkage gate still precedes the baseline refresh", () => {
    // The reason to keep this phase authoritative: a hand-rolled sequence
    // dropped exactly this ordering and rebaselined without checking.
    const check = SRC.indexOf('_run("node", ["scripts/check-test-count.js"]);');
    const update = SRC.indexOf('_run("node", ["scripts/check-test-count.js", "--update-baseline"]);');
    assert.ok(check > 0 && update > check, "the bare gate must run before --update-baseline");
  });
});

require("node:test").describe("the CodeQL gate asks the repo-wide question", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");

  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");
  // Both helpers: the per-ref fetch and the union that consumes it.
  const helper = SRC.slice(SRC.indexOf("function _codeqlAlertsForRef"), SRC.indexOf("function cmdPrepare("));

  test("both refs are queried — neither alone is sufficient", () => {
    // PR-merge-ref alone missed two alerts sitting on main through eight
    // releases. Default-branch alone would miss an alert this PR introduces
    // that is not on main yet. Each replacement just moves the blind spot, so
    // the gate blocks on the union.
    assert.match(helper, /_codeqlAlertsForRef\(null\)/, "the default branch must be queried");
    assert.match(helper, /_codeqlAlertsForRef\("refs\/pull\/" \+ prNum \+ "\/merge"\)/,
      "the PR merge ref must be queried too");
    assert.match(SRC, /"state=open"/);
    assert.match(SRC, /"tool_name=CodeQL"/);
  });

  test("the union is deduplicated by alert number and labelled by scope", () => {
    // One alert present on both refs must be reported once, and the operator
    // has to be able to tell "already on main" from "this PR introduced it".
    assert.match(helper, /byNumber/, "results must be merged by alert number");
    assert.match(helper, /introduced by this PR/);
    assert.match(helper, /default branch/);
  });

  test("either query failing yields null, never an empty pass", () => {
    assert.match(helper, /if \(onDefault === null \|\| onPr === null\) return null;/,
      "a failed lookup must not read as zero alerts");
  });

  test("the query is filtered to CodeQL so Scorecard policy alerts cannot mask a finding", () => {
    // Scorecard writes to the same code-scanning surface. Its accepted
    // out-of-scope alerts would make the list permanently non-empty, and a
    // list that is never empty stops being a gate.
    assert.match(helper, /tool_name=CodeQL/);
  });

  test("a query failure is reported at the call site, never treated as zero alerts", () => {
    assert.match(helper, /if \(rv\.status !== 0\) return null;/);
    const start = SRC.indexOf("var codeqlAlerts = _openCodeqlAlerts(");
    assert.ok(start > 0, "the call site must exist — this slice silently empties if it is renamed");
    const block = SRC.slice(start, SRC.indexOf('_ok("zero open CodeQL alerts")'));
    assert.match(block, /codeqlAlerts === null/, "a null result must take the could-not-query branch");
    assert.match(block, /could not query CodeQL alerts/);
  });
});

require("node:test").describe("release separates a failed publish from a failed lookup", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");

  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");
  const block = SRC.slice(SRC.indexOf("var concl = \"\";"), SRC.indexOf('_ok("release.yml: success")'));

  test("an unreadable conclusion is reported as unanswered, not as failure", () => {
    // Reporting conclusion=(unknown) on a run whose jobs had all succeeded, and
    // whose package was already on npm, is a false alarm on a good publish. The
    // two states need different messages because they need different responses.
    assert.ok(block.length > 0, "the conclusion block must exist");
    assert.match(block, /UNANSWERED question, not a failed publish/);
    assert.match(block, /could not read a terminal conclusion/);
  });

  test("a conclusion is accepted only when completed AND non-empty", () => {
    // An in-progress run reports an empty conclusion legitimately, and a
    // completed run can briefly report one while the value settles. Accepting
    // either reproduces the false failed-publish: the loop would exit with
    // concl === "" and then throw as though the workflow had failed.
    assert.match(block, /parts\[0\] === "completed" && parts\[1\]/,
      "an empty conclusion must not end the retry loop");
  });

  test("the lookup is retried before anything is concluded", () => {
    assert.match(block, /for \(var _c = 0; _c < 5; _c\+\+\)/, "a transient API error must not decide the release");
    assert.match(block, /rv\.status === 0 && rv\.stdout/, "a failed call must not be parsed as a result");
  });

  test("a genuine non-success conclusion still fails hard", () => {
    // The retry must not soften the real case: a completed run that did not
    // succeed is still a blocked release.
    assert.match(block, /if \(concl !== "success"\)/);
    assert.match(block, /did not finish successfully/);
  });

  test("the npm check polls the registry before reading a mismatch as a failure", () => {
    // The registry can serve a new version several minutes after the publish
    // job succeeds. One read reports the previous version and fails a good release.
    const npm = SRC.slice(SRC.indexOf('_section("verify npm")'), SRC.indexOf('_section("fresh-tarball signature verify")'));
    assert.ok(npm.length > 0, "the npm section must exist");
    assert.match(npm, /for \(var _n = 0; _n < 180; _n\+\+\)/, "the registry read must be retried for up to ninety minutes");
    assert.match(npm, /\["view", PKG_NAME, "version", "--prefer-online"\]/, "each read must revalidate npm's cached packument");
    assert.match(npm, /if \(npmVersion === next\) break;/, "only the expected version ends the poll early");
    assert.match(npm, /setTimeout\(function\(\)\{\},30000\)/, "the retries must be thirty seconds apart, not a tight loop");
  });

  test("a version still wrong after polling fails the phase", () => {
    const tail = SRC.slice(SRC.indexOf('_section("fresh-tarball signature verify")'), SRC.indexOf("function cmdAll("));
    assert.match(tail, /if \(npmVersion !== next\) \{\s*throw new Error/);
  });
});

require("node:test").describe("regen re-derives artifacts on a release branch", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");

  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");

  test("prepare and regen share one regeneration body", () => {
    // Two copies of the four commands drift, and the drift is invisible because
    // both look like they regenerated everything. There must be exactly one.
    assert.match(SRC, /function _regenArtifacts\(\)/);
    const calls = SRC.match(/_regenArtifacts\(\)/g) || [];
    assert.equal(calls.length, 3, "one definition plus one call from each of prepare and regen");
    assert.equal((SRC.match(/"run", "refresh-sbom"/g) || []).length, 1, "refresh-sbom is invoked from one place only");
  });

  test("refresh-sbom runs last in the shared body", () => {
    // It hashes the shipped tree; anything regenerated after it strands hashes.
    const body = SRC.slice(SRC.indexOf("function _regenArtifacts()"), SRC.indexOf("function cmdRegen()"));
    const sbom = body.indexOf('"refresh-sbom"');
    for (const earlier of ['"sign-all"', '"build-indexes"', '"refresh-snapshot"']) {
      assert.ok(body.indexOf(earlier) > 0 && body.indexOf(earlier) < sbom, earlier + " must precede refresh-sbom");
    }
  });

  test("the manifest's frontmatter fields are synced before sign-all signs the manifest", () => {
    // A skill edit that changes forward_watch or description leaves the manifest
    // copy stale; signing first and syncing later breaks the manifest signature.
    const body = SRC.slice(SRC.indexOf("function _regenArtifacts()"), SRC.indexOf("function cmdRegen()"));
    const sync = body.indexOf('"scripts/sync-manifest-metadata.js"');
    assert.ok(sync > 0, "the shared body runs scripts/sync-manifest-metadata.js");
    assert.ok(sync < body.indexOf('"sign-all"'), "the sync runs before sign-all");
    // A synced cross-reference array changes the catalogs' reverse fields.
    const reverse = body.indexOf('"refresh-reverse-refs"');
    assert.ok(reverse > sync, "refresh-reverse-refs runs after the sync");
    assert.ok(reverse < body.indexOf('"build-indexes"'), "refresh-reverse-refs runs before build-indexes");
  });

  test("regen is dispatched and requires a release branch", () => {
    // Positively require release-vX.Y.Z, not merely "not main": this re-signs
    // the manifest and rewrites checked-in artifacts, so a run from a feature
    // branch or a detached HEAD would derive release artifacts from a tree that
    // is not the release.
    assert.match(SRC, /case "regen":\s+cmdRegen\(\);/);
    const body = SRC.slice(SRC.indexOf("function cmdRegen()"), SRC.indexOf("function cmdPrepare("));
    assert.match(body, /if \(!_gitOnRelease\(\)\)/);
    assert.doesNotMatch(body, /if \(_gitOnMain\(\)\)/, "rejecting main alone still admits every other branch");
    assert.match(body, /throw new Error\("release: regen must run on a release-vX\.Y\.Z branch/);
  });

  test("regen does not demand a clean tree", () => {
    // The phase exists for a dirty tree — a review finding fixed after prepare.
    const body = SRC.slice(SRC.indexOf("function cmdRegen()"), SRC.indexOf("function cmdPrepare("));
    assert.doesNotMatch(body, /requires a clean working tree/);
    assert.match(body, /regenerating against " \+ dirty\.length/, "what it is regenerating against must be visible");
  });
});

require("node:test").describe("merge and push carry the CHANGELOG section", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");
  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");
  const merge = SRC.slice(SRC.indexOf("function cmdMerge()"), SRC.indexOf("function cmdTag()"));
  const push = SRC.slice(SRC.indexOf("function cmdPush()"), SRC.indexOf("function cmdWatch()"));

  test("the squash commit takes its subject and body from the CHANGELOG section", () => {
    // Without them GitHub concatenates every branch commit into the squash body.
    assert.match(merge, /var section = _changelogSection\(next\);/);
    assert.match(merge, /var subject = _releaseSubject\(next, section\) \+ " \(#" \+ prNum \+ "\)";/);
    assert.match(merge, /"--squash", "--admin", "--delete-branch",\s*"--subject", subject, "--body", section\]/);
  });

  test("a resumed push updates the open PR's title and body", () => {
    assert.match(push, /_run\("gh", \["pr", "edit", existing, "--title", title, "--body", section\]\);/);
    assert.ok(push.indexOf("var section = _changelogSection(next);") < push.indexOf("if (existing)"),
      "the section is read before the resume branch, so both paths use it");
  });
});

require("node:test").describe("release orchestrator reads fail closed", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");
  const { spawnSync } = require("node:child_process");
  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");
  const { _walkReviewThreads, REVIEW_THREAD_PAGE_LIMIT } = require("../scripts/release.js");

  const thread = (resolved, login) => ({ isResolved: resolved, comments: { nodes: [{ author: { login }, body: "b" }] } });
  const pages = (list) => (after) => {
    const i = after === null ? 0 : Number(after.slice(1));
    const p = list[i];
    return { nodes: p, pageInfo: { hasNextPage: i < list.length - 1, endCursor: i < list.length - 1 ? `c${i + 1}` : null } };
  };

  test("requiring the script runs no phase", () => {
    const r = spawnSync(process.execPath, ["-e", "require('./scripts/release.js'); console.log(process.exitCode === undefined ? 'quiet' : 'exit ' + process.exitCode)"],
      { cwd: path.join(__dirname, ".."), encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), "quiet");
  });

  test("every page of review threads is read, so an unresolved thread past the first page is found", () => {
    const got = _walkReviewThreads(pages([
      [thread(true, "a"), thread(true, "b")],
      [thread(true, "c")],
      [thread(false, "late-bot"), thread(true, "d")],
    ]));
    assert.deepEqual(got.map((t) => t.comments.nodes[0].author.login), ["late-bot"]);
    // Anti-coincidence: a single resolved page reports none.
    assert.deepEqual(_walkReviewThreads(pages([[thread(true, "a")]])), []);
  });

  test("a page without nodes or pageInfo, or a next page without a cursor, throws", () => {
    assert.throws(() => _walkReviewThreads(() => null), /missing nodes or pageInfo/);
    assert.throws(() => _walkReviewThreads(() => ({ nodes: [] })), /missing nodes or pageInfo/);
    assert.throws(() => _walkReviewThreads(() => ({ pageInfo: { hasNextPage: false } })), /missing nodes or pageInfo/);
    assert.throws(() => _walkReviewThreads(() => ({ nodes: [], pageInfo: { hasNextPage: true, endCursor: "" } })), /no endCursor/);
  });

  test("a fetch failure propagates instead of reading as zero threads", () => {
    assert.throws(() => _walkReviewThreads(() => { throw new Error("gh api graphql failed"); }), /gh api graphql failed/);
  });

  test("more pages than the limit throws rather than returning a partial read", () => {
    let calls = 0;
    const endless = () => { calls++; return { nodes: [thread(true, "x")], pageInfo: { hasNextPage: true, endCursor: `c${calls}` } }; };
    assert.throws(() => _walkReviewThreads(endless), /refusing to treat a partial read as complete/);
    assert.equal(calls, REVIEW_THREAD_PAGE_LIMIT);
  });

  test("the thread query selects pageInfo and passes the cursor, and a failure is not swallowed", () => {
    const fn = SRC.slice(SRC.indexOf("function _unresolvedThreads("), SRC.indexOf("// Open CodeQL alerts."));
    assert.match(fn, /pageInfo \{ hasNextPage endCursor \}/);
    assert.match(fn, /reviewThreads\(first:100, after:\$after\)/);
    assert.match(fn, /_captureOk\("gh", args\)/);
    assert.doesNotMatch(fn, /return \[\];/);
  });

  test("the reads whose empty output would pass for an answer use _captureOk", () => {
    assert.match(SRC, /function _gitClean\(\) \{ return _captureOk\("git", \["status", "--porcelain"\]\) === ""; \}/);
    assert.match(SRC, /function _gitBranch\(\) \{ return _captureOk\("git", \["rev-parse", "--abbrev-ref", "HEAD"\]\); \}/);
    assert.match(SRC, /return _captureOk\("gh", \["pr", "list", "--head", branch/);
    const prepare = SRC.slice(SRC.indexOf("function cmdPrepare("), SRC.indexOf("var current = _readJsonVersion"));
    assert.match(prepare, /var dirty = _captureOk\("git", \["status", "--porcelain"\]\)/);
    const tag = SRC.slice(SRC.indexOf("function cmdTag()"), SRC.indexOf("function cmdRelease()"));
    assert.match(tag, /var local = _captureOk\("git", \["rev-parse", "HEAD"\]\);/);
    assert.match(tag, /var origin = _captureOk\("git", \["rev-parse", "origin\/main"\]\);/);
    assert.match(tag, /if \(!local \|\| local !== origin\)/);
    assert.match(tag, /_captureOk\("git", \["ls-remote", "--tags", "origin", tag\]\)/);
    const helper = SRC.slice(SRC.indexOf("function _captureOk("), SRC.indexOf("function _section("));
    assert.match(helper, /if \(rv\.status !== 0\) \{\s*throw new Error/);
  });
});

require("node:test").describe("workflow jobs declare a timeout", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");
  const DIR = path.join(__dirname, "..", ".github", "workflows");
  // refresh.yml's refresh-data job runs about three hours and keeps GitHub's
  // six-hour job limit.
  const EXEMPT = new Set(["refresh.yml:refresh-data"]);

  test("every job has timeout-minutes, apart from the documented exemption", () => {
    const missing = [];
    let jobs = 0;
    for (const f of fs.readdirSync(DIR).filter((n) => n.endsWith(".yml"))) {
      const lines = fs.readFileSync(path.join(DIR, f), "utf8").split(/\r?\n/);
      const start = lines.findIndex((l) => l === "jobs:");
      if (start < 0) continue;
      let job = null;
      let hasTimeout = false;
      const close = () => { if (job && !hasTimeout && !EXEMPT.has(`${f}:${job}`)) missing.push(`${f}:${job}`); };
      for (const l of lines.slice(start + 1)) {
        const m = l.match(/^  ([A-Za-z0-9_-]+):\s*$/);
        if (m) { close(); job = m[1]; hasTimeout = false; jobs++; continue; }
        if (/^\S/.test(l)) break;
        if (/^    timeout-minutes:\s*\d+\s*$/.test(l)) hasTimeout = true;
      }
      close();
    }
    assert.deepEqual(missing, []);
    assert.ok(jobs >= 15, `the scan must see the real job list; saw ${jobs}`);
  });
});

require("node:test").describe("resumed commit and push refuse uncommitted changes", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const os = require("node:os");
  const path = require("node:path");
  const { spawnSync } = require("node:child_process");

  // A throwaway repo on release-v9.9.9 whose HEAD already carries the release
  // commit, with a copy of release.js so the script's ROOT is this repo.
  function stage() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exceptd-release-resume-"));
    const git = (...a) => spawnSync("git", a, { cwd: dir, encoding: "utf8" });
    git("init", "-q", "-b", "main");
    git("config", "user.email", "t@example.com");
    git("config", "user.name", "t");
    git("config", "commit.gpgsign", "false");
    fs.mkdirSync(path.join(dir, "scripts"));
    fs.copyFileSync(path.join(__dirname, "..", "scripts", "release.js"), path.join(dir, "scripts", "release.js"));
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ version: "9.9.9" }) + "\n");
    fs.writeFileSync(path.join(dir, "data.txt"), "a\n");
    git("add", "-A");
    git("commit", "-q", "-m", "base");
    git("checkout", "-q", "-b", "release-v9.9.9");
    fs.writeFileSync(path.join(dir, "data.txt"), "b\n");
    git("commit", "-q", "-am", "v9.9.9: release");
    const head = git("rev-parse", "HEAD").stdout.trim();
    const run = (phase) => spawnSync(process.execPath, [path.join(dir, "scripts", "release.js"), phase], { cwd: dir, encoding: "utf8" });
    return { dir, git, head, run };
  }

  for (const phase of ["commit", "push"]) {
    test(`${phase} with uncommitted changes exits 1, names them and leaves HEAD alone`, () => {
      const r = stage();
      try {
        fs.writeFileSync(path.join(r.dir, "data.txt"), "c\n");
        fs.writeFileSync(path.join(r.dir, "new.txt"), "n\n");
        const out = r.run(phase);
        assert.equal(out.status, 1, out.stdout + out.stderr);
        assert.match(out.stderr, new RegExp(`release: ${phase} found 2 uncommitted change\\(s\\) that no v9\\.9\\.9 commit carries`));
        assert.match(out.stderr, /data\.txt/);
        assert.match(out.stderr, /new\.txt/);
        assert.equal(r.git("rev-parse", "HEAD").stdout.trim(), r.head);
      } finally {
        fs.rmSync(r.dir, { recursive: true, force: true });
      }
    });

    test(`${phase} with a clean tree gets past the uncommitted-change check`, () => {
      const r = stage();
      try {
        const out = r.run(phase);
        // The throwaway commit is unsigned and the repo has no remote, so the
        // phase still fails, but at the next step rather than at this check.
        assert.equal(out.status, 1, out.stdout + out.stderr);
        assert.doesNotMatch(out.stderr, /uncommitted change/);
        assert.match(out.stderr, phase === "commit" ? /signature is not Good/ : /release: FAIL/);
      } finally {
        fs.rmSync(r.dir, { recursive: true, force: true });
      }
    });
  }

  test("commit resumes in a clone that has origin/main but no local main", () => {
    const r = stage();
    try {
      // Stand origin/main in for main, as a release-branch-only clone has it.
      r.git("update-ref", "refs/remotes/origin/main", r.git("rev-parse", "main").stdout.trim());
      r.git("branch", "-D", "main");
      r.git("commit", "-q", "--allow-empty", "-m", "follow-up fix");
      const out = r.run("commit");
      assert.match(out.stdout, /the branch already carries a v9\.9\.9 commit \(resume mode\)/, out.stdout + out.stderr);
      assert.match(out.stderr, new RegExp(`existing commit ${r.head} signature is not Good`));
    } finally {
      fs.rmSync(r.dir, { recursive: true, force: true });
    }
  });

  test("commit refuses, without committing, when neither main nor origin/main exists", () => {
    const r = stage();
    try {
      r.git("branch", "-D", "main");
      r.git("commit", "-q", "--allow-empty", "-m", "follow-up fix");
      const head = r.git("rev-parse", "HEAD").stdout.trim();
      fs.writeFileSync(path.join(r.dir, "data.txt"), "e\n");
      const out = r.run("commit");
      assert.equal(out.status, 1, out.stdout + out.stderr);
      assert.match(out.stderr, /neither main nor origin\/main exists; run `git fetch origin main:refs\/remotes\/origin\/main`/);
      assert.equal(r.git("rev-parse", "HEAD").stdout.trim(), head, "no new commit");
    } finally {
      fs.rmSync(r.dir, { recursive: true, force: true });
    }
  });

  test("the refusal sends the operator back through commit, which verifies signatures, before push", () => {
    const r = stage();
    try {
      fs.writeFileSync(path.join(r.dir, "data.txt"), "c\n");
      const out = r.run("commit");
      assert.match(out.stderr, /Commit them as a follow-up commit on the release branch, or discard them, then run commit again, which verifies every branch commit's signature, and then push\./);
    } finally {
      fs.rmSync(r.dir, { recursive: true, force: true });
    }
  });

  test("commit resumes when the release commit sits under a follow-up commit", () => {
    const r = stage();
    try {
      fs.writeFileSync(path.join(r.dir, "data.txt"), "d\n");
      r.git("commit", "-q", "-am", "follow-up fix");
      const head = r.git("rev-parse", "HEAD").stdout.trim();
      const out = r.run("commit");
      // Resume mode verifies the signature rather than making a second release
      // commit; the throwaway commits are unsigned, so verification fails.
      assert.match(out.stdout, /the branch already carries a v9\.9\.9 commit \(resume mode\)/);
      // The release commit itself is verified, not only HEAD.
      assert.match(out.stderr, new RegExp(`existing commit ${r.head} signature is not Good`));
      assert.equal(r.git("rev-parse", "HEAD").stdout.trim(), head, "no new commit");
    } finally {
      fs.rmSync(r.dir, { recursive: true, force: true });
    }
  });
});

require("node:test").describe("review-bot findings posted as PR comments", () => {
  const test = require("node:test");
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  const path = require("node:path");
  const SRC = fs.readFileSync(path.join(__dirname, "..", "scripts", "release.js"), "utf8");
  const { _blockingBotFindings, CODEX_BOT_LOGIN } = require("../scripts/release.js");

  const finding = (id, at, title, badge = "P1") => ({
    id, login: CODEX_BOT_LOGIN, created_at: at, html_url: `https://example.invalid/c${id}`,
    body: `### 💡 Codex Review\n\nhttps://github.com/o/r/blob/abc/data/x.json#L1\n**<sub><sub>![${badge} Badge](https://img.shields.io/badge/${badge}-orange?style=flat)</sub></sub>  ${title}**\n\nDetails.`,
  });
  const clean = (id, at) => ({ id, login: CODEX_BOT_LOGIN, created_at: at, body: "Codex Review: Didn't find any major issues. :rocket:" });
  const summary = (id, at) => ({ id, login: CODEX_BOT_LOGIN, created_at: at, body: "<!-- codex-pull-request-review-summary -->\n## Codex Review Summary" });
  const thumbs = (at, login = CODEX_BOT_LOGIN) => ({ login, content: "+1", created_at: at });

  test("a finding comment with no later clean review blocks, with its badge and title", () => {
    const got = _blockingBotFindings([summary(1, "2026-10-05T07:00:00Z"), finding(2, "2026-10-05T07:33:47Z", "Clear the reboot factor when no patch exists")], [], []);
    assert.equal(got.length, 1);
    assert.equal(got[0].id, 2);
    assert.deepEqual(got[0].titles, ["P1 Clear the reboot factor when no patch exists"]);
    assert.equal(got[0].url, "https://example.invalid/c2");
  });

  test("a later clean comment or a later bot 👍 on the PR clears it", () => {
    const f = finding(2, "2026-10-05T07:33:47Z", "t");
    assert.deepEqual(_blockingBotFindings([f, clean(3, "2026-10-05T08:00:00Z")], [], []), []);
    assert.deepEqual(_blockingBotFindings([f], [thumbs("2026-10-05T08:00:00Z")], []), []);
  });

  test("a clean signal from before the finding, or from someone else, does not clear it", () => {
    const f = finding(2, "2026-10-05T07:33:47Z", "t");
    assert.equal(_blockingBotFindings([clean(1, "2026-10-05T07:00:00Z"), f], [thumbs("2026-10-05T07:10:00Z")], []).length, 1);
    assert.equal(_blockingBotFindings([f], [thumbs("2026-10-05T08:00:00Z", "dotCooCoo")], []).length, 1);
    const human = { ...clean(3, "2026-10-05T08:00:00Z"), login: "dotCooCoo" };
    assert.equal(_blockingBotFindings([f, human], [], []).length, 1);
  });

  test("an acknowledged comment id does not block; others still do", () => {
    const a = finding(2, "2026-10-05T07:00:00Z", "first", "P2");
    const b = finding(5, "2026-10-05T07:30:00Z", "second", "P0");
    const got = _blockingBotFindings([a, b], [], ["2"]);
    assert.deepEqual(got.map((x) => x.id), [5]);
    assert.deepEqual(got[0].titles, ["P0 second"]);
  });

  test("a finding comment whose date cannot be read blocks", () => {
    assert.equal(_blockingBotFindings([finding(2, "not a date", "t")], [thumbs("2026-10-05T08:00:00Z")], []).length, 1);
  });

  test("comments without a badge, and badge text from other authors, never block", () => {
    const human = { ...finding(2, "2026-10-05T07:00:00Z", "t"), login: "someone" };
    assert.deepEqual(_blockingBotFindings([summary(1, "2026-10-05T07:00:00Z"), human, clean(3, "2026-10-05T06:00:00Z")], [], []), []);
    assert.deepEqual(_blockingBotFindings([], [], []), []);
  });

  test("watch and merge both gate on the comment check, and the read throws on a bad response", () => {
    const watch = SRC.slice(SRC.indexOf("function cmdWatch"), SRC.indexOf("function cmdMerge"));
    const merge = SRC.slice(SRC.indexOf("function cmdMerge"), SRC.indexOf("function cmdTag"));
    assert.match(watch, /_botFindings\(prNum\)[\s\S]*process\.exit\(3\)/);
    assert.match(merge, /_botFindings\(prNum\)[\s\S]*throw new Error\("release: refusing to merge/);
    const reader = SRC.slice(SRC.indexOf("function _botFindings"), SRC.indexOf("function _printBotFindings"));
    assert.match(reader, /_captureOk\("gh"/, "a failed gh call throws rather than returning empty");
    assert.match(reader, /throw new Error\("release: unparseable/);
    assert.match(reader, /issues\/" \+ prNum \+ "\/comments", "--paginate"/);
    assert.match(reader, /issues\/" \+ prNum \+ "\/reactions", "--paginate"/);
  });
});
