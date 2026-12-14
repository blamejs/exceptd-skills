'use strict';

/**
 * tests/refresh-workflow.test.js
 *
 * Shape tests for .github/workflows/refresh.yml.
 *
 * The data-refresh path is split into two jobs:
 *   - refresh-data fetches upstream data with NO write credentials and a
 *     persist-credentials: false checkout.
 *   - open-pr carries contents:write + pull-requests:write, scoped to PR
 *     creation only, and depends on refresh-data.
 *
 * This file pins that split so a refactor can't re-merge the jobs or grant
 * the data-fetch job write credentials it doesn't need.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

function extractJobBlock(yml, jobName) {
  const lines = yml.split('\n');
  let startIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i] === `  ${jobName}:`) { startIdx = i; break; }
  }
  if (startIdx === -1) return null;
  let endIdx = lines.length;
  for (let i = startIdx + 1; i < lines.length; i++) {
    if (/^  [a-z][a-z0-9_-]*:\s*$/.test(lines[i])) { endIdx = i; break; }
  }
  return lines.slice(startIdx, endIdx).join('\n');
}

const PERM_DECL = (key, value) =>
  new RegExp(`^\\s+${key}:\\s+${value}\\s*$`, 'm');

test('A: refresh.yml has refresh-data job with NO write credentials', () => {
  const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8');
  const block = extractJobBlock(yml, 'refresh-data');
  assert.ok(block, 'refresh-data job must exist');
  assert.match(block, PERM_DECL('contents', 'read'));
  assert.ok(!PERM_DECL('contents', 'write').test(block),
    'refresh-data must NOT carry contents:write');
  assert.ok(!PERM_DECL('pull-requests', 'write').test(block),
    'refresh-data must NOT carry pull-requests:write');
  assert.ok(!PERM_DECL('issues', 'write').test(block),
    'refresh-data must NOT carry issues:write');
  // The checkout must persist-credentials: false in the no-creds job.
  assert.match(block, /persist-credentials:\s*false/);
});

test('A: refresh.yml has open-pr job with write credentials scoped here only', () => {
  const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8');
  const block = extractJobBlock(yml, 'open-pr');
  assert.ok(block, 'open-pr job must exist');
  assert.match(block, PERM_DECL('contents', 'write'));
  assert.match(block, PERM_DECL('pull-requests', 'write'));
  assert.match(block, /needs:\s*refresh-data/,
    'open-pr must depend on refresh-data');
});

test('only the field-update PR is set to merge by itself, and it adds no drafts', () => {
  const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8');
  const fields = extractJobBlock(yml, 'open-fields-pr');
  assert.ok(fields, 'open-fields-pr job must exist');
  assert.match(fields, /gh pr merge "\$PR_NUMBER" --auto --squash/);
  assert.match(fields, /branch: \$\{\{ needs\.refresh-data\.outputs\.fields_branch \}\}/);
  assert.match(fields, /name: Close earlier PRs a complete run replaces[\s\S]*?if: needs\.refresh-data\.outputs\.fields_complete == 'true'/,
    'an incomplete run must not close the pending PR');
  assert.match(fields, /if \[ "\$CHANGED" = "false" \]; then HEADS="\$HEADS data-refresh\/fields"; fi/);
  assert.match(fields, /!cancelled\(\) && github\.ref == 'refs\/heads\/main'/, 'only a run on main may write the PR branches');
  assert.match(fields, /if: always\(\) && steps\.bundle\.outcome == 'success'/, 'a failed download must not close the issues');
  assert.match(fields, /const held = complete \? '' : read\('\/tmp\/refresh-fields\/held\.md'\)/);
  assert.match(fields, /if \(complete\) \{\n[\s\S]*?prefix: '\[data\]'/, 'an incomplete run must not rewrite the main issue');
  const data = extractJobBlock(yml, 'refresh-data');
  assert.match(data, /for head in data-refresh\/fields data-refresh\/fields-partial; do/, 'the RFC statuses of both pending PRs are kept');
  assert.match(data, /BRANCH=data-refresh\/fields\n/);
  assert.match(data, /BRANCH="data-refresh\/fields-\$\(printf '%s' "\$SOURCE_INPUT" \| tr ',' '-'\)"/,
    'a run over some of the sources must not replace the full run\'s branch');
  assert.match(data, /\.complete"\)" != "true" \]; then\n\s+BRANCH=data-refresh\/fields-partial\n/,
    'a run that missed records must not replace a complete run\'s branch');
  assert.match(fields, /sign-commits: true/);
  assert.ok(!/--admin/.test(yml), 'no workflow step may bypass the required checks');
  assert.ok(!/gh pr merge/.test(extractJobBlock(yml, 'open-pr')), 'the draft PR must not merge by itself');
  assert.ok(!/gh pr merge/.test(extractJobBlock(yml, 'refresh-data')));
  const script = fs.readFileSync(path.join(ROOT, 'scripts', 'refresh-fields.js'), 'utf8');
  assert.match(script, /"--drift-only"/, 'the field update must not import new entries');
});

test('every run that replaces a pending field-update PR keeps its RFC statuses', () => {
  const data = extractJobBlock(fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8'), 'refresh-data');
  const keep = data.indexOf('git merge-file --ours "$RFC_FILE" /tmp/rfc-base.json /tmp/rfc-pending.json');
  assert.match(data, /OPEN=\$\(gh pr list [^\n]*--head "\$head" --state open/, 'a closed PR must not be merged back in');
  assert.ok(keep > 0 && keep < data.indexOf('node scripts/refresh-fields.js'), 'the pending RFC changes are merged before the field update runs');
  assert.match(data, /name: Keep the RFC statuses[^\n]*\n\s+if: [^\n]*steps\.scope\.outputs\.sources == '' \|\|/, 'an empty scope means every source');
  assert.doesNotMatch(data, /!contains\(steps\.scope\.outputs\.sources, 'rfc'\)/, 'an RFC sweep can miss records, so it keeps them too');
  assert.match(data, /if ! git -c safe\.directory='\*' diff --quiet HEAD -- data\/rfc-references\.json; then CHANGED=true; fi/);
});

test('the draft import starts from the checked-out tree and imports new entries only', () => {
  const data = extractJobBlock(fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8'), 'refresh-data');
  const restore = data.indexOf("checkout -- .");
  assert.ok(restore > data.indexOf('Upload the field-update bundle'), 'the tree is restored after the field bundle is saved');
  const calls = data.match(/node lib\/refresh-external\.js .*/g);
  assert.equal(calls.length, 2);
  for (const c of calls) assert.ok(data.indexOf(c) > restore);
  // The report of a dry-run dispatch covers existing entries too.
  assert.match(data, /if \[ "\$APPLY" = "true" \]; then\s+SCOPE_ARG="--new-only"/);
  assert.match(calls[0], /\$SCOPE_ARG/);
  assert.match(calls[1], /--apply --new-only/);
});

test('the jobs with write credentials unpack only data files', () => {
  const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8');
  for (const [job, pkg] of [['open-fields-pr', false], ['open-pr', true]]) {
    const block = extractJobBlock(yml, job);
    const source = /grep -Evx '([^']+)'/.exec(block)[1];
    assert.ok(block.indexOf('grep -Evx') < block.indexOf('tar -xzf'), `${job} checks the paths before unpacking`);
    const allowed = new RegExp(`^(?:${source})$`);
    for (const ok of ['data/cve-catalog.json', 'data/_indexes/_meta.json', 'sbom.cdx.json']) assert.match(ok, allowed);
    for (const bad of ['scripts/upsert-issue.js', '.github/workflows/ci.yml', 'data/../package.json', 'data/x.js', 'manifest.json', 'keys/public.pem']) {
      assert.doesNotMatch(bad, allowed, `${job} must reject ${bad}`);
    }
    assert.equal(allowed.test('package.json'), pkg);
    assert.doesNotMatch(block, /^\s+path: \.\s*$/m, `${job} must not download an artifact into the checkout`);
  }
});

test('scheduled reports update one issue and post no comments', () => {
  for (const f of ['refresh.yml', 'atlas-currency.yml']) {
    const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', f), 'utf8');
    assert.match(yml, /require\('\.\/scripts\/upsert-issue\.js'\)/, f);
    assert.ok(!/issues\.createComment/.test(yml), `${f} must not comment on every run`);
  }
});

test('A: monolithic refresh job is gone', () => {
  const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'refresh.yml'), 'utf8');
  assert.ok(!/^  refresh:\s*$/m.test(yml),
    'monolithic refresh job must be removed');
});
