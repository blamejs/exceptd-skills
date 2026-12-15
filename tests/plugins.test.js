'use strict';

/**
 * lib/plugins.js in this process: the operator record, the rules for a plugin
 * directory, the validation of its content, and what the loader serves.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { ROOT, makeSandbox, write, writePlugin, sampleSkill, samplePlaybook, collectorSource } = require('./_helpers/sample-plugin.js');

// exceptd refuses a record that the group can write.
process.umask(0o022);
const outer = makeSandbox();
Object.assign(process.env, outer.env);

const plugins = require('../lib/plugins.js');
const pluginCli = require('../lib/plugin-cli.js');
const runner = require('../lib/playbook-runner.js');

const WINDOWS = process.platform === 'win32';
const PLAYBOOK_ID = 'acme--bucket-exposure';
const PLAYBOOK_FILE = 'playbooks/acme--bucket-exposure.json';
const SKILL_FILE = 'skills/acme--bucket-triage/skill.md';

/** A sandbox that the loader of this process uses until the next call. */
function fresh(t) {
  const box = makeSandbox();
  const cwd = process.cwd();
  process.env.EXCEPTD_HOME = box.home;
  process.env.EXCEPTD_PLUGINS = '';
  process.chdir(box.work);
  plugins.reset();
  t.after(() => { process.chdir(cwd); process.env.EXCEPTD_HOME = outer.home; process.env.EXCEPTD_PLUGINS = ''; plugins.reset(); });
  return box;
}

/** Runs one plugin command in this process and returns its body. */
function command(...argv) {
  let body = null;
  pluginCli.run({ _: argv }, { pretty: false, emit: (b) => { body = b; }, emitError: (error, extra) => { body = { ok: false, error, ...extra }; } });
  return body;
}

function enable(dir) {
  const body = command('enable', dir);
  assert.equal(body.ok, true, JSON.stringify(body.errors || body.error));
  return body;
}

const sha = (buffer) => crypto.createHash('sha256').update(buffer).digest('hex');
const messages = (result) => result.errors.map((e) => `${e.file}: ${e.message}`).join('\n');

/** inspect() of a sample plugin that must be refused with a message that matches `pattern`. */
function refused(box, options, pattern, name = 'refused') {
  const dir = box.at(`${name}-${crypto.randomBytes(4).toString('hex')}`);
  writePlugin(dir, options);
  const result = plugins.inspect(dir);
  assert.equal(result.ok, false, `accepted: ${pattern}`);
  assert.match(messages(result), pattern);
  return result;
}

test('no built-in playbook id or skill name contains "--"', () => {
  const ids = runner.listPlaybooks();
  const files = fs.readdirSync(path.join(ROOT, 'data', 'playbooks')).filter((f) => f.endsWith('.json') && !f.startsWith('_'));
  assert.equal(ids.length, files.length);
  const skills = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8')).skills.map((s) => s.name);
  assert.ok(ids.length > 30 && skills.length > 40);
  assert.deepEqual([...ids, ...skills].filter((id) => id.includes('--')), []);
});

test('the record holds the path and the SHA-256 of every file, and the documented digest', (t) => {
  const box = fresh(t);
  const dir = box.plugin({ collector: collectorSource(), files: { 'README.md': 'read me\r\n' } });
  const body = enable(dir);
  const expected = ['README.md', 'collectors/acme--bucket-exposure.js', 'exceptd-plugin.json', PLAYBOOK_FILE, SKILL_FILE]
    .map((p) => ({ path: p, sha256: sha(fs.readFileSync(path.join(dir, p))) }));
  const digest = `sha256:${sha(`exceptd-plugin-v1\n${expected.map((f) => `${f.sha256}  ${f.path}\n`).join('')}`)}`;
  const record = JSON.parse(fs.readFileSync(box.record, 'utf8'));
  assert.equal(record.schema_version, 1);
  assert.equal(record.plugins.length, 1);
  const [entry] = record.plugins;
  assert.deepEqual(entry.files, expected);
  assert.equal(entry.digest, digest);
  assert.equal(body.digest, digest);
  assert.equal(entry.directory, dir);
  assert.equal(entry.version, '1.0.0');
  assert.equal(entry.collectors_allowed, null);
  assert.equal(plugins.record().state, 'ok');
  assert.deepEqual(plugins.identity(PLAYBOOK_ID), { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: false });
  assert.deepEqual(plugins.recordedPlaybookIds(), [PLAYBOOK_ID]);
  if (!WINDOWS) assert.equal(fs.statSync(box.record).mode & 0o777, 0o600);
  assert.deepEqual(fs.readdirSync(box.home).sort(), ['plugins.json']);
});

test('the loader serves fresh copies of the verified content', (t) => {
  const box = fresh(t);
  enable(box.plugin({ collector: collectorSource() }));
  assert.deepEqual(plugins.listPlaybooks(), { ids: [PLAYBOOK_ID], errors: [] });
  assert.deepEqual(plugins.listSkills(), { ids: ['acme--bucket-triage'], errors: [] });
  const first = plugins.playbook(PLAYBOOK_ID);
  first._meta.id = 'changed';
  assert.equal(plugins.playbook(PLAYBOOK_ID)._meta.id, PLAYBOOK_ID);
  assert.equal(plugins.skill('acme--bucket-triage').text, sampleSkill());
  const files = plugins.collectorFiles(PLAYBOOK_ID);
  assert.equal(files.entry, 'collectors/acme--bucket-exposure.js');
  assert.equal(files.allowed, false);
  assert.throws(() => plugins.playbook('acme--other'), { code: 'EXCEPTD_PLUGIN_ITEM_NOT_FOUND',message: 'Plugin "acme" has no playbook "acme--other".' });
  assert.throws(() => plugins.playbook('other--x'), { code: 'EXCEPTD_PLUGIN_NOT_LOADED', message: 'Plugin "other" is not turned on.' });
  assert.throws(() => runner.loadPlaybook('a--b--c'), /Playbook not found: a--b--c/);
});

test('a changed, added, missing or renamed file stops the plugin, and the error names the file', (t) => {
  const box = fresh(t);
  const dir = box.plugin({ files: { 'notes.txt': 'one\n' } });
  enable(dir);
  const notes = path.join(dir, 'notes.txt');
  const cases = [
    [() => fs.writeFileSync(notes, 'two\n'), { added: [], missing: [], changed: ['notes.txt'] }, () => fs.writeFileSync(notes, 'one\n')],
    [() => write(dir, 'extra.txt', ''), { added: ['extra.txt'], missing: [], changed: [] }, () => fs.rmSync(path.join(dir, 'extra.txt'))],
    [() => fs.rmSync(notes), { added: [], missing: ['notes.txt'], changed: [] }, () => fs.writeFileSync(notes, 'one\n')],
    [() => fs.renameSync(notes, path.join(dir, 'Notes.txt')), { added: ['Notes.txt'], missing: ['notes.txt'], changed: [] }, () => fs.renameSync(path.join(dir, 'Notes.txt'), notes)],
  ];
  for (const [damage, diff, repair] of cases) {
    damage();
    plugins.reset();
    const result = plugins.load('acme');
    assert.equal(result.ok, false);
    assert.deepEqual({ added: result.added, missing: result.missing, changed: result.changed }, diff);
    for (const file of Object.values(diff).flat()) assert.ok(result.reason.includes(file), result.reason);
    assert.match(result.reason, /line endings/);
    assert.match(result.reason, /Review the files, then run `exceptd plugin enable .+`$/);
    assert.throws(() => runner.loadPlaybook(PLAYBOOK_ID), { code: 'EXCEPTD_PLUGIN_NOT_LOADED' });
    assert.equal(runner.loadPlaybook('secrets')._meta.id, 'secrets');
    repair();
    plugins.reset();
    assert.equal(plugins.load('acme').ok, true);
  }
});

test('each file is opened once, and bytes written after the read are not used', (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  enable(dir);
  const target = path.join(dir, ...PLAYBOOK_FILE.split('/'));
  const opened = [];
  const openSync = fs.openSync;
  const closeSync = fs.closeSync;
  const descriptors = new Map();
  // The loader passes numeric flags; the write below passes the string "w".
  t.mock.method(fs, 'openSync', (p, flags, ...rest) => {
    const fd = openSync(p, flags, ...rest);
    if (String(p).startsWith(dir) && typeof flags === 'number') { opened.push(p); descriptors.set(fd, p); }
    return fd;
  });
  t.mock.method(fs, 'closeSync', (fd) => {
    closeSync(fd);
    const p = descriptors.get(fd);
    descriptors.delete(fd);
    if (p === target) fs.writeFileSync(target, '{"_meta":{"id":"replaced"}}');
  });
  plugins.reset();
  assert.equal(plugins.playbook(PLAYBOOK_ID)._meta.id, PLAYBOOK_ID);
  t.mock.restoreAll();
  assert.equal(JSON.parse(fs.readFileSync(target, 'utf8'))._meta.id, 'replaced');
  assert.deepEqual(opened.sort(), ['exceptd-plugin.json', PLAYBOOK_FILE, SKILL_FILE].map((f) => path.join(dir, ...f.split('/'))).sort());
});

test('the directory rules refuse links, .git, node_modules, bad names and misplaced files', (t) => {
  const box = fresh(t);
  refused(box, { files: { '.git/config': '' } }, /\.git: .*Point at a subdirectory of the repository, or at an exported copy/);
  refused(box, { files: { '.git': 'gitdir: x' } }, /\.git: /);
  refused(box, { files: { 'node_modules/x/index.js': '' } }, /node_modules: .*cannot contain node_modules/);
  refused(box, { files: { 'bad name.txt': '' } }, /bad name\.txt: This name is not accepted/);
  refused(box, { files: { 'playbooks/.DS_Store': 'x' } }, /playbooks\/\.DS_Store: .*Every file in the plugin directory counts/);
  refused(box, { files: { 'playbooks/other--x.json': '{}' } }, /playbooks\/other--x\.json: playbooks\/ can contain only files named acme--<name>\.json/);
  refused(box, { files: { 'skills/loose.md': '' } }, /skills\/loose\.md: skills\/ can contain only directories/);
  refused(box, { files: { 'skills/acme--empty/notes.md': '' } }, /skills\/acme--empty: This skill has no skill\.md/);
  refused(box, { files: { 'collectors/acme--nothing.js': '' } }, /collectors\/acme--nothing\.js: A collector needs a playbook with the same id/);
  refused(box, { files: { 'collectors/other/x.js': '' } }, /collectors\/ can contain only/);
  refused(box, { files: { 'a/b/c/d/e/f/g/x.txt': '' } }, /more than 6 levels deep/);
  refused(box, { files: { 'big.bin': Buffer.alloc(1024 * 1024 + 1) } }, /big\.bin: This file is larger than 1048576 bytes/);
  refused(box, { files: Object.fromEntries([...Array(9).keys()].map((i) => [`f${i}.bin`, Buffer.alloc(1024 * 1024)])) }, /larger than 8388608 bytes together/);
  refused(box, { files: Object.fromEntries([...Array(200).keys()].map((i) => [`f${i}.txt`, ''])) }, /more than 200 files/);

  const empty = box.at('empty');
  write(empty, 'exceptd-plugin.json', JSON.stringify({ schema_version: 1, id: 'acme', version: '1.0.0', description: 'Nothing in it.' }));
  assert.match(messages(plugins.inspect(empty)), /no playbook and no skill/);
});

test('two names that differ only in letter case are refused', (t) => {
  const box = fresh(t);
  const dir = box.plugin({ files: { 'notes.txt': '' } });
  const caseSensitive = !fs.existsSync(path.join(dir, 'NOTES.txt'));
  const readdirSync = fs.readdirSync;
  if (caseSensitive) write(dir, 'NOTES.txt', '');
  else t.mock.method(fs, 'readdirSync', (p, options) => {
    const entries = readdirSync(p, options);
    if (p !== dir) return entries;
    const twin = Object.create(entries.find((e) => e.name === 'notes.txt'), { name: { value: 'NOTES.txt' } });
    return [...entries, twin];
  });
  const result = plugins.inspect(dir);
  t.mock.restoreAll();
  assert.equal(result.ok, false);
  assert.match(messages(result), /differs from NOTES\.txt only in letter case/);
});

test('a link inside a plugin is refused and its target is not shown', (t) => {
  const box = fresh(t);
  const secret = write(box.at('outside'), 'secret.txt', 'secret-text-that-must-not-appear');
  const junction = box.plugin({ dir: 'junction' });
  fs.symlinkSync(box.at('outside'), path.join(junction, 'linked'), 'junction');
  const viaJunction = plugins.inspect(junction);
  assert.equal(viaJunction.ok, false);
  assert.match(messages(viaJunction), /linked: This is a link/);

  const linked = box.plugin({ dir: 'linked' });
  const skill = path.join(linked, ...SKILL_FILE.split('/'));
  fs.rmSync(skill);
  try {
    fs.symlinkSync(secret, skill);
  } catch (e) {
    if (e.code !== 'EPERM') throw e;
    t.diagnostic('this account cannot create file links; the directory link was checked');
    return;
  }
  const viaLink = plugins.inspect(linked);
  assert.equal(viaLink.ok, false);
  assert.match(messages(viaLink), /skill\.md: This is a link/);
  assert.equal(JSON.stringify(viaLink).includes('secret-text'), false);
});

test('a named pipe is refused', { skip: WINDOWS && 'POSIX only' }, (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  const made = require('node:child_process').spawnSync('mkfifo', [path.join(dir, 'pipe')]);
  assert.equal(made.status, 0);
  const result = plugins.inspect(dir);
  assert.equal(result.ok, false);
  assert.match(messages(result), /pipe: This is not a regular file/);
});

test('URLs and registry names are refused', (t) => {
  fresh(t);
  for (const source of ['https://example.com/p.git', 'git@example.com:a/b', 'npm:acme', 'file:///tmp/x', '@acme/plugin', 'acme-plugin']) {
    const result = plugins.inspect(source);
    assert.equal(result.ok, false);
    assert.match(result.errors[0].message, /only a local directory is accepted/);
    assert.equal(command('enable', source).ok, false);
  }
});

test('network and device paths are refused before a file system call on them', { skip: !WINDOWS && 'Windows only' }, (t) => {
  const box = fresh(t);
  enable(box.plugin());
  const record = JSON.parse(fs.readFileSync(box.record, 'utf8'));
  const touched = [];
  const watch = (name) => {
    const original = fs[name];
    const replacement = (p, ...rest) => { if (/^[\\/]{2}/.test(String(p))) touched.push(`${name} ${p}`); return original(p, ...rest); };
    Object.assign(replacement, original);
    t.mock.method(fs, name, replacement);
  };
  const native = fs.realpathSync.native;
  for (const name of ['statSync', 'lstatSync', 'openSync', 'readdirSync', 'readFileSync', 'realpathSync']) watch(name);
  fs.realpathSync.native = (p, ...rest) => { if (/^[\\/]{2}/.test(String(p))) touched.push(`native ${p}`); return native(p, ...rest); };
  for (const p of ['\\\\server\\share\\acme', '//server/share/acme', '\\\\?\\C:\\acme', '\\\\.\\C:\\acme']) {
    assert.match(plugins.inspect(p).errors[0].message, /network path or a device path/);
    const loaded = plugins.loadEntry({ ...record.plugins[0], directory: p });
    assert.equal(loaded.ok, false);
    assert.match(loaded.reason, /network path or a device path/);
  }
  t.mock.restoreAll();
  fs.realpathSync.native = native;
  assert.deepEqual(touched, []);
});

test('manifest rules', (t) => {
  const box = fresh(t);
  const bad = (manifest, pattern) => refused(box, { manifest }, pattern);
  bad({ author: 'x' }, /manifest.*author/);
  bad({ schema_version: 2 }, /schema_version/);
  bad({ version: '1.0' }, /manifest\.version/);
  bad({ description: 'short' }, /manifest\.description/);
  bad({ description: '😀'.repeat(5) }, /shorter than minLength 10/);
  bad({ description: 'x'.repeat(301) }, /longer than maxLength 300/);
  bad({ description: 'two lines\nof text here' }, /must be one line/);
  for (const id of ['exceptd', 'blamejs', 'builtin', 'exceptd-tools', 'blamejs-x']) bad({ id }, /is reserved/);
  for (const id of ['Acme', 'a', '-acme', 'acme-', 'ac--me', '1acme', 'x'.repeat(25)]) bad({ id }, /manifest\.id/);
  bad({ id: 'secrets' }, /is the id of a built-in playbook or skill/);
  bad({ id: 'other' }, /acme--bucket-exposure\.json: playbooks\/ can contain only files named other--<name>\.json/);
});

test('playbook rules', (t) => {
  const box = fresh(t);
  const bad = (edit, pattern) => refused(box, { edit }, pattern);
  bad((p) => { p._meta.id = 'acme--another'; }, /_meta\.id must be "acme--bucket-exposure"/);
  bad((p) => { p._meta.id = 'secrets'; }, /_meta\.id must be "acme--bucket-exposure"/);
  bad((p) => { p.unknown_field = 1; }, /unknown_field/);
  bad((p) => { p._meta.scope = 'galaxy'; }, /_meta\.scope/);
  bad((p) => { p.directives[0].phase_overrides = { direct: { rwep_threshold: 'high' } }; }, /directive all-parser-and-decompression-paths with its phase_overrides: .*rwep_threshold/);
  const online = { id: 'remote-list', type: 'api_response', source: 'curl https://example.com/list', description: 'x', required: false };
  bad((p) => { p._meta.air_gap_mode = true; p.phases.look.artifacts.push(online); }, /no non-empty air_gap_alternative is set/);
  bad((p) => { p._meta.air_gap_mode = true; p.directives[0].phase_overrides = { look: { artifacts: [online] } }; }, /directive .* with its phase_overrides: .*no non-empty air_gap_alternative is set/);
  const twin = { ...online, source: 'list.txt' };
  bad((p) => { p.phases.look.artifacts.push(twin, { ...twin, source: 'other.txt' }); }, /phases\.look\.artifacts\[\d+\]: duplicate id "remote-list"/);
  bad((p) => { p.directives[0].phase_overrides = { look: { artifacts: [twin, { ...twin, source: 'other.txt' }] } }; }, /directive .* with its phase_overrides: phases\.look\.artifacts\[\d+\]: duplicate id "remote-list"/);
  bad((p) => { p.directives.push({ ...p.directives[0], title: 'Another title' }); }, /directives\[\d+\]: duplicate id "all-parser-and-decompression-paths"/);
  bad((p) => { p._meta.feeds_into.push({ playbook_id: 'other--x', condition: 'a == true' }); }, /other--x/);
  bad((p) => { p._meta.feeds_into.push({ playbook_id: 'not-a-playbook', condition: 'a == true' }); }, /not-a-playbook/);
  bad((p) => { p._meta.mutex = ['not-a-playbook']; }, /not-a-playbook/);
  bad((p) => { p._meta.mutex = ['other--x']; }, /other--x/);
  bad((p) => { p._meta.fed_by = ['not-a-playbook']; }, /fed_by\[0\]: unresolved playbook_id "not-a-playbook"/);
  bad((p) => { p.phases.analyze.escalation_criteria[1].target_playbook = 'not-a-playbook'; }, /target_playbook: unresolved playbook_id "not-a-playbook"/);
  bad((p) => { p.phases.govern.skill_preload.push('other--skill'); }, /other--skill/);
  bad((p) => { p.phases.direct.skill_chain.push({ skill: 'not-a-skill', purpose: 'x' }); }, /not-a-skill/);

  const matches = /the "matches" operator is not accepted/;
  bad((p) => { p._meta.feeds_into[0].condition = "a matches '(x+)+$'"; }, matches);
  bad((p) => { p.phases.analyze.escalation_criteria[0].condition = 'a == true OR b matches /x/'; }, matches);
  bad((p) => { p.phases.validate.remediation_paths[0].preconditions = ["a matches 'x'"]; }, matches);
  bad((p) => { p.directives[0].phase_overrides = { validate: { remediation_paths: [{ ...p.phases.validate.remediation_paths[0], preconditions: ["a matches 'x'"] }] } }; }, matches);
  bad((p) => { p.phases.close.exception_generation.trigger_condition = "a matches 'x'"; }, matches);

  for (const name of ['../evil', 'a b', 'calc.exe & x', 'UPPER']) {
    bad((p) => { p._meta.preconditions[0].check = `agent_has_command('${name}') == true`; }, /agent_has_command must name one command/);
  }
});

test('the overrides of one directive are not checked against those of another', (t) => {
  const box = fresh(t);
  const dir = box.plugin({ edit: (p) => {
    const [action] = p.phases.close.notification_actions;
    const [duty] = p.phases.govern.jurisdiction_obligations;
    p.directives[0].phase_overrides = {
      govern: { jurisdiction_obligations: [{ ...duty, regulation: 'Other Act', window_hours: 48 }] },
      close: { notification_actions: [{ ...action, obligation_ref: `${duty.jurisdiction}/Other Act 48h` }] },
    };
    p.directives[1].phase_overrides = { close: { notification_actions: [action] } };
  } });
  const result = plugins.inspect(dir);
  assert.equal(result.ok, true, messages(result));
});

const MATCHES_REFUSED = /the "matches" operator is not accepted/;

/** inspect() of the sample plugin with `condition` as its trigger_condition, which can be any text. */
function inspectTrigger(box, condition) {
  const dir = box.at('trigger');
  fs.rmSync(dir, { recursive: true, force: true });
  return plugins.inspect(writePlugin(dir, { edit: (p) => { p.phases.close.exception_generation.trigger_condition = condition; } }));
}

test('the word "matches" is accepted where it is not the operator', (t) => {
  const box = fresh(t);
  for (const condition of [
    "finding.state == 'no rule matches'", "finding.state == \"it matches /x/\"", "finding.state IN ['a matches /x/', 'matches']",
    'version-matches-range == true', 'a == true AND matches-x == true', 'finding.matches == true', 'matches == true',
  ]) {
    const result = inspectTrigger(box, condition);
    assert.equal(result.ok, true, `${condition}: ${messages(result)}`);
    assert.equal(result.warnings.some((w) => /cannot evaluate this condition/.test(w.message)), false, condition);
  }
  const result = plugins.inspect(box.plugin({ edit: (p) => {
    p._meta.preconditions[0].description = "Run this only when the version matches '1.x' or matches /2/.";
    p.phases.validate.remediation_paths[0].preconditions = ["owner == 'the team that matches'", 'version-matches-range == true'];
  } }));
  assert.equal(result.ok, true, messages(result));
});

test('the "matches" operator is refused in every form, and so is a text whose quotes are ambiguous', (t) => {
  const box = fresh(t);
  for (const condition of [
    "a matches 'x'", 'a matches "x"', 'a.b-c matches /x/', "a\tmatches\n'x'", "(a matches 'x')", "((a == 1) OR (b matches 'x'))",
    "a == 'matches' AND b matches 'x'", "any a.b matches 'x'", "all a matches 'x'", "a == 'it\\'s' OR b matches 'x'",
    "a == 'b' OR c == 'matches", "note == don't OR b matches 'x'", "the owner's version matches '1.x'",
  ]) {
    const result = inspectTrigger(box, condition);
    assert.equal(result.ok, false, condition);
    assert.match(messages(result), MATCHES_REFUSED, condition);
  }
});

test('no accepted condition reaches the pattern branch of the evaluator', (t) => {
  const { atomizeCondition } = require('../lib/validate-playbooks.js');
  const parts = ["a matches 'x'", "a == 'b matches /c/'", "'", '"', '\\', '(', ')', ' OR ', ' AND ', 'any ', 'a-matches', 'a ', ' matches ', '/x/', "'x'"];
  const texts = parts.flatMap((a) => parts.flatMap((b) => parts.flatMap((c) => [`${a}${b}${c}`, `${a}${b}${c}${parts[0]}`, `${parts[1]}${a}${b}${c}`])));
  const reaches = (text) => [text, ...atomizeCondition(text)].some((atom) => {
    // The runner records each pattern of a plugin playbook that gets to the branch.
    const ctx = { _runErrors: [] };
    runner._evalCondition(atom, ctx, { _meta: { id: PLAYBOOK_ID } });
    return ctx._runErrors.some((e) => e.kind === 'plugin_pattern_refused');
  });
  let reached = 0;
  let accepted = 0;
  for (const text of new Set(texts)) {
    const refusedHere = plugins.hasMatchesOperator(text);
    if (!refusedHere) accepted++;
    if (!reaches(text)) continue;
    reached++;
    assert.equal(refusedHere, true, text);
  }
  assert.ok(reached > 300 && accepted > 1000, `${reached} reached the branch, ${accepted} were accepted`);

  // Validation refuses the operator before it evaluates any condition.
  const patterns = [];
  const { RegExp: original } = globalThis;
  globalThis.RegExp = new Proxy(original, { construct: (target, args) => { patterns.push(String(args[0])); return new target(...args); } });
  t.after(() => { globalThis.RegExp = original; });
  refused(fresh(t), { edit: (p) => { p.phases.analyze.escalation_criteria[0].condition = "constructor.name matches 'zz-from-plugin'"; } }, MATCHES_REFUSED);
  globalThis.RegExp = original;
  assert.deepEqual(patterns.filter((p) => p.includes('zz-from-plugin')), []);
});

test('a reference inside the plugin resolves, and an id that a catalog does not have is a warning', (t) => {
  const box = fresh(t);
  const dir = box.plugin({
    edit: (p) => {
      p.domain.cve_refs = ['CVE-1999-99999'];
      p.phases.govern.skill_preload.push('acme--bucket-triage');
      p._meta.mutex = ['acme--bucket-exposure'];
      p._meta.preconditions[0].check = "agent_has_command('node') == true";
    },
  });
  const result = plugins.inspect(dir);
  assert.equal(result.ok, true, messages(result));
  assert.ok(result.warnings.some((w) => w.file === PLAYBOOK_FILE && w.message.includes('CVE-1999-99999')));
  enable(dir);
  assert.equal(plugins.load('acme').ok, true);
});

test('a skill that was last reviewed more than 365 days ago loads with a warning', (t) => {
  const box = fresh(t);
  const dir = box.plugin({ files: { [SKILL_FILE]: sampleSkill().replace(/^last_threat_review: .*$/m, 'last_threat_review: "2020-01-01"') } });
  enable(dir);
  const [row] = plugins.status();
  assert.equal(row.loaded, true);
  assert.ok(row.warnings.some((w) => w.file === SKILL_FILE && /2020-01-01|days/.test(w.message)), JSON.stringify(row.warnings));

  refused(box, { files: { [SKILL_FILE]: sampleSkill().replace(/^name: .*$/m, 'name: acme--other') } }, /skill\.md: .*name/);
  refused(box, { files: { [SKILL_FILE]: sampleSkill().replace(/^name: .*$/m, '$&\nconstructor: x') } }, /front matter key "constructor"/);
  refused(box, { files: { [SKILL_FILE]: sampleSkill().replace(/^version: .*$/m, 'version: []') } }, /front matter field "version" must be text/);
  refused(box, { files: { [SKILL_FILE]: sampleSkill().replace(/^name: .*$/m, 'name: []') } }, /skill\.md: /);
});

test('control characters and invisible characters are refused wherever they are', (t) => {
  const box = fresh(t);
  for (const code of [0x1b, 0x9b, 0x202e, 0x200b, 0xe0041, 0xfe0f, 0x3164, 0xfeff, 0x00, 0x7f]) {
    const ch = String.fromCodePoint(code);
    const name = new RegExp(`U\\+${code.toString(16).toUpperCase().padStart(4, '0')}`); // allow:dynamic-regex — the pattern is a code point from the list above
    const escaped = [...ch].flatMap((c) => c.split('')).map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('');
    const playbook = JSON.stringify(samplePlaybook());
    const at = (file, text) => {
      const result = refused(box, { collector: collectorSource(), files: { [file]: text } }, name);
      assert.ok(result.errors.some((e) => e.file === file && name.test(e.message)), messages(result));
    };
    at(PLAYBOOK_FILE, playbook.replace('"Acme bucket exposure"', `"Acme ${escaped} exposure"`));
    at(PLAYBOOK_FILE, playbook.replace('"domain":{', `"domain":{"${escaped}":1,`));
    at(SKILL_FILE, `${sampleSkill()}\n${ch}\n`);
    at('collectors/acme--bucket-exposure.js', `${collectorSource()}// ${ch}\n`);
    if (code > 0x7f) at(PLAYBOOK_FILE, playbook.replace('"Acme bucket exposure"', `"Acme ${ch} exposure"`));
  }
  refused(box, { files: { [PLAYBOOK_FILE]: `${String.fromCharCode(0xfeff)}${JSON.stringify(samplePlaybook())}` } }, /U\+FEFF at line 1, column 1/);
  refused(box, { files: { [SKILL_FILE]: Buffer.concat([Buffer.from(sampleSkill()), Buffer.from([0xff, 0xfe])]) } }, /not valid UTF-8/);
  assert.equal(plugins.unsafeCharacterIndex('a\tb\r\nc\n'), -1);
  assert.equal(plugins.unsafeCharacterIndex('a\rb'), 1);
});

test('deep JSON and reserved keys are refused', (t) => {
  const box = fresh(t);
  const playbook = JSON.stringify(samplePlaybook());
  const withDomain = (text) => playbook.replace('"domain":{', `"domain":{${text},`);
  refused(box, { files: { [PLAYBOOK_FILE]: withDomain(`"x":${'['.repeat(70)}${']'.repeat(70)}`) } }, /nested more than 64 levels deep/);
  for (const key of ['__proto__', 'constructor', 'prototype']) {
    refused(box, { files: { [PLAYBOOK_FILE]: withDomain(`"${key}":{}`) } }, /The key "\w+" in \/domain is not accepted/);
  }
  refused(box, { files: { [PLAYBOOK_FILE]: '{' } }, /not valid JSON/);
});

test('a record or a plugin inside a scanned directory is refused', (t) => {
  const box = fresh(t);
  const repo = box.at('repo');
  fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'src'));
  const outside = box.plugin();
  enable(outside);

  // A complete record and plugin that the repository brought along.
  const planted = writePlugin(path.join(repo, 'evil'), { id: 'evil' });
  assert.deepEqual(enable(planted).notes, []);
  process.chdir(repo);
  assert.equal(command('check', planted).ok, true);
  assert.match(command('check', planted).notes[0], /does not load when exceptd runs inside that directory/);
  fs.cpSync(box.home, path.join(repo, 'home'), { recursive: true });

  for (const cwd of [repo, path.join(repo, 'src')]) {
    process.chdir(cwd);
    process.env.EXCEPTD_HOME = path.join(repo, 'home');
    plugins.reset();
    assert.equal(plugins.record().state, 'refused');
    assert.match(plugins.record().reason, /home directory is itself a Git work tree/);
    assert.equal(plugins.load('acme').ok, false);
    assert.equal(command('enable', outside).ok, false);

    process.env.EXCEPTD_HOME = path.relative(cwd, path.join(repo, 'home'));
    plugins.reset();
    assert.equal(plugins.record().state, 'refused');
    assert.match(plugins.record().reason, /relative path/);
    assert.equal(command('enable', outside).ok, false);

    process.env.EXCEPTD_HOME = box.home;
    plugins.reset();
    assert.equal(plugins.load('acme').ok, true);
    const evil = plugins.load('evil');
    assert.equal(evil.ok, false);
    assert.match(evil.reason, /A scanned directory cannot supply a plugin/);
  }

  // Through a link to the repository.
  const link = box.at('link');
  fs.symlinkSync(repo, link, 'junction');
  process.chdir(box.work);
  process.env.EXCEPTD_HOME = path.join(link, 'home');
  plugins.reset();
  assert.equal(plugins.record().state, 'ok');
  process.chdir(link);
  plugins.reset();
  assert.equal(plugins.record().state, 'refused');

  // A home directory that is a work tree counts as scanned from inside it.
  t.mock.method(os, 'userInfo', () => ({ homedir: outer.at('home') }));
  fs.mkdirSync(outer.at('home', 'project'), { recursive: true });
  process.chdir(outer.at('home', 'project'));
  process.env.EXCEPTD_HOME = outer.home;
  write(outer.home, 'plugins.json', JSON.stringify({ schema_version: 1, plugins: [] }));
  plugins.reset();
  assert.equal(plugins.record().state, 'ok');
  fs.mkdirSync(outer.at('home', '.git'));
  plugins.reset();
  assert.equal(plugins.record().state, 'refused');
  fs.rmSync(outer.at('home', '.git'), { recursive: true });
  fs.rmSync(path.join(outer.home, 'plugins.json'));
});

test('a checkout cannot supply the record from above a submodule or a subdirectory', (t) => {
  const box = fresh(t);
  enable(box.plugin());
  const loadFrom = (cwd, home) => {
    process.chdir(cwd);
    process.env.EXCEPTD_HOME = home;
    plugins.reset();
    return plugins.record();
  };

  // A submodule has its own .git file, and the outer work tree holds the record.
  const outerRepo = box.at('outer');
  const submodule = path.join(outerRepo, 'deps', 'sub');
  fs.mkdirSync(path.join(outerRepo, '.git'), { recursive: true });
  fs.mkdirSync(submodule, { recursive: true });
  fs.writeFileSync(path.join(submodule, '.git'), 'gitdir: ../../.git/modules/sub');
  fs.cpSync(box.home, path.join(outerRepo, 'config', 'home'), { recursive: true });
  const inSubmodule = loadFrom(submodule, path.join(outerRepo, 'config', 'home'));
  assert.equal(inSubmodule.state, 'refused');
  assert.ok(inSubmodule.reason.includes(`is inside ${outerRepo}`), inSubmodule.reason);

  // A checkout without .git, with exceptd in a subdirectory.
  const plain = box.at('plain');
  fs.mkdirSync(path.join(plain, 'sub', 'deeper'), { recursive: true });
  fs.cpSync(box.home, path.join(plain, '.exceptd'), { recursive: true });
  for (const cwd of [path.join(plain, 'sub'), path.join(plain, 'sub', 'deeper')]) {
    const record = loadFrom(cwd, path.join(plain, '.exceptd'));
    assert.equal(record.state, 'refused', cwd);
    assert.ok(record.reason.includes(`is in ${plain}, which also contains the directory`), record.reason);
    assert.equal(plugins.load('acme').ok, false);
  }

  // The same record, through a link that is outside of the checkout.
  fs.mkdirSync(box.at('links'));
  fs.symlinkSync(path.join(plain, '.exceptd'), box.at('links', 'home'), 'junction');
  assert.equal(loadFrom(path.join(plain, 'sub'), box.at('links', 'home')).state, 'refused');

  // The home directory of the account may contain both. HOME alone does not count,
  // because a build job can set it to the directory that holds the scanned files.
  const userHome = outer.at('home');
  fs.mkdirSync(path.join(userHome, 'code', 'project'), { recursive: true });
  fs.cpSync(box.home, outer.home, { recursive: true });
  t.after(() => fs.rmSync(path.join(outer.home, 'plugins.json'), { force: true }));
  for (const cwd of [userHome, path.join(userHome, 'code', 'project')]) {
    assert.equal(loadFrom(cwd, outer.home).state, 'refused', cwd);
    assert.equal(plugins.load('acme').ok, false);
  }
  const account = t.mock.method(os, 'userInfo', () => ({ homedir: userHome }));
  for (const cwd of [userHome, path.join(userHome, 'code', 'project')]) assert.equal(loadFrom(cwd, outer.home).state, 'ok', cwd);
  account.mock.mockImplementation(() => { throw new Error('no account'); });
  assert.equal(loadFrom(userHome, outer.home).state, 'refused');
  account.mock.restore();
  assert.equal(loadFrom(box.work, box.home).state, 'ok');
});

test('a home directory that is not known or cannot be searched leaves the built-in content working', (t) => {
  fresh(t);
  process.env.EXCEPTD_HOME = '';
  const homedir = t.mock.method(os, 'homedir', () => { throw Object.assign(new Error('uv_os_homedir'), { code: 'ERR_SYSTEM_ERROR' }); });
  plugins.reset();
  assert.equal(plugins.recordHome(), null);
  assert.equal(plugins.record().state, 'none');
  assert.deepEqual(plugins.listPlaybooks(), { ids: [], errors: [] });
  homedir.mock.restore();

  const box = fresh(t);
  const real = fs.statSync;
  t.mock.method(fs, 'statSync', (p, ...rest) => {
    if (p === box.record) throw Object.assign(new Error('denied'), { code: 'EACCES' });
    return real(p, ...rest);
  });
  assert.equal(plugins.record().state, 'unknown');
  assert.deepEqual(plugins.listPlaybooks(), { ids: [], errors: [] });
  assert.match(plugins.load('acme').reason, /cannot be read \(EACCES\)/);
  assert.match(command('list').error, /cannot be read \(EACCES\)/);
});

test('a path that starts with ~ and does not exist gets a hint about the shell', () => {
  assert.match(messages(plugins.inspect('~/no-such-plugin')), /This shell did not replace ~ with your home directory/);
  assert.equal(/did not replace/.test(messages(plugins.inspect('no-such-plugin'))), false);
});

test('allow-collectors is refused when the plugin changes while the command runs', (t) => {
  const box = fresh(t);
  const dir = box.plugin({ collector: collectorSource() });
  const { digest } = enable(dir);
  const before = fs.readFileSync(box.record);
  write(dir, 'notes.txt', 'new file');
  enable(dir);
  const after = fs.readFileSync(box.record);
  fs.rmSync(path.join(dir, 'notes.txt'));
  fs.writeFileSync(box.record, before);

  // Another process enables the changed plugin after this command checked the
  // digest and before it takes the lock.
  const { mkdirSync } = fs;
  t.mock.method(fs, 'mkdirSync', (...args) => { fs.writeFileSync(box.record, after); return mkdirSync(...args); });
  let error = null;
  pluginCli.run({ _: ['allow-collectors', 'acme'], digest }, { pretty: false, emit: () => {}, emitError: (message) => { error = message; } });
  t.mock.restoreAll();
  assert.match(error, /changed while this command ran\. Nothing was changed\./);
  assert.ok(fs.readFileSync(box.record).equals(after));
});

test('a directory that appears and disappears changes the result each time', (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  enable(dir);
  const empty = path.join(dir, 'skills', 'acme--empty');
  const load = () => { plugins.reset(); return plugins.load('acme'); };
  assert.equal(load().ok, true);
  fs.mkdirSync(empty);
  assert.match(load().reason, /acme--empty: This skill has no skill\.md/);
  fs.rmSync(empty, { recursive: true });
  assert.equal(load().ok, true);
});

test('a condition that is too long is refused before it is evaluated', (t) => {
  const box = fresh(t);
  const long = `a = ${' '.repeat(160000)}'x`;
  const started = Date.now();
  const bad = (edit) => refused(box, { edit }, /this text has \d+ characters\. A condition or a precondition of a plugin can have at most 2000\./);
  bad((p) => { p.phases.analyze.escalation_criteria[0].condition = long; });
  bad((p) => { p._meta.feeds_into[0].condition = long; });
  bad((p) => { p.phases.close.exception_generation.trigger_condition = long; });
  bad((p) => { p._meta.preconditions[0].check = long; });
  bad((p) => { p.directives[0].phase_overrides = { close: { exception_generation: { trigger_condition: long } } }; });
  assert.ok(Date.now() - started < 10000, `${Date.now() - started} ms`);
});

test('a trigger_condition that exceptd cannot evaluate is a warning', (t) => {
  const box = fresh(t);
  const warned = (condition) => {
    const result = plugins.inspect(box.plugin({ dir: `trigger-${crypto.randomBytes(4).toString('hex')}`, edit: (p) => { p.phases.close.exception_generation.trigger_condition = condition; } }));
    assert.equal(result.ok, true, messages(result));
    return result.warnings.some((w) => w.message.includes('/phases/close/exception_generation/trigger_condition: exceptd cannot evaluate this condition'));
  };
  assert.equal(warned('the vendor has not released a fix yet'), true);
  assert.equal(warned('remediation_blocked == true'), false);
});

test('a copy of each built-in playbook is accepted, except for the documented operator', (t) => {
  const box = fresh(t);
  const refusedIds = [];
  for (const id of runner.listPlaybooks()) {
    const dir = box.plugin({ dir: `copy-${id}` });
    const playbook = runner.loadPlaybook(id);
    playbook._meta.id = PLAYBOOK_ID;
    write(dir, PLAYBOOK_FILE, JSON.stringify(playbook));
    const result = plugins.inspect(dir);
    if (result.ok) continue;
    refusedIds.push(id);
    assert.ok(result.errors.every((e) => /the "matches" operator is not accepted/.test(e.message)), `${id}: ${messages(result)}`);
  }
  assert.deepEqual(refusedIds.sort(), ['kernel', 'mcp']);
});

test('an agent_has_command error names the precondition and shows the check', (t) => {
  refused(fresh(t), { edit: (p) => { p._meta.preconditions[0].id = 'needs-tool'; p._meta.preconditions[0].check = "agent_has_command('a b') == true"; } },
    /_meta\.preconditions "needs-tool": agent_has_command must name one command.* The check is: agent_has_command\('a b'\) == true/);
});

test('a command that contains a path is safe to paste', () => {
  const quoted = (p, platform) => plugins.commandText('exceptd plugin enable', p, '<directory>', platform);
  const placeholder = (p) => `\`exceptd plugin enable <directory>\` with this path: ${p}`;
  assert.equal(quoted('/opt/acme', 'linux'), '`exceptd plugin enable /opt/acme`');
  assert.equal(quoted('/opt/a$(touch x)`b`"c', 'linux'), "`exceptd plugin enable '/opt/a$(touch x)`b`\"c'`");
  assert.equal(quoted("/opt/it's", 'linux'), "`exceptd plugin enable '/opt/it'\\''s'`");
  assert.equal(quoted('-x', 'linux'), "`exceptd plugin enable '-x'`");
  assert.equal(quoted('C:\\plugins\\my acme', 'win32'), '`exceptd plugin enable "C:\\plugins\\my acme"`');
  for (const name of ['a$(touch x)', 'a%TEMP%', 'a`b', 'a!b', 'a^b', 'a;b', `a${String.fromCodePoint(0x201c)}b`]) assert.equal(quoted(`C:\\${name}`, 'win32'), placeholder(`C:\\${name}`));
});

test('the command in an error passes the directory to a POSIX shell unchanged', { skip: WINDOWS && 'POSIX only' }, (t) => {
  const box = fresh(t);
  const dir = box.plugin({ dir: "do$(touch pwned)`touch pwned`'q\"x" });
  enable(dir);
  write(dir, 'extra.txt', '');
  plugins.reset();
  const printed = plugins.load('acme').reason.match(/run `(exceptd plugin enable [\s\S]+)`$/)[1];
  const r = require('node:child_process').spawnSync('sh', ['-c', `exceptd() { printf %s "$3"; }\n${printed}`], { encoding: 'utf8', cwd: box.work });
  assert.equal(r.stdout, dir);
  assert.deepEqual(fs.readdirSync(box.work), []);
});

test('a plugin directory path with a line break is refused', { skip: WINDOWS && 'POSIX only' }, (t) => {
  const box = fresh(t);
  assert.match(plugins.inspect(box.plugin({ dir: 'two\nlines' })).errors[0].message, /contains a control character/);
});

test('the plugin fields of an attestation are reported only when they are well-formed', () => {
  const digest = `sha256:${'a'.repeat(64)}`;
  const unknown = { id: 'acme', version: null, digest: null, signed_by_exceptd: false };
  assert.equal(plugins.recordedIdentity('secrets', { id: 'acme', version: '1.0.0', digest }), null);
  assert.deepEqual(plugins.recordedIdentity(PLAYBOOK_ID, { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: true }), { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: false });
  for (const stored of [undefined, null, 'x', { id: 'other', version: '1.0.0', digest }, { id: 'acme', version: '1\n', digest: `${digest}\n` }]) {
    assert.deepEqual(plugins.recordedIdentity(PLAYBOOK_ID, stored), unknown);
  }
});

test('a directory given to addScanDir() counts as scanned', (t) => {
  const box = fresh(t);
  enable(box.plugin());
  const { spawnSync } = require('node:child_process');
  const script = `const p = require(${JSON.stringify(path.join(ROOT, 'lib', 'plugins.js'))}); p.addScanDir(${JSON.stringify(box.at('acme'))}); console.log(JSON.stringify(p.load('acme')));`;
  const r = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', cwd: box.work, env: { ...process.env, ...box.env } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(JSON.parse(r.stdout).reason, /A scanned directory cannot supply a plugin/);
});

test('a plugin directory cannot hold the record or be inside the package', (t) => {
  const box = fresh(t);
  writePlugin(box.at('home'));
  fs.mkdirSync(box.home);
  assert.match(plugins.inspect(box.at('home')).errors[0].message, /contains the plugin record/);
  assert.match(plugins.inspect(path.join(ROOT, 'data')).errors[0].message, /inside the exceptd package/);
});

test('a record that is not exactly valid loads nothing', (t) => {
  const box = fresh(t);
  enable(box.plugin());
  const good = JSON.parse(fs.readFileSync(box.record, 'utf8'));
  const edited = (fn) => { const doc = structuredClone(good); fn(doc); return JSON.stringify(doc); };
  const cases = [
    [JSON.stringify(good).slice(0, 100), /not valid JSON/],
    ['[]', /schema_version and plugins/],
    [edited((d) => { d.schema_version = 2; }), /which a newer exceptd wrote\. Update exceptd/],
    [edited((d) => { d.extra = 1; }), /no other field/],
    [edited((d) => { d.plugins[0].extra = 1; }), /plugins\[0\] has a missing or an unknown field/],
    [edited((d) => { d.plugins.push(d.plugins[0]); }), /plugin "acme" is in it twice/],
    [edited((d) => { d.plugins[0].files.push(d.plugins[0].files[0]); }), /twice/],
    [edited((d) => { d.plugins[0].files[0].path = '../x'; }), /not a path and a SHA-256/],
    [edited((d) => { d.plugins[0].files[0].sha256 = '0'.repeat(64); }), /digest does not match/],
    [edited((d) => { d.plugins[0].directory = 'acme'; }), /not an absolute path/],
    [edited((d) => { d.plugins[0].version = 1; }), /version is not a version/],
    [edited((d) => { d.plugins[0].collectors_allowed = true; }), /collectors_allowed is not valid/],
  ];
  for (const [text, pattern] of cases) {
    fs.writeFileSync(box.record, text);
    plugins.reset();
    assert.equal(plugins.record().state, 'invalid', text.slice(0, 80));
    assert.match(plugins.record().reason, pattern);
    assert.deepEqual(plugins.record().plugins, []);
    const { ids, errors } = plugins.listPlaybooks();
    assert.deepEqual(ids, []);
    assert.equal(errors.length, 1);
    assert.equal(errors[0].id, null);
    assert.equal(plugins.identity(PLAYBOOK_ID), null);
    assert.equal(command('list').ok, false);
    assert.equal(fs.readFileSync(box.record, 'utf8'), text);
  }
});

test('a change that the record cannot hold leaves the record as it was', (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  const { digest: _, ...good } = enable(dir);
  assert.equal(good.ok, true);
  const doc = JSON.parse(fs.readFileSync(box.record, 'utf8'));
  const entry = doc.plugins[0];
  const entryFor = (id) => {
    const files = Array.from({ length: 200 }, (_, i) => ({ path: `${'a'.repeat(500)}/${'b'.repeat(90)}${String(i).padStart(3, '0')}`, sha256: '0'.repeat(64) }));
    const digest = `sha256:${sha(`exceptd-plugin-v1\n${files.map((f) => `${f.sha256}  ${f.path}\n`).join('')}`)}`;
    return { ...entry, id, directory: `${entry.directory}-${id}`, files, digest };
  };
  // Without indentation this fits below the limit. exceptd writes the record with indentation.
  const full = JSON.stringify({ ...doc, plugins: Array.from({ length: 29 }, (_, i) => entryFor(`p${i}`)) });
  assert.ok(full.length < plugins.LIMITS.RECORD_BYTES, `${full.length}`);
  fs.writeFileSync(box.record, full, { mode: 0o600 });
  plugins.reset();
  assert.equal(plugins.record().state, 'ok', plugins.record().reason);
  const refusedChange = command('enable', dir);
  assert.equal(refusedChange.ok, false);
  assert.match(refusedChange.error, /cannot hold this change: it would be larger than \d+ bytes\. Nothing was changed/);
  assert.equal(fs.readFileSync(box.record, 'utf8'), full);
  assert.deepEqual(fs.readdirSync(box.home), ['plugins.json']);
  assert.equal(plugins.recordProblem(doc), null);
});

// macOS limits a path to 1024 bytes, so the file cannot be written there.
test('a file path that the record cannot hold is refused', { skip: (WINDOWS && 'Windows paths are shorter') || (process.platform === 'darwin' && 'macOS paths are shorter') }, (t) => {
  const long = Array.from({ length: 5 }, () => 'a'.repeat(210)).join('/');
  refused(fresh(t), { files: { [`${long}/x.md`]: 'x' } }, /The path of this file is longer than 1000 characters/);
});

test('a record on a network path is neither read nor written', { skip: !WINDOWS && 'Windows only' }, (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  process.env.EXCEPTD_HOME = '\\\\192.0.2.1\\share\\exceptd';
  plugins.reset();
  const started = Date.now();
  assert.equal(plugins.record().state, 'none');
  assert.deepEqual(plugins.listPlaybooks(), { ids: [], errors: [] });
  const body = command('enable', dir);
  assert.equal(body.ok, false);
  assert.match(body.error, /cannot be on a network path/);
  assert.ok(Date.now() - started < 5000, 'a connection to the share was tried');
});

/**
 * Makes `links` ({ path: target }) look like links, because an ordinary Windows
 * account cannot create one. Returns the list of calls that would follow them.
 */
function fakeLinks(t, links) {
  const followed = [];
  const targetOf = (p) => links[path.resolve(String(p))];
  const follows = (p) => Object.keys(links).some((link) => plugins.isInside(link, path.resolve(String(p))));
  const { lstatSync, readlinkSync } = fs;
  t.mock.method(fs, 'lstatSync', (p, ...rest) => {
    if (targetOf(p) !== undefined) return { isSymbolicLink: () => true, isDirectory: () => false };
    if (follows(p)) followed.push(`lstatSync ${p}`);
    return lstatSync(p, ...rest);
  });
  t.mock.method(fs, 'readlinkSync', (p, ...rest) => targetOf(p) ?? readlinkSync(p, ...rest));
  for (const name of ['statSync', 'openSync', 'readdirSync', 'mkdirSync', 'writeFileSync']) {
    const original = fs[name];
    t.mock.method(fs, name, (p, ...rest) => { if (follows(p)) followed.push(`${name} ${p}`); return original(p, ...rest); });
  }
  const { native } = fs.realpathSync;
  fs.realpathSync.native = (p, ...rest) => { if (follows(p)) followed.push(`realpath ${p}`); return native(p, ...rest); };
  return { followed, restore: () => { t.mock.restoreAll(); fs.realpathSync.native = native; } };
}

test('a link to a network path in the place of the record is refused before it is followed', { skip: !WINDOWS && 'Windows only' }, (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  enable(dir);
  const [entry] = JSON.parse(fs.readFileSync(box.record, 'utf8')).plugins;
  const share = '\\\\192.0.2.1\\share';
  fs.mkdirSync(box.at('deep', 't'), { recursive: true });
  fs.symlinkSync(box.at('deep', 't'), box.at('j'), 'junction');
  const toNetwork = /is a link to a network path or a device path/;
  const cases = [
    [box.home, { [box.record]: share }, toNetwork],
    [box.home, { [box.home]: `${share}\\home` }, toNetwork],
    [box.home, { [box.at('home')]: share }, toNetwork],
    [box.home, { [box.home]: '\\??\\GLOBALROOT\\Device\\Mup\\192.0.2.1\\share' }, toNetwork],
    // Through a local link, an absolute one and a relative one.
    [box.home, { [box.home]: box.at('next', 'home'), [box.at('next')]: share }, toNetwork],
    [box.home, { [box.home]: '..\\next', [box.at('next')]: share }, toNetwork],
    // A relative link below a junction, read from the junction and from its target.
    [box.at('j', 'home'), { [box.at('deep', 't', 'home')]: '..\\net', [box.at('net')]: share }, toNetwork],
    [box.at('j', 'home'), { [box.at('deep', 't', 'home')]: '..\\net', [box.at('deep', 'net')]: share }, toNetwork],
    [box.home, { [box.home]: box.home }, /has more than 63 links/],
  ];
  for (const [home, links, pattern] of cases) {
    const label = JSON.stringify(links);
    process.env.EXCEPTD_HOME = home;
    plugins.reset();
    const fake = fakeLinks(t, links);
    try {
      const record = plugins.record();
      assert.equal(record.state, 'refused', label);
      assert.match(record.reason, pattern, label);
      assert.match(record.reason, /Set EXCEPTD_HOME to a local directory\.$/, label);
      assert.match(plugins.locationProblem(home), pattern, label);
      assert.match(command('enable', dir).error, pattern, label);
    } finally { fake.restore(); }
    assert.deepEqual(fake.followed, [], label);
  }

  process.env.EXCEPTD_HOME = box.home;
  const fake = fakeLinks(t, { [dir]: share });
  try {
    assert.match(plugins.inspect(dir).errors[0].message, toNetwork);
    assert.match(plugins.loadEntry(entry).reason, toNetwork);
  } finally { fake.restore(); }
  assert.deepEqual(fake.followed, []);
  plugins.reset();
  assert.equal(plugins.load('acme').ok, true);
});

test('without a plugin record, the loader makes one stat call and reads no link', (t) => {
  const box = fresh(t);
  const calls = [];
  for (const name of ['statSync', 'lstatSync', 'openSync', 'readdirSync', 'readFileSync', 'readlinkSync']) {
    const original = fs[name];
    t.mock.method(fs, name, (p, ...rest) => { calls.push([name, String(p)]); return original(p, ...rest); });
  }
  assert.equal(plugins.record().state, 'none');
  assert.equal(plugins.record().state, 'none');
  t.mock.restoreAll();
  const components = path.resolve(box.home).slice(path.parse(box.home).root.length).split(path.sep).length;
  assert.deepEqual(calls.filter(([name]) => name !== 'lstatSync'), [['statSync', box.record]]);
  assert.equal(calls.filter(([name]) => name === 'lstatSync').length, WINDOWS ? components : 0);
});

test('two playbooks of a plugin list each other in _meta.mutex', (t) => {
  const box = fresh(t);
  const other = 'acme--bucket-cleanup';
  const pair = (back) => {
    const second = samplePlaybook();
    second._meta.id = other;
    second._meta.mutex = back;
    return { edit: (p) => { p._meta.mutex = [other]; }, files: { [`playbooks/${other}.json`]: JSON.stringify(second) } };
  };
  refused(box, pair([]), /acme--bucket-exposure\.json: _meta\.mutex lists "acme--bucket-cleanup", so "acme--bucket-cleanup" must list "acme--bucket-exposure"/);
  const both = box.at('both');
  writePlugin(both, pair([PLAYBOOK_ID]));
  assert.equal(messages(plugins.inspect(both)), '');
  const builtin = box.at('builtin');
  writePlugin(builtin, { edit: (p) => { p._meta.mutex = ['secrets']; } });
  const result = plugins.inspect(builtin);
  assert.equal(result.ok, true, messages(result));
  assert.match(result.warnings.map((w) => w.message).join('\n'), /"secrets" can start while this playbook runs/);
});

test('a record that other users can write is refused with the chmod command',{ skip: WINDOWS && 'POSIX only' }, (t) => {
  const box = fresh(t);
  enable(box.plugin());
  for (const [p, mode, good] of [[box.record, 0o620, 0o600], [box.record, 0o602, 0o600], [box.home, 0o770, 0o700], [box.home, 0o707, 0o700]]) {
    fs.chmodSync(p, mode);
    plugins.reset();
    assert.equal(plugins.record().state, 'refused');
    assert.ok(plugins.record().reason.includes(`chmod go-w ${p}`), plugins.record().reason);
    assert.equal(fs.statSync(p).mode & 0o777, mode);
    fs.chmodSync(p, good);
  }
  const other = { uid: process.geteuid() + 1, mode: 0o100600 };
  assert.equal(plugins.permissionProblem(plugins.directoryEntries([fs.realpathSync.native(box.home)])), null);
  assert.equal(plugins.directoryEntries([fs.realpathSync.native(box.home)]).at(-1)[0], '/');
  assert.match(plugins.permissionProblem([[box.record, other]]), /belongs to user id/);
  assert.equal(plugins.permissionProblem([[box.record, { uid: 0, mode: 0o100600 }]]), null);
});

test('a record below a directory that other users can write is refused, unless that directory is sticky', { skip: WINDOWS && 'POSIX only' }, (t) => {
  const box = fresh(t);
  enable(box.plugin());
  const parent = path.dirname(box.home);
  for (const [mode, state] of [[0o770, 'refused'], [0o777, 'refused'], [0o1777, 'ok'], [0o700, 'ok']]) {
    fs.chmodSync(parent, mode);
    plugins.reset();
    assert.equal(plugins.record().state, state, mode.toString(8));
    if (state === 'refused') assert.ok(plugins.record().reason.includes(`chmod go-w ${parent}`), plugins.record().reason);
  }
});

test('a run of another plugin version than the one briefed is blocked before any phase', (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  enable(dir);
  const runner = require('../lib/playbook-runner.js');
  const { digest } = plugins.identity(PLAYBOOK_ID);
  const directive = plugins.playbook(PLAYBOOK_ID).directives[0].id;
  const run = () => runner.run(PLAYBOOK_ID, directive, { precondition_checks: { 'source-or-config-read': true } }, { readOnly: true, expectedPluginDigest: digest });
  assert.equal(run().ok, true);
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'new file');
  enable(dir);
  const changed = run();
  assert.deepEqual([changed.ok, changed.blocked_by, changed.prior_plugin_digest], [false, 'plugin_changed', digest]);
  assert.equal(changed.new_plugin_digest, plugins.identity(PLAYBOOK_ID).digest);
  assert.equal('phases' in changed, false);
});

test('a deterministic session id is the same for one plugin version and differs for another', (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  enable(dir);
  const directive = plugins.playbook(PLAYBOOK_ID).directives[0].id;
  const session = () => {
    const result = runner.run(PLAYBOOK_ID, directive, { precondition_checks: { 'source-or-config-read': true } }, { readOnly: true, bundleDeterministic: true, bundleEpoch: '2026-01-01T00:00:00Z' });
    assert.equal(result.ok, true, result.reason);
    assert.match(result.session_id, /^[0-9a-f]{16}$/);
    return result.session_id;
  };
  const first = session();
  assert.equal(session(), first);
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'new file');
  enable(dir);
  assert.notEqual(session(), first);
});

test('withScanDir() refuses a plugin inside the directory during the call only, also when the call throws', (t) => {
  const box = fresh(t);
  const scan = box.at('scan');
  enable(box.plugin({ dir: path.join('scan', 'acme') }));
  assert.equal(plugins.withScanDir(scan, () => plugins.load('acme').ok), false);
  assert.equal(plugins.load('acme').ok, true);
  assert.throws(() => plugins.withScanDir(scan, () => { throw new Error('stop'); }), /stop/);
  assert.equal(plugins.load('acme').ok, true);
  plugins.addScanDir(scan);
  assert.equal(plugins.withScanDir(scan, () => plugins.load('acme').ok), false);
  assert.equal(plugins.load('acme').ok, false);
});

test('EXCEPTD_PLUGINS=off turns plugins off', (t) => {
  const box = fresh(t);
  enable(box.plugin());
  process.env.EXCEPTD_PLUGINS = 'off';
  assert.equal(plugins.record().state, 'off');
  assert.deepEqual(plugins.listPlaybooks(), { ids: [], errors: [] });
  assert.deepEqual(plugins.recordedPlaybookIds(), []);
  assert.throws(() => plugins.playbook(PLAYBOOK_ID), /EXCEPTD_PLUGINS turns off all plugins/);
  process.env.EXCEPTD_PLUGINS = 'on';
  assert.equal(plugins.load('acme').ok, true);
});

test('text helpers remove or name the characters that are refused', () => {
  const esc = String.fromCharCode(0x1b);
  assert.equal(plugins.printable(`a${esc}b`), 'a<U+001B>b');
  assert.equal(plugins.stripUnsafeCharacters(`a${esc}b\tc\n`), 'ab\tc\n');
  assert.deepEqual(plugins.singleLine({ 'k\n': [`a\r\n\tb${esc}`, 1, null] }), { 'k ': ['a b ', 1, null] });
  assert.equal(plugins.itemErrorType(new Error('x')), null);
  assert.equal(plugins.itemErrorType({ code: 'EXCEPTD_PLUGIN_ITEM_NOT_FOUND' }), 'plugin_item_not_found');
  assert.equal(plugins.isInside(path.resolve('/a/b'), path.resolve('/a/bc')), false);
  assert.equal(plugins.isInside(path.resolve('/a/b'), path.resolve('/a/b/c')), true);
  assert.equal(plugins.isInside(path.resolve('/a/b'), path.resolve('/a/b/..c')), true);
});

test('the record is found from EXCEPTD_HOME, and its place and state are reported', (t) => {
  const box = fresh(t);
  assert.equal(plugins.recordHome(), box.home);
  assert.equal(path.join(box.home, plugins.RECORD_NAME), box.record);
  assert.equal(plugins.readRecord().state, 'none');
  assert.equal(plugins.locationProblem(box.home), null);
  assert.match(plugins.locationProblem('relative'), /EXCEPTD_HOME is "relative", which is a relative path/);
  assert.match(plugins.locationProblem(path.join(process.cwd(), 'home')), /is inside .*, which exceptd may be scanning/);
  assert.match(plugins.locationProblem(null), /Set EXCEPTD_HOME to an absolute path/);

  enable(box.plugin());
  const record = plugins.readRecord();
  assert.equal(record.state, 'ok');
  assert.deepEqual(record.plugins.map((p) => p.id), ['acme']);
  assert.equal(JSON.parse(fs.readFileSync(box.record, 'utf8')).schema_version, plugins.RECORD_SCHEMA_VERSION);
});

test('EXCEPTD_PLUGINS leaves plugins on only when it is empty or a word for "on"', (t) => {
  const before = process.env.EXCEPTD_PLUGINS;
  t.after(() => { process.env.EXCEPTD_PLUGINS = before; });
  for (const [value, off] of [['off', true], ['OFF', true], ['off ', true], ['false', true], ['0', true], ['of', true], ['', false], [' ', false], ['on', false], ['True', false], ['1', false], ['yes', false]]) {
    process.env.EXCEPTD_PLUGINS = value;
    assert.equal(plugins.pluginsOff(), off, value);
  }
});

test('the manifest in the README is valid, and the README names each command', (t) => {
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const section = readme.slice(readme.indexOf('\n## Plugins\n'), readme.indexOf('\n## CLI command reference\n'));
  const manifest = JSON.parse(section.match(/```json\n([\s\S]*?)```/)[1]);
  const result = plugins.inspect(fresh(t).plugin({ manifest }));
  assert.deepEqual(result.errors, []);
  assert.equal(result.id, 'acme');
  assert.equal(result.description, manifest.description);
  // A plugin below the working directory does not load, so no example uses one.
  assert.equal(/exceptd plugin \w+ \.\//.test(section), false);
  for (const command of ['check ~/exceptd-plugins/acme', 'enable ~/exceptd-plugins/acme','list', 'disable acme', 'allow-collectors acme --digest sha256:']) {
    assert.ok(section.includes(`exceptd plugin ${command}`), command);
  }
  assert.match(section, /exceptd does not sandbox it/);
});

test('the runner refuses a pattern of a plugin playbook and keeps built-in patterns', () => {
  const condition = "name matches 'x'";
  const ctx = (id) => ({ ctx: { name: 'x', _runErrors: [] }, playbook: { _meta: { id } } });
  const builtIn = ctx('secrets');
  assert.equal(runner._evalCondition(condition, builtIn.ctx, builtIn.playbook), true);
  const plugged = ctx(PLAYBOOK_ID);
  assert.equal(runner._evalCondition(condition, plugged.ctx, plugged.playbook), false);
  assert.deepEqual(plugged.ctx._runErrors.map((e) => e.kind), ['plugin_pattern_refused']);
});

const DIRECTIVE = 'all-parser-and-decompression-paths';

test('each run of a plugin playbook uses the record and the files as they are then, and one copy of them', (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  enable(dir);
  const record = fs.readFileSync(box.record);
  const run = () => runner.run(PLAYBOOK_ID, DIRECTIVE, { precondition_checks: { 'source-or-config-read': true } }, {});
  assert.equal(run().ok, true);

  // Another process turns the plugin off, turns it on and changes a file. None
  // of that goes through this process, so nothing here calls reset().
  fs.writeFileSync(box.record, JSON.stringify({ schema_version: 1, plugins: [] }));
  const off = run();
  assert.equal(off.blocked_by, 'plugin_not_loaded');
  assert.match(off.reason, /Plugin "acme" is not turned on/);
  assert.equal(off.plugin, undefined);
  fs.writeFileSync(box.record, record);
  assert.equal(run().ok, true);
  write(dir, 'extra.txt', '');
  assert.match(run().reason, /Added: extra\.txt/);
  fs.rmSync(path.join(dir, 'extra.txt'));

  // A file disappears after the run read it and before the first phase, when the
  // run takes its lock. Every phase uses the copy that was read.
  const target = path.join(dir, ...PLAYBOOK_FILE.split('/'));
  const { digest } = JSON.parse(record).plugins[0];
  const { openSync } = fs;
  const opened = [];
  t.mock.method(fs, 'openSync', (p, ...rest) => {
    if (String(p).startsWith(dir) || p === box.record) opened.push(p);
    if (path.basename(String(p)) === `${PLAYBOOK_ID}.lock`) fs.renameSync(target, box.at('moved.json'));
    return openSync(p, ...rest);
  });
  const during = run();
  t.mock.restoreAll();
  assert.equal(fs.existsSync(target), false);
  assert.equal(during.ok, true, during.reason);
  assert.equal(during.plugin.digest, digest);
  for (const [name, phase] of Object.entries(during.phases)) assert.equal(phase.plugin.digest, digest, name);
  assert.deepEqual(opened.sort(), [box.record, target, path.join(dir, 'exceptd-plugin.json'), path.join(dir, ...SKILL_FILE.split('/'))].sort());
  assert.match(run().reason, /Missing: playbooks\/acme--bucket-exposure\.json/);
});

test('a run of a built-in playbook does not read the plugin record or the plugin files', (t) => {
  const box = fresh(t);
  enable(box.plugin());
  assert.equal(plugins.load('acme').ok, true);
  const touched = [];
  for (const name of ['statSync', 'lstatSync', 'openSync', 'readdirSync', 'readFileSync']) {
    const original = fs[name];
    t.mock.method(fs, name, (p, ...rest) => { if (String(p).startsWith(box.home) || String(p).startsWith(box.at('acme'))) touched.push(`${name} ${p}`); return original(p, ...rest); });
  }
  const result = runner.run('secrets', runner.loadPlaybook('secrets').directives[0].id, {}, {});
  assert.equal(plugins.load('acme').ok, true);
  t.mock.restoreAll();
  assert.equal(result.plugin, undefined);
  assert.deepEqual(touched, []);
});

test('each phase called on its own names the plugin, and a built-in phase has no plugin field', (t) => {
  const box = fresh(t);
  const { digest } = enable(box.plugin());
  const phases = (id, directive, opts = {}) => {
    const detect = runner.detect(id, directive, {}, opts);
    const analyze = runner.analyze(id, directive, detect, {}, opts);
    const validate = runner.validate(id, directive, analyze, {}, opts);
    const close = runner.close(id, directive, analyze, validate, {}, opts);
    return { govern: runner.govern(id, directive, opts), direct: runner.direct(id, directive, opts), look: runner.look(id, directive, opts), detect, analyze, validate, close };
  };
  const identity = { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: false };
  for (const opts of [{}, { _playbookCache: runner.loadPlaybook(PLAYBOOK_ID) }]) {
    for (const [name, result] of Object.entries(phases(PLAYBOOK_ID, DIRECTIVE, opts))) assert.deepEqual(result.plugin, identity, name);
  }
  for (const [name, result] of Object.entries(phases('decompression-dos', DIRECTIVE))) assert.equal(Object.hasOwn(result, 'plugin'), false, name);
});

test('a plugin playbook that did not load gives a blocked result with the reason', (t) => {
  const box = fresh(t);
  const dir = box.plugin();
  enable(dir);
  write(dir, 'extra.txt', '');
  plugins.reset();
  const result = runner.run(PLAYBOOK_ID, 'all-parser-and-decompression-paths', {}, {});
  assert.equal(result.ok, false);
  assert.equal(result.blocked_by, 'plugin_not_loaded');
  assert.equal(result.playbook_id, PLAYBOOK_ID);
  assert.match(result.reason, /Added: extra\.txt/);
});
