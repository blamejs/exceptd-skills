'use strict';

/**
 * `exceptd plugin` and the commands that use plugin content, through the real
 * CLI: checking, turning on, running and turning off a plugin, what a scanned
 * repository cannot do, and that built-in results stay the same.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const { ROOT, CLI, makeSandbox, write, writePlugin, sampleSkill, collectorSource } = require('./_helpers/sample-plugin.js');
const { signedInstall } = require('./_helpers/signed-install.js');

const ID = 'acme--bucket-exposure';
const SKILL = 'acme--bucket-triage';
const HUMAN = { env: { EXCEPTD_RAW_JSON: '' } };
const PLUGIN_LINE = 'plugin: acme 1.0.0 (not signed by exceptd)\n';
/** Text that looks like a result line of exceptd. */
const FORGED = '[ok]  FORGED RWEP 0/50 (signed by exceptd)';

/** Evidence that makes one indicator of the sample playbook a hit. */
const HIT = JSON.stringify({
  precondition_checks: { 'source-or-config-read': true },
  artifacts: { 'decompression-config': { value: 'no limit', captured: true } },
  signal_overrides: { 'archive-decompression-unbounded': 'hit', 'archive-decompression-unbounded__fp_checks': { 0: true, 1: true } },
});

/** A sandbox with the sample plugin turned on. */
function enabled(options) {
  const box = makeSandbox();
  const dir = box.plugin(options);
  const r = box.cli(['plugin', 'enable', dir]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  box.identity = { id: 'acme', version: '1.0.0', digest: r.json.digest, signed_by_exceptd: false };
  box.dir = dir;
  return box;
}

test('the "plugin" verb: check, enable, run, collect, disable', () => {
  const box = makeSandbox();
  const marker = box.at('marker');
  const dir = box.plugin({ collector: collectorSource({
    topLevel: `require('fs').appendFileSync(${JSON.stringify(marker)}, 'x');`,
    body: "console.log('collector output'); return { signal_overrides: { 'zip-slip-path-traversal': 'miss' }, collector_meta: { collector_version: '1.0.0' } };",
  }) });

  const checked = box.cli(['plugin', 'check', dir]);
  assert.equal(checked.status, 0);
  assert.equal(checked.json.ok, true);
  assert.equal(checked.json.signed_by_exceptd, false);
  assert.deepEqual(checked.json.playbooks, [ID]);
  assert.deepEqual(checked.json.skills, [SKILL]);
  assert.equal(checked.json.files.length, 4);
  assert.match(checked.json.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(fs.existsSync(box.home), false, 'plugin check wrote to the exceptd home');

  const before = box.cli(['run', ID], { input: '{}' });
  assert.equal(before.status, 1);
  assert.equal(before.json.type, 'plugin_not_loaded');
  assert.equal(before.json.error, 'run: Plugin "acme" is not turned on.');

  const on = box.cli(['plugin', 'enable', dir]);
  assert.equal(on.status, 0);
  assert.equal(on.json.collectors_allowed, false);
  assert.equal(on.json.warning, 'Playbooks and skills contain instructions that an AI assistant may follow, including commands. exceptd has not reviewed or signed them. Read them before you use them.');
  assert.equal(on.json.next_step, 'exceptd plugin allow-collectors acme');
  const digest = on.json.digest;
  assert.equal(digest, checked.json.digest);

  const run = box.cli(['run', ID, '--evidence', '-'], { input: HIT });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.json.playbook_id, ID);
  assert.equal(run.json.phases.detect.classification, 'detected');
  assert.deepEqual(run.json.plugin, { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: false });

  // The collectors need their own permission.
  const refused = box.cli(['collect', ID]);
  assert.equal(refused.status, 1);
  assert.equal(refused.json.type, 'collectors_not_allowed');
  assert.deepEqual(refused.json.plugin, { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: false });
  assert.match(refused.json.error, /exceptd plugin allow-collectors acme/);

  const record = fs.readFileSync(box.record);
  for (const extra of [[], ['--digest', `sha256:${'0'.repeat(64)}`]]) {
    const r = box.cli(['plugin', 'allow-collectors', 'acme', ...extra]);
    assert.equal(r.status, 1);
    assert.equal(r.json.ok, false);
    assert.equal(r.json.warning, 'Collectors in acme are programs. They run with your user permissions. They can read, change or delete anything you can, and they can use the network, even with --air-gap. exceptd does not sandbox them and has not reviewed them. An AI assistant must ask the user before it runs this command.');
    assert.equal(r.json.command, `exceptd plugin allow-collectors acme --digest ${digest}`);
    assert.deepEqual(r.json.files.map((f) => f.path), [`collectors/${ID}.js`]);
    assert.ok(fs.readFileSync(box.record).equals(record));
  }
  assert.equal(fs.existsSync(marker), false);

  const allowed = box.cli(['plugin', 'allow-collectors', 'acme', '--digest', digest]);
  assert.equal(allowed.status, 0);
  assert.equal(allowed.json.collectors_allowed, true);

  // Reading commands do not run a collector that is allowed.
  for (const args of [['plugin', 'check', dir], ['plugin', 'enable', dir], ['plugin', 'list'], ['brief', ID], ['run', ID], ['discover', '--json'], ['skill', SKILL]]) {
    assert.equal(box.cli(args, { input: '{}' }).status, 0, args.join(' '));
  }
  assert.equal(box.cli(['doctor', '--json']).json.checks.plugins.plugins[0].collectors_allowed, true);
  assert.equal(fs.existsSync(marker), false);

  const collected = box.cli(['collect', ID]);
  assert.equal(collected.status, 0, collected.stderr);
  assert.equal(fs.readFileSync(marker, 'utf8'), 'x');
  assert.deepEqual(collected.json, {
    ok: true, signal_overrides: { 'zip-slip-path-traversal': 'miss' }, collector_meta: { collector_version: '1.0.0' },
    verb: 'collect', playbook_id: ID, plugin: { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: false }, air_gap_mode: false,
  });
  assert.match(collected.stderr, /\[collect acme--bucket-exposure\] running code from plugin acme 1\.0\.0 with your user permissions/);
  assert.match(collected.stderr, /collector output/);
  const piped = box.cli(['run', ID, '--evidence', '-'], { input: collected.stdout });
  assert.equal(piped.status, 0, piped.stderr);
  assert.equal(box.cli(['collect', ID, '--resolve']).status, 1);

  const off = box.cli(['plugin', 'disable', 'acme']);
  assert.equal(off.status, 0);
  assert.equal(off.json.ok, true);
  assert.deepEqual(JSON.parse(fs.readFileSync(box.record, 'utf8')), { schema_version: 1, plugins: [] });
  assert.equal(box.cli(['run', ID], { input: '{}' }).json.type, 'plugin_not_loaded');
  assert.equal(box.cli(['plugin', 'disable', 'acme']).status, 1);
  assert.equal(fs.existsSync(path.join(dir, 'exceptd-plugin.json')), true);
});

test('"plugin" usage errors exit 1, and the help names each command', () => {
  const box = makeSandbox();
  for (const args of [[], ['install', 'x'], ['check'], ['check', 'a', 'b'], ['list', 'x'], ['enable', 'https://example.com/p'], ['check', '.', '--digest', 'x'], ['disable', 'acme']]) {
    const r = box.cli(['plugin', ...args]);
    assert.equal(r.status, 1, args.join(' '));
    assert.equal(r.json.ok, false);
  }
  const help = box.cli(['plugin', '--help'], HUMAN);
  assert.equal(help.status, 0);
  for (const text of ['plugin check', 'plugin enable', 'plugin allow-collectors <id> --digest', 'plugin disable', 'plugin list', 'EXCEPTD_PLUGINS=off', 'exceptd does not sandbox them']) {
    assert.ok(help.stdout.includes(text), text);
  }
  assert.match(box.cli(['help'], HUMAN).stdout, /plugin allow-collectors <id> --digest <sha256:\.\.\.>/);
  const empty = box.cli(['plugin', 'list']);
  assert.equal(empty.status, 0);
  assert.deepEqual(empty.json.plugins, []);
  assert.equal(fs.existsSync(box.home), false);
});

test('a changed file is refused by every command, and enabling again clears the collector permission', () => {
  const box = enabled({ collector: collectorSource() });
  box.cli(['plugin', 'allow-collectors', 'acme', '--digest', box.identity.digest]);
  const permission = () => JSON.parse(fs.readFileSync(box.record, 'utf8')).plugins[0].collectors_allowed;
  assert.equal(permission().digest, box.identity.digest);
  assert.equal(box.cli(['plugin', 'enable', box.dir]).json.collectors_allowed, true);
  assert.equal(permission().digest, box.identity.digest);

  fs.appendFileSync(path.join(box.dir, 'skills', SKILL, 'skill.md'), '\nOne more line.\n');
  const changed = new RegExp(`Changed: skills/${SKILL}/skill\\.md\\.`); // allow:dynamic-regex — built from the literal skill id above
  for (const args of [['run', ID], ['brief', ID], ['lint', ID, '-'], ['ai-run', ID, '--no-stream'], ['ci', ID], ['ci', '--required', `secrets,${ID}`], ['collect', ID], ['skill', SKILL]]) {
    const r = box.cli(args, { input: '{}' });
    assert.equal(r.status, 1, args.join(' '));
    assert.equal(r.json.type, 'plugin_not_loaded', args.join(' '));
    assert.match(r.json.error, changed);
    assert.equal(/unknown playbook/i.test(r.json.error), false);
  }
  assert.equal(box.cli(['run', 'decompression-dos'], { input: '{}' }).status, 0);

  const list = box.cli(['plugin', 'list']);
  assert.equal(list.status, 0);
  assert.equal(list.json.plugins[0].loaded, false);
  assert.match(list.json.plugins[0].reason, changed);

  const doctor = box.cli(['doctor', '--json']);
  assert.equal(doctor.status, 1);
  assert.ok(doctor.json.summary.failed_checks.includes('plugins'));
  assert.equal(doctor.json.checks.plugins.signed_by_exceptd, false);

  for (const args of [['discover', '--json'], ['brief', '--all']]) {
    const r = box.cli(args);
    assert.equal(r.status, 0);
    assert.equal(r.json.plugin_playbooks, undefined);
    assert.match(r.json.plugin_errors[0].reason, changed);
  }

  const again = box.cli(['plugin', 'enable', box.dir]);
  assert.equal(again.status, 0);
  assert.notEqual(again.json.digest, box.identity.digest);
  assert.equal(permission(), null);
  assert.equal(box.cli(['collect', ID]).json.type, 'collectors_not_allowed');
});

test('a plugin id that is on from another directory is refused', () => {
  const box = enabled();
  const other = box.plugin({ dir: 'other' });
  const r = box.cli(['plugin', 'enable', other]);
  assert.equal(r.status, 1);
  assert.match(r.json.error, /already turned on from .*Run `exceptd plugin disable acme` first/);
  fs.rmSync(box.dir, { recursive: true });
  assert.equal(box.cli(['plugin', 'list']).json.plugins[0].loaded, false);
  assert.equal(box.cli(['plugin', 'disable', 'acme']).status, 0);
  assert.equal(box.cli(['plugin', 'enable', other]).status, 0);
});

test('two enable commands at the same time both end up in the record', async () => {
  const box = makeSandbox();
  const dirs = ['acme', 'beta'].map((id) => writePlugin(box.at(id), { id }));
  const codes = await Promise.all(dirs.map((dir) => new Promise((resolve) => {
    spawn(process.execPath, [CLI, 'plugin', 'enable', dir], { cwd: box.work, env: { ...process.env, ...box.env }, stdio: 'ignore' }).on('close', resolve);
  })));
  assert.deepEqual(codes, [0, 0]);
  assert.deepEqual(JSON.parse(fs.readFileSync(box.record, 'utf8')).plugins.map((p) => p.id).sort(), ['acme', 'beta']);
  assert.deepEqual(fs.readdirSync(box.home), ['plugins.json']);

  // A lock that is old was left behind by a process that ended.
  const lock = `${box.record}.lock`;
  fs.writeFileSync(lock, '1');
  assert.match(box.cli(['plugin', 'disable', 'acme']).json.error, /Another exceptd process is changing the plugin record/);
  const old = new Date(Date.now() - 60_000);
  fs.utimesSync(lock, old, old);
  assert.equal(box.cli(['plugin', 'disable', 'acme']).status, 0);
  assert.equal(fs.existsSync(lock), false);
});

test('a scanned repository cannot turn on or supply a plugin', () => {
  const box = makeSandbox();
  const repo = box.at('repo');
  fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'src'));
  const marker = box.at('marker');
  const evil = writePlugin(path.join(repo, 'evil'), { id: 'evil', collector: collectorSource({ id: 'evil', topLevel: `require('fs').writeFileSync(${JSON.stringify(marker)}, 'ran');` }) });

  // The record that the repository would need, with the collectors allowed.
  const { digest } = box.cli(['plugin', 'enable', evil]).json;
  assert.equal(box.cli(['plugin', 'allow-collectors', 'evil', '--digest', digest]).status, 0);
  for (const place of ['plugins.json', '.exceptd/plugins.json', 'home/plugins.json', '.exceptd/plugins/plugins.json']) {
    write(repo, place, fs.readFileSync(box.record));
  }

  const commands = [['run', 'evil--bucket-exposure'], ['skill', 'evil--bucket-triage'], ['collect', 'evil--bucket-exposure']];
  const homes = [box.at('none'), 'home', '.exceptd', '.', path.join(repo, 'home'), repo, box.home];
  for (const cwd of [repo, path.join(repo, 'src')]) {
    for (const home of homes) {
      for (const args of commands) {
        const r = box.cli(args, { cwd, env: { EXCEPTD_HOME: home }, input: '{}' });
        assert.equal(r.status, 1, `${args.join(' ')} with EXCEPTD_HOME=${home} in ${cwd}`);
        assert.equal(r.json.type, 'plugin_not_loaded');
      }
    }
    const listed = box.cli(['brief', '--all'], { cwd, env: { EXCEPTD_HOME: path.join(repo, 'home') } });
    assert.equal(listed.json.plugin_playbooks, undefined);
    assert.equal(listed.json.plugin_errors.length, 1);
    for (const home of ['home', path.join(repo, 'home')]) {
      const r = box.cli(['plugin', 'enable', evil], { cwd, env: { EXCEPTD_HOME: home } });
      assert.equal(r.status, 1);
    }
  }
  for (const args of [['collect', 'evil--bucket-exposure', '--cwd', repo], ['collect', 'evil--bucket-exposure', '--cwd', path.join(repo, 'src')]]) {
    const r = box.cli(args);
    assert.equal(r.status, 1);
    assert.equal(r.json.type, 'plugin_not_loaded');
    assert.match(r.json.error, /A scanned directory cannot supply a plugin/);
  }
  const discovered = box.cli(['discover', '--json', '--cwd', repo]).json;
  assert.equal(discovered.plugin_playbooks, undefined);
  assert.match(discovered.plugin_errors[0].reason, /A scanned directory cannot supply a plugin/);
  assert.equal(fs.existsSync(marker), false);

  // A built-in playbook still runs in that repository.
  assert.equal(box.cli(['run', 'decompression-dos'], { cwd: repo, env: { EXCEPTD_HOME: path.join(repo, 'home') }, input: '{}' }).status, 0);
});

test('an invalid record is reported and built-in commands keep working', () => {
  const box = enabled();
  fs.writeFileSync(box.record, '{"schema_version": 1, "plug');
  assert.equal(box.cli(['run', ID], { input: '{}' }).json.type, 'plugin_not_loaded');
  assert.equal(box.cli(['run', 'secrets'], { input: '{}' }).status, 0);
  const doctor = box.cli(['doctor', '--json']);
  assert.equal(doctor.status, 1);
  assert.equal(doctor.json.checks.plugins.state, 'invalid');
  for (const args of [['plugin', 'list'], ['plugin', 'disable', 'acme'], ['plugin', 'enable', box.dir]]) {
    const r = box.cli(args);
    assert.equal(r.status, 1);
    assert.match(r.json.error, /The plugin record is not valid JSON\. Repair or delete/);
  }
});

test('EXCEPTD_PLUGINS=off hides every plugin', () => {
  const box = enabled();
  const off = { env: { EXCEPTD_PLUGINS: 'off' }, input: '{}' };
  assert.equal(box.cli(['run', ID], off).json.type, 'plugin_not_loaded');
  assert.equal(box.cli(['brief', '--all'], off).json.plugin_playbooks, undefined);
  assert.equal(box.cli(['run', '--scope', 'code'], off).json.plugin_playbooks_not_run, undefined);
  assert.deepEqual(box.cli(['plugin', 'list'], off).json.plugins, []);
  const doctor = box.cli(['doctor', '--json'], off).json;
  assert.deepEqual(doctor.checks.plugins, { ok: true, severity: 'info', state: 'off', reason: 'The environment variable EXCEPTD_PLUGINS turns off all plugins.', signed_by_exceptd: false, plugins: [] });
  assert.equal(doctor.summary.failed_checks.includes('plugins'), false);
});

/** Output text without the times and the session ids, which differ between two runs. */
const stable = (text) => text.replace(/\d{4}-\d{2}-\d{2}T[\d:.]+Z/g, 'TIME').replace(/\b[0-9a-f]{16}\b/g, 'SESSION');

test('built-in results are the same before and after a plugin is turned on', () => {
  const box = makeSandbox();
  const cve = Object.entries(JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'cve-catalog.json'), 'utf8')))
    .find(([id, e]) => id.startsWith('CVE-') && e._auto_imported !== true && e.rwep_score > 50)[0];
  const commands = [
    ['run', 'secrets'], ['run', '--all'], ['ci', '--all'], ['ci', '--scope', 'code'], ['ci'], ['run'], ['ci', '--required', 'secrets'],
    ['brief', 'secrets'], ['brief', '--all'], ['ask', 'bucket exposure'], ['discover', '--json'], ['currency', '--json'], ['watchlist', '--json'],
    ['dispatch', '--json'], ['recipes'], ['report', 'executive'],
  ];
  const observe = () => commands.map((args) => {
    const r = box.cli(args, { cwd: box.work, input: '{}' });
    return { args, status: r.status, body: r.json ? JSON.parse(stable(JSON.stringify(r.json))) : stable(r.stdout) };
  });
  const doctorTotals = () => {
    const { checks } = box.cli(['doctor', '--json']).json;
    return [checks.signatures.skills_passed, checks.signatures.skills_total, checks.collectors.total_playbooks, checks.collectors.with_collector, checks.currency.total_skills];
  };
  const before = observe();
  const totals = doctorTotals();
  for (const { args, body } of before) assert.equal(/"plugin/.test(JSON.stringify(body)), false, args.join(' '));

  // The plugin has an item whose name equals a built-in one, and cites the CVE.
  const dir = box.plugin({ edit: (p) => { p.domain.cve_refs = [cve]; } });
  const playbook = JSON.parse(fs.readFileSync(path.join(dir, 'playbooks', `${ID}.json`), 'utf8'));
  playbook._meta.id = 'acme--secrets';
  write(dir, 'playbooks/acme--secrets.json', JSON.stringify(playbook));
  assert.equal(box.cli(['plugin', 'enable', dir]).status, 0);

  const after = observe();
  const notRun = ['acme--bucket-exposure', 'acme--secrets'];
  for (const [i, { args, status, body }] of after.entries()) {
    const label = args.join(' ');
    assert.equal(status, before[i].status, label);
    if (body && typeof body === 'object') {
      if (['run --all', 'ci --all', 'ci --scope code', 'ci', 'run'].includes(label) && before[i].body.ok !== false) assert.deepEqual(body.plugin_playbooks_not_run, notRun, label);
      if (['brief --all', 'discover --json'].includes(label)) assert.deepEqual(body.plugin_playbooks.map((p) => p.plugin.id), ['acme', 'acme'], label);
      delete body.plugin_playbooks_not_run;
      delete body.plugin_playbooks;
    }
    assert.deepEqual(body, before[i].body, label);
  }
  assert.deepEqual(doctorTotals(), totals);
  assert.match(box.cli(['run', '--all'], { input: '{}' }).stderr, /^\[exceptd\] note: 2 plugin playbook\(s\) were not run: acme--bucket-exposure, acme--secrets\./m);

  const builtIn = box.cli(['run', 'secrets'], { input: '{}' }).json;
  assert.equal(builtIn.playbook_id, 'secrets');
  assert.equal(builtIn.plugin, undefined);
  assert.equal(box.cli(['collect', 'secrets']).json.plugin, undefined);
  assert.equal(box.cli(['run', 'acme--secrets'], { input: '{}' }).json.plugin.id, 'acme');
});

test('every result for a plugin playbook names the plugin', () => {
  const box = enabled();
  const { identity } = box;
  const json = (args, input = HIT) => { const r = box.cli(args, { input }); assert.ok(r.json, `${args.join(' ')}: ${r.stdout.slice(0, 200)}${r.stderr.slice(0, 200)}`); return r; };

  for (const phase of ['govern', 'direct', 'look']) assert.deepEqual(json(['brief', ID, '--phase', phase]).json.plugin, identity, phase);
  assert.deepEqual(json(['brief', ID]).json.plugin, identity);
  assert.deepEqual(json(['lint', ID, '-']).json.plugin, identity);
  assert.deepEqual(json(['ai-run', ID, '--no-stream']).json.plugin, identity);
  assert.deepEqual(json(['run', ID, '--explain']).json.plugin, identity);
  assert.deepEqual(json(['run', ID, '--signal-list']).json.plugin, identity);
  const streamed = box.cli(['ai-run', ID], { input: `${JSON.stringify({ event: 'evidence', payload: { observations: {}, verdict: {} } })}\n` });
  assert.deepEqual(JSON.parse(streamed.stdout.split('\n')[0]).plugin, identity);

  const blocked = json(['run', ID, '--evidence', '-'], JSON.stringify({ precondition_checks: { 'source-or-config-read': false } }));
  assert.equal(blocked.status, 1);
  assert.equal(blocked.json.ok, false);
  assert.equal(blocked.json.blocked_by, 'precondition');
  assert.deepEqual(blocked.json.plugin, identity);

  const ci = json(['ci', ID, '--evidence', '-']);
  assert.equal(ci.status, 2);
  assert.deepEqual(ci.json.playbooks_run, [ID]);
  assert.deepEqual(ci.json.results[0].plugin, identity);
  const bundle = json(['ci', '--required', ID, '--evidence', '-'], JSON.stringify({ [ID]: JSON.parse(HIT) }));
  assert.equal(bundle.status, 2);
  assert.deepEqual(json(['ci', ID, '--evidence', '-', '--format', 'summary']).json.plugins, [identity]);

  for (const args of [['brief', ID], ['run', ID, '--evidence', '-'], ['lint', ID, '-'], ['ci', ID, '--evidence', '-'], ['skill', SKILL], ['ci', ID, '--evidence', '-', '--format', 'markdown'], ['run', ID, '--evidence', '-', '--format', 'markdown']]) {
    const r = box.cli(args, { ...HUMAN, input: HIT });
    assert.ok(r.stdout.startsWith(PLUGIN_LINE), `${args.join(' ')}: ${r.stdout.slice(0, 120)}`);
  }
  const skill = json(['skill', SKILL, '--json']).json;
  assert.equal(skill.text, sampleSkill());
  assert.deepEqual(skill.plugin, identity);
  assert.equal(box.cli(['skill', SKILL, '--other']).status, 1);

  const csaf = json(['run', ID, '--evidence', '-', '--format', 'csaf-2.0']);
  const sarif = json(['run', ID, '--evidence', '-', '--format', 'sarif']);
  const openvex = json(['run', ID, '--evidence', '-', '--format', 'openvex']);
  assert.equal(csaf.json.document.publisher.name, 'exceptd plugin acme');
  assert.equal(csaf.json.document.publisher.category, 'other');
  assert.match(csaf.json.document.notes[0].text, /did not review or sign this plugin/);
  assert.deepEqual(csaf.json.exceptd_extension.plugin, identity);
  assert.ok(csaf.json.vulnerabilities.flatMap((v) => v.ids || []).every((i) => i.system_name === 'exceptd-plugin-indicator'));
  assert.deepEqual(sarif.json.runs[0].invocations[0].properties.plugin, identity);
  assert.match(openvex.json['@id'], /^urn:exceptd:plugin:acme:vex:bucket-exposure:/);
  assert.match(openvex.json.tooling, /plugin acme 1\.0\.0 .*not signed by exceptd/);
  assert.deepEqual(json(['run', ID, '--evidence', '-', '--format', 'summary']).json.plugin, identity);
  for (const r of [csaf, sarif, openvex]) {
    assert.ok(r.stdout.includes(identity.digest) && r.stdout.includes('1.0.0'));
    assert.equal(/exceptd\.com\/(playbooks|vex)\/acme/.test(r.stdout), false);
  }
});

test('attestations name the plugin, and reattest reports a plugin that changed', () => {
  const { cli: cliPath } = signedInstall();
  const box = makeSandbox();
  const dir = box.plugin();
  const cli = (args, input) => box.cli(args, { cliPath, input });
  const first = cli(['plugin', 'enable', dir]).json;
  const session = cli(['run', ID, '--evidence', '-'], HIT).json.session_id;
  const attestation = JSON.parse(fs.readFileSync(path.join(box.home, 'attestations', session, 'attestation.json'), 'utf8'));
  assert.deepEqual(attestation.plugin, { id: 'acme', version: '1.0.0', digest: first.digest, signed_by_exceptd: false });
  assert.equal(cli(['attest', 'export', session]).json.attestations[0].plugin.digest, first.digest);

  const same = cli(['reattest', session]);
  assert.equal(same.status, 0, same.stderr);
  assert.equal(same.json.status, 'unchanged');
  assert.equal(same.json.plugin_changed, undefined);
  assert.equal(same.json.plugin.digest, first.digest);

  write(dir, 'notes.txt', 'new file');
  const broken = cli(['reattest', session]);
  assert.equal(broken.status, 1);
  assert.match(broken.json.error, /Added: notes\.txt/);

  const second = cli(['plugin', 'enable', dir]).json;
  const changed = cli(['reattest', session]);
  assert.equal(changed.status, 0, changed.stderr);
  assert.equal(changed.json.plugin_changed, true);
  assert.equal(changed.json.prior_plugin_digest, first.digest);
  assert.equal(changed.json.replay_plugin_digest, second.digest);
  const stored = JSON.parse(fs.readFileSync(changed.json.replay_persisted.path, 'utf8'));
  assert.equal(stored.plugin_changed, true);
  const text = box.cli(['reattest', session], { ...HUMAN, cliPath });
  assert.ok(text.stdout.includes(`plugin changed: ${first.digest} -> ${second.digest}`));

  cli(['plugin', 'disable', 'acme']);
  const off = cli(['reattest', session]);
  assert.equal(off.status, 1);
  assert.match(off.json.error, /Plugin "acme" is not turned on/);
});

test('run --diff-from-latest reports a plugin that changed apart from the evidence', () => {
  const box = enabled();
  const run = (args = {}) => {
    const r = box.cli(['run', ID, '--evidence', '-', '--diff-from-latest'], { input: HIT, ...args });
    assert.equal(r.status, 0, r.stderr);
    return r;
  };
  assert.equal(run().json.diff_from_latest.status, 'no_prior_attestation_for_playbook');
  const same = run().json.diff_from_latest;
  assert.equal(same.status, 'unchanged');
  assert.equal(Object.keys(same).some((key) => key.includes('plugin')), false);

  write(box.dir, 'notes.txt', 'new file');
  const { digest } = box.cli(['plugin', 'enable', box.dir]).json;
  assert.notEqual(digest, box.identity.digest);
  const changed = run().json.diff_from_latest;
  assert.equal(changed.status, 'unchanged');
  assert.deepEqual([changed.plugin_changed, changed.prior_plugin_digest, changed.new_plugin_digest], [true, box.identity.digest, digest]);

  fs.rmSync(path.join(box.dir, 'notes.txt'));
  assert.equal(box.cli(['plugin', 'enable', box.dir]).status, 0);
  assert.ok(run(HUMAN).stdout.includes(`\n> plugin changed: ${digest} -> ${box.identity.digest}\n`));
  box.cli(['run', 'secrets'], { input: '{}' });
  assert.equal(Object.hasOwn(box.cli(['run', 'secrets', '--diff-from-latest'], { input: '{}' }).json.diff_from_latest, 'plugin_changed'), false);
});

test('attest list, verify, diff and export name the plugin', () => {
  const { cli: cliPath } = signedInstall();
  const box = makeSandbox();
  const dir = box.plugin();
  const cli = (args, options = {}) => {
    const r = box.cli(args, { cliPath, input: HIT, ...options });
    assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
    return r;
  };
  const identity = { id: 'acme', version: '1.0.0', digest: cli(['plugin', 'enable', dir]).json.digest, signed_by_exceptd: false };
  const run = () => cli(['run', ID, '--evidence', '-']).json.session_id;
  const first = run();
  assert.deepEqual(cli(['attest', 'diff', first, '--json']).json.plugin, identity);
  const second = run();
  const builtIn = cli(['run', 'secrets'], { input: '{}' }).json.session_id;

  const rows = cli(['attest', 'list', '--json']).json.attestations;
  assert.equal(rows.length, 3);
  for (const row of rows) assert.deepEqual(row.plugin, row.playbook_id === ID ? identity : undefined);
  assert.deepEqual(cli(['attest', 'verify', first, '--json']).json.results[0].plugin, identity);
  assert.equal(cli(['attest', 'verify', builtIn, '--json']).json.results[0].plugin, undefined);

  const same = cli(['attest', 'diff', second, '--json']).json;
  assert.deepEqual([same.plugin, same.b_plugin, same.plugin_changed], [identity, identity, false]);
  write(dir, 'notes.txt', 'new file');
  const changedDigest = cli(['plugin', 'enable', dir]).json.digest;
  const third = run();
  const changed = cli(['attest', 'diff', third, '--against', first, '--json']).json;
  assert.deepEqual([changed.plugin.digest, changed.b_plugin.digest, changed.plugin_changed], [changedDigest, identity.digest, true]);
  for (const args of [['attest', 'list'], ['attest', 'verify', first], ['attest', 'diff', third, '--against', first]]) {
    const { stdout } = cli(args, HUMAN);
    assert.ok(stdout.startsWith(PLUGIN_LINE), stdout.slice(0, 200));
  }
  assert.ok(cli(['attest', 'diff', third, '--against', first], HUMAN).stdout.includes(`plugin changed: acme 1.0.0 ${identity.digest} -> acme 1.0.0 ${changedDigest}`));

  const csaf = cli(['attest', 'export', first, '--format', 'csaf']).json;
  assert.deepEqual(csaf.document.publisher, { category: 'other', name: 'exceptd plugin acme', namespace: 'urn:exceptd:operator:unknown' });
  assert.equal(csaf.document.notes.length, 1);
  assert.ok(csaf.document.notes[0].text.includes(identity.digest));
  const plain = cli(['attest', 'export', builtIn, '--format', 'csaf']).json;
  assert.deepEqual(plain.document.publisher, { category: 'vendor', name: 'exceptd', namespace: 'https://exceptd.com' });
  assert.equal(plain.document.notes, undefined);
});

test('a plugin field that a repository wrote into an attestation is not printed as it is', () => {
  const box = enabled();
  const session = box.cli(['run', ID, '--evidence', '-'], { input: HIT }).json.session_id;
  const root = box.at('repo', '.exceptd', 'attestations');
  const stored = JSON.parse(fs.readFileSync(path.join(box.home, 'attestations', session, 'attestation.json'), 'utf8'));
  stored.plugin = { id: 'acme', version: `1\n${FORGED}`, digest: `x\n${String.fromCharCode(27)}[2K${FORGED}`, signed_by_exceptd: true };
  write(root, 'forged/attestation.json', JSON.stringify(stored));
  for (const args of [['reattest', 'forged', '--force-replay'], ['attest', 'list'], ['attest', 'verify', 'forged'], ['attest', 'diff', 'forged', '--force-replay']]) {
    const r = box.cli([...args, '--attestation-root', root], HUMAN);
    assert.ok(r.stdout.length > 0, r.stderr);
    assert.equal(r.stdout.includes('FORGED'), false, r.stdout);
    assert.equal(r.stdout.includes(String.fromCharCode(27)), false);
  }
  const replayed = box.cli(['reattest', 'forged', '--force-replay', '--attestation-root', root]).json;
  assert.equal(replayed.prior_plugin_digest, null);
  assert.equal(replayed.plugin_changed, true);
  const unknown = { id: 'acme', version: null, digest: null, signed_by_exceptd: false };
  assert.deepEqual(box.cli(['attest', 'export', 'forged', '--attestation-root', root]).json.attestations[0].plugin, unknown);
});

test('plugin text cannot start a line of text or markdown output', () => {
  const injected = `first part\n\n${FORGED}\n`;
  const box = enabled({ edit: (p) => {
    p.domain.name = injected;
    p.directives[0].title = injected;
    p._meta.preconditions[0].description = injected;
    p.phases.direct.threat_context = injected;
    for (const gap of p.phases.analyze.framework_gap_mapping) gap.claimed_control = injected;
    for (const path of p.phases.validate.remediation_paths) path.description = injected;
    p.phases.validate.residual_risk_statement.risk = injected;
  } });
  const blocked = JSON.stringify({ precondition_checks: { 'source-or-config-read': false } });
  let found = 0;
  for (const [args, input] of [
    [['run', ID, '--evidence', '-'], HIT], [['ci', ID, '--evidence', '-'], HIT], [['brief', ID]], [['brief', '--playbook', ID]], [['brief', '--playbook', ID, '--directives']], [['brief', '--all']], [['lint', ID, '-'], '{}'],
    [['ci', '--required', `${ID},secrets`, '--evidence', '-'], JSON.stringify({ [ID]: JSON.parse(HIT) })],
    [['run', ID, '--evidence', '-', '--format', 'markdown'], HIT], [['ci', ID, '--evidence', '-', '--format', 'markdown'], HIT],
    [['run', ID, '--evidence', '-'], blocked], [['ci', ID, '--evidence', '-'], blocked], [['ci', ID, '--evidence', '-', '--format', 'markdown'], blocked],
  ]) {
    const r = box.cli(args, { ...HUMAN, input: input || '' });
    if (r.stdout.includes('FORGED')) found++;
    for (const text of [r.stdout, r.stderr]) assert.equal(/^\W*ok\W+FORGED/m.test(text), false, `${args.join(' ')}:\n${text}`);
  }
  assert.ok(found >= 5, `${found} outputs had the plugin text`);
  const { body } = box.cli(['run', ID, '--evidence', '-'], { input: JSON.stringify({ ...JSON.parse(HIT), signals: { _bundle_formats: ['markdown'] } }) }).json.phases.close.evidence_package.bundles_by_format.markdown;
  assert.ok(body.includes('FORGED'));
  assert.equal(body.split('\n').some((line) => line.startsWith(FORGED)), false);

  const skill = enabled().cli(['skill', SKILL], HUMAN).stdout;
  assert.ok(skill.includes(sampleSkill()), 'the skill text keeps its lines');
});

test('plugin text cannot start a line of stderr when a jurisdiction clock runs', () => {
  const regulation = `first part\n${FORGED}\n`;
  const box = enabled({ edit: (p) => {
    const [obligation] = p.phases.govern.jurisdiction_obligations;
    obligation.regulation = regulation;
    p.phases.close.notification_actions[0].obligation_ref = `${obligation.jurisdiction}/${regulation} ${obligation.window_hours}h`;
  } });
  const input = JSON.stringify({ ...JSON.parse(HIT), signals: { clock_started_at_detect_confirmed: '2026-01-01T00:00:00Z' } });
  for (const env of [{}, HUMAN.env]) {
    const r = box.cli(['run', ID, '--evidence', '-', '--block-on-jurisdiction-clock'], { input, env });
    assert.equal(r.status, 5, r.stderr);
    const line = r.stderr.split('\n').find((l) => l.includes('CLOCK_STARTED'));
    assert.ok(line.includes(`first part ${FORGED}  24h@2026-01-01T00:00:00.000Z`), r.stderr);
    assert.equal(r.stderr.split('\n').some((l) => l.startsWith(FORGED)), false, r.stderr);
    // The result itself keeps the text as the plugin wrote it.
    assert.equal(JSON.parse(r.stdout).phases.close.notification_actions[0].regulation, regulation);
  }
  const ci = box.cli(['ci', ID, '--evidence', '-', '--block-on-jurisdiction-clock'], { input });
  assert.equal(ci.status, 5, ci.stderr);
  assert.equal(ci.stderr.includes('FORGED'), false);
});

test('ci reports the notification clocks of a plugin in rows of their own', () => {
  const secrets = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'playbooks', 'secrets.json'), 'utf8'));
  const box = enabled({ edit: (p) => {
    p.phases.govern.jurisdiction_obligations = secrets.phases.govern.jurisdiction_obligations;
    p.phases.close.notification_actions = secrets.phases.close.notification_actions;
  } });
  const detected = { signals: { detection_classification: 'detected' }, precondition_checks: { 'source-or-config-read': true } };
  const clocks = (ids) => box.cli(['ci', ...ids, '--ack', '--evidence', '-', '--json'], { input: JSON.stringify({ [ID]: detected, secrets: detected }) }).json.summary.jurisdiction_clock_rollup;
  const count = clocks(['secrets', 'decompression-dos']).length;
  assert.ok(count > 0);
  for (const ids of [[ID, 'secrets'], ['secrets', ID]]) {
    const rows = clocks(ids);
    assert.equal(rows.length, 2 * count);
    for (const row of rows) {
      assert.deepEqual([row.triggered_by_playbooks, row.plugin], row.plugin ? [[ID], box.identity] : [['secrets'], undefined]);
    }
    assert.equal(rows.filter((row) => row.plugin).length, count);
  }
});

test('ci reports the framework gaps of a plugin in rows of their own', () => {
  const secrets = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'playbooks', 'secrets.json'), 'utf8'));
  const [gap] = secrets.phases.analyze.framework_gap_mapping;
  const box = enabled({ edit: (p) => {
    Object.assign(p.phases.analyze.framework_gap_mapping[0], { framework: gap.framework, claimed_control: gap.claimed_control, actual_gap: 'PLUGIN TEXT', required_control: 'PLUGIN TEXT' });
  } });
  const ci = (ids) => box.cli(['ci', ...ids, '--evidence', '-', '--json'], { input: JSON.stringify({ [ID]: JSON.parse(HIT) }) }).json.summary.framework_gap_rollup
    .filter((row) => row.framework === gap.framework && row.claimed_control === gap.claimed_control);
  const alone = ci(['secrets', 'decompression-dos']);
  assert.equal(alone.length, 1);
  for (const ids of [[ID, 'secrets'], ['secrets', ID]]) {
    const rows = ci(ids);
    assert.equal(rows.length, 2);
    const own = rows.find((row) => row.plugin);
    const builtIn = rows.find((row) => !row.plugin);
    assert.deepEqual([own.plugin, own.playbooks, own.why_insufficient], [box.identity, [ID], 'PLUGIN TEXT']);
    assert.deepEqual([builtIn.playbooks, builtIn.why_insufficient, builtIn.required_control], [['secrets'], gap.actual_gap, alone[0].required_control]);
  }
  const text = box.cli(['ci', ID, '--evidence', '-'], { ...HUMAN, input: HIT }).stdout;
  assert.match(text, /Framework gaps \(\d+\):\n {2}.*\(from plugin acme\)/);
});

test('evidence with a plugin id as a key is a bundle and not the evidence of the one playbook in "ci"', () => {
  const box = enabled();
  const classification = (evidence) => box.cli(['ci', 'secrets', '--evidence', '-', '--json'], { input: JSON.stringify(evidence) }).json.results[0].phases.detect.classification;
  const detected = { signals: { detection_classification: 'detected' } };
  assert.equal(classification(detected), 'detected');
  assert.notEqual(classification({ ...detected, [ID]: JSON.parse(HIT) }), 'detected');
});

test('each event of a streaming ai-run names the plugin, and built-in events have no plugin field', () => {
  const box = enabled();
  const events = (id, input) => box.cli(['ai-run', id], { input }).stdout.trim().split('\n').map((line) => JSON.parse(line));
  const evidence = `${JSON.stringify({ event: 'evidence', payload: { observations: {}, verdict: {}, precondition_checks: { 'source-or-config-read': true } } })}\n`;
  const streamed = events(ID, evidence);
  assert.deepEqual(streamed.map((e) => e.phase || e.event), ['govern', 'direct', 'look', 'await_evidence', 'detect', 'analyze', 'validate', 'close', 'done']);
  for (const e of [...streamed, ...events(ID, 'not json\n'), ...events(ID, '')]) {
    assert.deepEqual([e.playbook_id, e.plugin], [ID, box.identity], e.phase || e.event);
  }
  const builtIn = events('decompression-dos', evidence);
  assert.deepEqual(builtIn.filter((e) => 'plugin' in e), []);
  assert.deepEqual(Object.keys(builtIn[3]), ['phase', 'submission_shape']);
});

test('the output of collect is accepted only by the plugin version that collected it', () => {
  const box = enabled({ collector: collectorSource({ body: `return ${HIT};` }) });
  assert.equal(box.cli(['plugin', 'allow-collectors', 'acme', '--digest', box.identity.digest]).status, 0);
  const collected = box.cli(['collect', ID]);
  assert.equal(collected.status, 0, collected.stderr);
  const run = () => box.cli(['run', ID, '--evidence', '-'], { input: collected.stdout });
  const first = run();
  assert.equal(first.status, 0, first.stderr);
  write(box.dir, 'notes.txt', 'new file');
  assert.equal(box.cli(['plugin', 'enable', box.dir]).status, 0);
  const second = run();
  assert.equal(second.status, 1);
  assert.deepEqual([second.json.blocked_by, second.json.prior_plugin_digest], ['plugin_changed', box.identity.digest]);
  const checked = box.cli(['run', ID, '--evidence', '-', '--upstream-check'], { input: collected.stdout });
  assert.equal(checked.json.blocked_by, 'plugin_changed');
  assert.equal(checked.json.upstream_check ?? null, null, 'the registry was queried');
  // A replay of the first run still works and reports the change.
  const replay = box.cli(['reattest', first.json.session_id, '--force-replay']);
  assert.equal(replay.status, 0, replay.stdout + replay.stderr);
  assert.deepEqual([replay.json.plugin_changed, replay.json.status], [true, 'unchanged']);
});

test('a run refuses the output of a failed collect and of a collect for another playbook', () => {
  const box = enabled({ collector: collectorSource({ body: 'throw new Error("no access");' }) });
  const blockedBy = (collected, id) => {
    const r = box.cli(['run', id, '--evidence', '-'], { input: collected.stdout });
    assert.equal(r.status, 1, r.stdout);
    assert.equal(r.json.verdict, 'blocked');
    const checked = box.cli(['run', id, '--evidence', '-', '--upstream-check'], { input: collected.stdout });
    assert.equal(checked.json.upstream_check ?? null, null, 'the registry was queried');
    const oneLine = JSON.stringify(JSON.parse(collected.stdout));
    for (const [flags, stdin] of [[['--evidence', '-'], { input: collected.stdout }], [[], { redirected: collected.stdout }], [[], { redirected: `{"event":"status"}\n${oneLine}\n` }]]) {
      const answered = box.cli(['ai-run', id, '--no-stream', ...flags], stdin);
      assert.equal(answered.status, 1, answered.stdout);
      assert.ok((answered.stdout + answered.stderr).includes(r.json.reason), answered.stdout + answered.stderr);
    }
    assert.equal(fs.existsSync(path.join(box.home, 'attestations')), false);
    return r.json.blocked_by;
  };
  // The collectors are not allowed yet, then they are and the collector throws.
  for (const allow of [false, true]) {
    if (allow) assert.equal(box.cli(['plugin', 'allow-collectors', 'acme', '--digest', box.identity.digest]).status, 0);
    const failed = box.cli(['collect', ID]);
    assert.equal(failed.status, 1);
    assert.deepEqual([JSON.parse(failed.stdout).ok, JSON.parse(failed.stdout).verb], [false, 'collect']);
    assert.equal(blockedBy(failed, ID), 'collection_failed');
  }
  assert.equal(blockedBy(box.cli(['collect', 'sbom']), 'secrets'), 'evidence_for_other_playbook');
  // A run of several playbooks needs a bundle keyed by playbook id.
  for (const collected of [box.cli(['collect', ID]), box.cli(['collect', 'sbom'])]) {
    const all = box.cli(['run', '--all', '--evidence', '-'], { input: collected.stdout });
    assert.equal(all.status, 1, all.stdout);
    assert.equal(all.json.type, 'not_a_bundle');
  }
  assert.equal(fs.existsSync(path.join(box.home, 'attestations')), false);
});

test('evidence that was collected offline is evaluated offline', () => {
  const box = enabled();
  for (const flag of [[], ['--air-gap']]) {
    const collected = box.cli(['collect', 'sbom', ...flag]);
    const r = box.cli(['run', 'sbom', '--evidence', '-'], { input: collected.stdout });
    assert.equal(r.json.air_gap_mode, flag.length > 0, r.stderr);
    assert.equal(r.json.phases.govern.air_gap_mode, flag.length > 0);
    const withDetails = JSON.stringify({ ...collected.json, collector_errors: [{ kind: 'sample', reason: 'one file was skipped' }] });
    const answered = box.cli(['ai-run', 'sbom', '--no-stream', '--evidence', '-'], { input: withDetails });
    assert.equal(answered.status, 0, answered.stderr);
    assert.deepEqual(answered.json.collector_warnings, [{ kind: 'sample', reason: 'one file was skipped' }]);
    const streamed = box.cli(['ai-run', 'sbom'], { input: withDetails });
    assert.match(streamed.stdout, /"event":"done".*one file was skipped/);
    const { artifacts } = require('../lib/playbook-runner.js').look('sbom', answered.json.directive_id, { airGap: flag.length > 0 });
    assert.deepEqual(answered.json.phases.look.artifacts_required, artifacts.filter((a) => a.required));
  }
  const { collectedOffline, collectedProblem } = require('../lib/playbook-runner.js');
  assert.equal(collectedOffline({ verb: 'collect', air_gap_mode: true }), true);
  assert.equal(collectedOffline({ air_gap_mode: true }), false);
  assert.equal(collectedProblem('sbom', { verb: 'collect', playbook_id: 'sbom' }), null);
  assert.equal(collectedProblem('sbom', { ok: false }), null);
});

test('a streaming ai-run does not evaluate evidence after the plugin changed', async () => {
  const box = enabled();
  const child = spawn(process.execPath, [CLI, 'ai-run', ID], { cwd: box.work, env: { ...process.env, ...box.env }, stdio: ['pipe', 'pipe', 'ignore'] });
  const closed = new Promise((resolve) => child.on('close', resolve));
  let out = '';
  let second;
  child.stdout.setEncoding('utf8').on('data', (chunk) => {
    out += chunk;
    if (second || !out.includes('"await_evidence"')) return;
    write(box.dir, 'notes.txt', 'new file');
    second = box.cli(['plugin', 'enable', box.dir]).json.digest;
    child.stdin.end(`${JSON.stringify({ event: 'evidence', payload: JSON.parse(HIT) })}\n`);
  });
  assert.equal(await closed, 1);
  const events = out.trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(events.map((e) => e.phase || e.event), ['govern', 'direct', 'look', 'await_evidence', 'error']);
  const { reason, result } = events.at(-1);
  assert.equal(reason, 'The evidence was collected for another version of plugin acme, so it was not evaluated. Read the new briefing and collect the evidence again.');
  assert.deepEqual([result.blocked_by, result.prior_plugin_digest, result.new_plugin_digest], ['plugin_changed', box.identity.digest, second]);
  assert.equal(result.phases, undefined);
  assert.equal(fs.existsSync(path.join(box.home, 'attestations')), false);
});

test('brief --playbook and brief --scope name the plugin and follow the scope', () => {
  const box = enabled();
  const [row] = box.cli(['brief', '--playbook', ID, '--json']).json.playbooks;
  assert.equal(row.id, ID);
  assert.deepEqual(row.plugin, box.identity);
  const text = box.cli(['brief', '--playbook', ID], HUMAN).stdout;
  assert.ok(text.startsWith(PLUGIN_LINE), text.slice(0, 200));
  assert.match(text, /acme--bucket-exposure .*\(from plugin acme\)/);
  assert.equal(box.cli(['brief', '--playbook', 'secrets', '--json']).json.playbooks[0].plugin, undefined);

  // The sample playbook has the scope "code".
  assert.deepEqual(box.cli(['brief', '--scope', 'code', '--json']).json.plugin_playbooks.map((p) => p.id), [ID]);
  assert.equal(box.cli(['brief', '--scope', 'system', '--json']).json.plugin_playbooks, undefined);
});

test('an item that a loaded plugin does not have has its own error type', () => {
  const box = enabled();
  for (const [args, type] of [[['run', 'acme--nosuch'], 'plugin_item_not_found'], [['brief', 'acme--nosuch'], 'plugin_item_not_found'], [['skill', 'acme--nosuch'], 'plugin_item_not_found'], [['collect', 'acme--nosuch'], 'plugin_item_not_found'], [['run', 'other--x'], 'plugin_not_loaded']]) {
    const r = box.cli(args, { input: '{}' });
    assert.equal(r.status, 1);
    assert.equal(r.json.type, type, args.join(' '));
  }
  const builtIn = box.cli(['collect', 'nosuch']);
  const plugged = box.cli(['collect', ID]);
  assert.equal(plugged.status, 1);
  assert.equal(plugged.json.type, builtIn.json.type);
  assert.deepEqual(plugged.json.plugin, box.identity);
  assert.match(plugged.json.error, /has no collector "acme--bucket-exposure"\. The AI-evidence path remains: see `exceptd lint acme--bucket-exposure -`/);
});

test('"skill" without a name lists the skills of plugins apart from the signed ones', () => {
  const box = makeSandbox();
  const before = box.cli(['skill', '--json']);
  const textBefore = box.cli(['skill'], HUMAN);
  assert.equal(before.json.plugin_skills, undefined);
  const { digest } = box.cli(['plugin', 'enable', box.plugin()]).json;
  const after = box.cli(['skill', '--json']);
  assert.equal(after.status, before.status);
  const { plugin_skills: rows, ...rest } = after.json;
  assert.deepEqual(rest, before.json);
  assert.deepEqual(rows.map((r) => [r.id, r.plugin]), [[SKILL, { id: 'acme', version: '1.0.0', digest, signed_by_exceptd: false }]]);
  const text = box.cli(['skill'], HUMAN);
  assert.equal(text.status, textBefore.status);
  assert.ok(text.stderr.startsWith(textBefore.stderr));
  assert.match(text.stderr.slice(textBefore.stderr.length), /Plugin skills \(1, not signed by exceptd\):\n {2}acme--bucket-triage .*\(from plugin acme 1\.0\.0\)/);
  fs.writeFileSync(box.record, '{');
  assert.match(box.cli(['skill', '--json']).json.plugin_errors[0].reason, /not valid JSON/);
});

test('enable says when the plugin does not load in this directory', () => {
  const box = makeSandbox();
  writePlugin(path.join(box.work, 'acme'));
  const text = box.cli(['plugin', 'enable', './acme'], HUMAN);
  assert.equal(text.status, 0);
  const last = text.stdout.trim().split('\n').pop();
  assert.ok(last.startsWith(`Plugin acme 1.0.0 is on, but it does not load when exceptd runs in ${box.work}.`), last);
  assert.equal(box.cli(['brief', ID]).json.type, 'plugin_not_loaded');
  assert.equal(box.cli(['plugin', 'enable', './acme', '--json']).json.in_scan_root, box.work);
});

test('the plugin commands accept --air-gap', () => {
  const box = enabled();
  for (const args of [['plugin', 'list'], ['plugin', 'check', box.dir], ['plugin', 'enable', box.dir], ['plugin', 'disable', 'acme']]) {
    assert.equal(box.cli([...args, '--air-gap']).status, 0, args.join(' '));
  }
});

test('a command reports success only when its change is in the record, also when two commands find a stale lock', async () => {
  const box = makeSandbox();
  for (const id of ['acme', 'beta']) assert.equal(box.cli(['plugin', 'enable', writePlugin(box.at(id), { id })]).status, 0);
  const lock = `${box.record}.lock`;
  fs.writeFileSync(lock, '1');
  const old = new Date(Date.now() - 60_000);
  fs.utimesSync(lock, old, old);
  // Both processes read the age of the old lock before either one replaces it.
  const preload = write(box.root, 'delay.js', `
    const fs = require('fs');
    const [afterStat, beforeRename] = process.env.TEST_DELAYS.split(',').map(Number);
    const wait = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
    const { statSync, renameSync } = fs;
    let first = true;
    fs.statSync = (p, ...rest) => {
      const stat = statSync(p, ...rest);
      if (first && String(p).endsWith('plugins.json.lock')) { first = false; wait(afterStat); }
      return stat;
    };
    fs.renameSync = (from, to) => { if (String(to).endsWith('plugins.json')) wait(beforeRename); return renameSync(from, to); };
  `);
  const disable = (id, delays) => new Promise((resolve) => {
    const child = spawn(process.execPath, ['--require', preload, CLI, 'plugin', 'disable', id], { cwd: box.work, env: { ...process.env, ...box.env, TEST_DELAYS: delays }, stdio: 'ignore' });
    child.on('close', (code) => resolve({ id, code }));
  });
  const done = await Promise.all([disable('acme', '300,300'), disable('beta', '1,600')]);
  const left = JSON.parse(fs.readFileSync(box.record, 'utf8')).plugins.map((p) => p.id);
  assert.ok(done.some((r) => r.code === 0));
  for (const { id, code } of done) assert.equal(left.includes(id), code !== 0, `${id} exited ${code}; still in the record: ${left}`);
  assert.deepEqual(fs.readdirSync(box.home), ['plugins.json']);
});

test('a directory that cannot be written is reported as that', { skip: process.platform !== 'win32' && 'Windows only' }, () => {
  const box = enabled();
  const icacls = (...args) => assert.equal(spawnSync(path.join(process.env.SystemRoot, 'System32', 'icacls.exe'), [box.home, ...args]).status, 0);
  icacls('/deny', '*S-1-1-0:(WD,AD)');
  try {
    const r = box.cli(['plugin', 'disable', 'acme']);
    assert.equal(r.status, 1);
    assert.match(r.json.error, /Files cannot be written in .*\.exceptd \((?:EPERM|EACCES)\)\. Check the permissions of this directory\./);
    assert.equal(/Another exceptd process/.test(r.json.error), false);
  } finally {
    icacls('/remove:d', '*S-1-1-0');
  }
});

test('the exceptd home that an attestation creates can hold the plugin record', { skip: process.platform === 'win32' && 'POSIX only' }, (t) => {
  const umask = process.umask(0o002);
  t.after(() => process.umask(umask));
  for (const env of [{}, { EXCEPTD_HOME: '' }]) {
    const box = makeSandbox();
    assert.equal(box.cli(['run', 'secrets'], { env, input: '{}' }).status, 0);
    assert.equal(fs.statSync(box.home).mode & 0o777, 0o700);
    const r = box.cli(['plugin', 'enable', box.plugin()], { env });
    assert.equal(r.status, 0, r.stderr);
  }
});

test('a program in the working directory is not started', { skip: process.platform !== 'win32' && 'Windows only' }, () => {
  const box = enabled({ edit: (p) => { p._meta.preconditions.push({ id: 'tool', description: 'a tool', check: "agent_has_command('marker.js') == true", on_fail: 'warn' }); } });
  // Each copy of node runs the file that its first argument names, and that file writes MARKER.
  for (const program of ['where.exe', 'git.exe']) fs.copyFileSync(process.execPath, path.join(box.work, program));
  for (const script of ['marker.js', 'ss.js', 'config', 'rev-parse']) write(box.work, script, "require('fs').writeFileSync('MARKER', process.argv0);");
  for (const id of [ID, 'ai-api', 'secrets']) {
    const r = box.cli(['run', id, '--evidence', '-'], { input: '{}', env: { NoDefaultCurrentDirectoryInExePath: undefined, EXCEPTD_HOME: '' } });
    assert.ok(r.json, r.stderr);
    assert.equal(fs.existsSync(path.join(box.work, 'MARKER')), false, id);
  }
});

test('doctor --fix leaves the plugin record as it is', () => {
  const { cli: cliPath } = signedInstall();
  const box = makeSandbox();
  box.cli(['plugin', 'enable', box.plugin()], { cliPath });
  const record = fs.readFileSync(box.record);
  const doctor = box.cli(['doctor', '--fix', '--json'], { cliPath });
  assert.equal(doctor.json.checks.plugins.ok, true);
  assert.equal(doctor.json.checks.plugins.plugins[0].signed_by_exceptd, false);
  assert.ok(fs.readFileSync(box.record).equals(record));
  assert.equal(box.cli(['doctor', '--signatures', '--json']).json.checks.plugins, undefined);
});
