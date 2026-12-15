'use strict';

/**
 * The sample plugin for the tests, and a sandbox to run the CLI against it.
 *
 * The sample is a copy of a small built-in playbook and skill under the ids of
 * the plugin, so it follows the current schemas. Every directory is temporary:
 * EXCEPTD_HOME, HOME and USERPROFILE all point into the sandbox.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..', '..');
const CLI = path.join(ROOT, 'bin', 'exceptd.js');
const PLAYBOOK = 'bucket-exposure';
const SKILL = 'bucket-triage';

const write = (dir, rel, text) => {
  const file = path.join(dir, ...rel.split('/'));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
};

/** The sample playbook as an object. */
function samplePlaybook(id = 'acme') {
  const playbook = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'playbooks', 'decompression-dos.json'), 'utf8'));
  playbook._meta.id = `${id}--${PLAYBOOK}`;
  playbook.domain.name = 'Acme bucket exposure';
  return playbook;
}

const sampleSkill = (id = 'acme') => fs.readFileSync(path.join(ROOT, 'skills', 'decompression-dos', 'skill.md'), 'utf8')
  .replace(/^name: .*$/m, `name: ${id}--${SKILL}`);

/** Collector source whose top level runs `topLevel` and whose collect() returns `result`. */
const collectorSource = ({ id = 'acme', topLevel = '', body = 'return { signal_overrides: {}, collector_meta: { collector_version: "1.0.0" } };' } = {}) => [
  "'use strict';",
  topLevel,
  `module.exports = { playbook_id: '${id}--${PLAYBOOK}', collect({ cwd, env, args }) { ${body} } };`,
  '',
].join('\n');

/**
 * Writes the sample plugin to `dir`. `edit(playbook)` changes the playbook first,
 * `collector` is the source of a collector, and `files` maps more paths to text.
 */
function writePlugin(dir, { id = 'acme', version = '1.0.0', edit, collector, files = {}, manifest = {} } = {}) {
  const playbook = samplePlaybook(id);
  if (edit) edit(playbook);
  write(dir, 'exceptd-plugin.json', JSON.stringify({ schema_version: 1, id, version, description: 'Sample plugin for the tests.', ...manifest }, null, 2));
  write(dir, `playbooks/${id}--${PLAYBOOK}.json`, JSON.stringify(playbook, null, 2));
  write(dir, `skills/${id}--${SKILL}/skill.md`, sampleSkill(id));
  if (collector !== undefined) write(dir, `collectors/${id}--${PLAYBOOK}.js`, collector);
  for (const [rel, text] of Object.entries(files)) write(dir, rel, text);
  return dir;
}

const sandboxes = [];
process.on('exit', () => {
  for (const root of sandboxes) { try { fs.rmSync(root, { recursive: true, force: true }); } catch { /* the OS removes it later */ } }
});

/** A temporary directory tree with its own home and exceptd home, removed when the process ends. */
function makeSandbox() {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'exceptd-plugin-')));
  sandboxes.push(root);
  const at = (...parts) => path.join(root, ...parts);
  const work = at('work');
  for (const dir of [at('home'), work]) fs.mkdirSync(dir, { mode: 0o700 });
  const box = {
    root, at, work,
    home: at('home', '.exceptd'),
    record: at('home', '.exceptd', 'plugins.json'),
    env: {
      HOME: at('home'), USERPROFILE: at('home'), EXCEPTD_HOME: at('home', '.exceptd'), EXCEPTD_LOCK_DIR: at('locks'),
      EXCEPTD_PLUGINS: '', EXCEPTD_AIR_GAP: '', EXCEPTD_RAW_JSON: '1', EXCEPTD_DEPRECATION_SHOWN: '1', EXCEPTD_UNSIGNED_WARNED: '1',
    },
    plugin: (options = {}) => writePlugin(at(options.dir || 'acme'), options),
    /**
     * Runs the CLI in the sandbox: { status, stdout, stderr, json }. `redirected`
     * is the text of a file that stdin is redirected from, in place of a pipe.
     */
    cli(args, { cwd = work, env = {}, input = '', redirected, timeout = 120000, cliPath = CLI } = {}) {
      let stdin = { input };
      if (redirected !== undefined) {
        fs.writeFileSync(at('stdin'), redirected);
        stdin = { stdio: [fs.openSync(at('stdin'), 'r'), 'pipe', 'pipe'] };
      }
      const r = spawnSync(process.execPath, [cliPath, ...args], { encoding: 'utf8', cwd, ...stdin, timeout, maxBuffer: 64 * 1024 * 1024, env: { ...process.env, ...box.env, ...env } });
      if (stdin.stdio) fs.closeSync(stdin.stdio[0]);
      const parse = (text) => { try { return JSON.parse(text); } catch { return null; } };
      return { status: r.status, stdout: r.stdout, stderr: r.stderr, json: parse(r.stdout) || parse((r.stderr || '').trim().split('\n').filter((l) => l.startsWith('{')).pop()) };
    },
  };
  return box;
}

module.exports = { ROOT, CLI, PLAYBOOK, SKILL, write, samplePlaybook, sampleSkill, collectorSource, writePlugin, makeSandbox };
