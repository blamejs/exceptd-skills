'use strict';

/**
 * The `exceptd plugin` verb: check, enable, allow-collectors, disable and list.
 *
 * Only this module writes the plugin record. No command here runs code of a
 * plugin, reads from the network or installs anything.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const plugins = require('./plugins');
const { renameWithRetry } = require('./fs-atomic');

const LOCK_WAIT_MS = 1000;
const LOCK_STALE_MS = 30_000;

const CONTENT_WARNING = 'Playbooks and skills contain instructions that an AI assistant may follow, including commands. exceptd has not reviewed or signed them. Read them before you use them.';
const collectorWarning = (id) => `Collectors in ${id} are programs. They run with your user permissions. They can read, change or delete anything you can, and they can use the network, even with --air-gap. exceptd does not sandbox them and has not reviewed them. An AI assistant must ask the user before it runs this command.`;
const OFF_NOTE = 'EXCEPTD_PLUGINS turns plugins off in this environment, so no plugin loads here.';

const USAGE = [
  'exceptd plugin check <directory>',
  'exceptd plugin enable <directory>',
  'exceptd plugin allow-collectors <id> --digest <sha256:...>',
  'exceptd plugin disable <id>',
  'exceptd plugin list',
];

/** A failure whose message is written for the operator. */
class PluginCommandError extends Error {}

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

// Windows reports a lock file that another process is deleting as EPERM or EACCES.
const isLockHeld = (e) => e.code === 'EEXIST' || (process.platform === 'win32' && (e.code === 'EPERM' || e.code === 'EACCES'));

const isStale = (stat) => Date.now() - stat.mtimeMs > LOCK_STALE_MS;

function lockStat(lock) {
  try { return fs.statSync(lock, { throwIfNoEntry: false }); } catch { return undefined; }
}

/**
 * Removes a stale lock. The rename gives the file to one process only. Another
 * process can replace the stale lock before the rename, so the moved file is
 * checked again, and a lock that is in use is put back.
 */
function removeStaleLock(lock, token) {
  const moved = `${lock}.${token}`;
  try { renameWithRetry(lock, moved, { attempts: 1 }); } catch { return; }
  try {
    if (!isStale(fs.statSync(moved))) fs.linkSync(moved, lock);
  } catch { /* its owner finds that the lock is missing, and fails without a change */ }
  fs.rmSync(moved, { force: true });
}

/** Whether `lock` holds `token`. A lock that another process is putting back is read again. */
function ownsLock(lock, token) {
  for (let attempt = 0; attempt < 10; attempt++) {
    try { return fs.readFileSync(lock, 'utf8') === token; } catch { sleep(25); }
  }
  return false;
}

/** Runs `fn(isOwner)` while this process holds `<record>.lock`. */
function withLock(recordPath, fn) {
  const lock = `${recordPath}.lock`;
  const token = `${process.pid}-${crypto.randomUUID()}`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    let fd;
    try {
      fd = fs.openSync(lock, 'wx', 0o600);
    } catch (e) {
      if (!isLockHeld(e)) throw new PluginCommandError(`The plugin record cannot be locked (${e.code}): ${lock}`);
      const stat = lockStat(lock);
      if (stat && isStale(stat)) removeStaleLock(lock, token);
      if (Date.now() > deadline) {
        if (e.code !== 'EEXIST' && !stat) throw new PluginCommandError(`Files cannot be written in ${path.dirname(lock)} (${e.code}). Check the permissions of this directory.`);
        throw new PluginCommandError(`Another exceptd process is changing the plugin record. Try again. If no other process is running, delete ${lock}.`);
      }
      sleep(25);
      continue;
    }
    // This process created the lock, so it removes the lock when the token cannot be written.
    try {
      fs.writeFileSync(fd, token);
      fs.closeSync(fd);
    } catch (e) {
      try { fs.closeSync(fd); } catch { /* already closed */ }
      fs.rmSync(lock, { force: true });
      throw new PluginCommandError(`The plugin record cannot be locked (${e.code}): ${lock}`);
    }
    break;
  }
  const isOwner = () => ownsLock(lock, token);
  try {
    return fn(isOwner);
  } finally {
    // A lock that cannot be removed does not replace the result or the error of fn().
    try {
      if (isOwner()) fs.rmSync(lock, { force: true });
    } catch (e) {
      process.stderr.write(`[exceptd plugin] the lock file could not be removed (${e.code}). Delete it before the next plugin command: ${lock}\n`);
    }
  }
}

/** The record, or an error when it is refused or invalid. */
function usableRecord() {
  const record = plugins.readRecord();
  if (record.reason) throw new PluginCommandError(record.reason);
  return record;
}

function refusePlace(home) {
  const problem = plugins.locationProblem(home);
  if (problem) throw new PluginCommandError(problem);
}

/**
 * Replaces the plugin list of the record with `change(list)`. The place, the
 * owner, the mode and the content of the record are checked first.
 */
function updateRecord(change) {
  const home = plugins.recordHome();
  refusePlace(home);
  try {
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  } catch (e) {
    throw new PluginCommandError(`The directory ${home} cannot be created (${e.code}).`);
  }
  refusePlace(home);
  const realHome = fs.realpathSync.native(home);
  const denied = plugins.permissionProblem(plugins.directoryEntries([realHome]));
  if (denied) throw new PluginCommandError(denied);
  return withLock(path.join(home, plugins.RECORD_NAME), (isOwner) => {
    const record = usableRecord();
    const next = change(record.plugins);
    const target = record.realPath || record.path;
    const doc = { schema_version: plugins.RECORD_SCHEMA_VERSION, plugins: next };
    const text = `${JSON.stringify(doc, null, 2)}\n`;
    const problem = Buffer.byteLength(text) > plugins.LIMITS.RECORD_BYTES ? `it would be larger than ${plugins.LIMITS.RECORD_BYTES} bytes` : plugins.recordProblem(doc);
    if (problem) throw new PluginCommandError(`The plugin record ${target} cannot hold this change: ${problem}. Nothing was changed.`);
    const temp = `${target}.${process.pid}.tmp`;
    try {
      const fd = fs.openSync(temp, 'wx', 0o600);
      try {
        fs.writeFileSync(fd, text);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      if (!isOwner()) throw new PluginCommandError('Another exceptd process is changing the plugin record. Nothing was changed. Try again.');
      renameWithRetry(temp, target);
    } catch (e) {
      fs.rmSync(temp, { force: true });
      if (e instanceof PluginCommandError) throw e;
      throw new PluginCommandError(`The plugin record ${target} cannot be written (${e.code}).`);
    }
    plugins.reset();
    return target;
  });
}

// ---------------------------------------------------------------------------
// Text output

const findingLine = (f) => `  ${f.file ? `${f.file}: ` : ''}${f.message}`;
const listText = (ids) => (ids.length ? ids.join(', ') : 'none');

function inspectionLines(body) {
  const lines = [];
  if (body.id) lines.push(`plugin: ${body.id} ${body.version} (not signed by exceptd)`, `  ${body.description}`);
  if (body.directory) lines.push(`directory: ${body.directory}`);
  if (body.id) lines.push(`playbooks: ${listText(body.playbooks)}`, `skills: ${listText(body.skills)}`, `collectors: ${listText(body.collectors)}`);
  if (body.files.length) lines.push(`files (${body.files.length}):`, ...body.files.map((f) => `  ${f.sha256}  ${f.path}`));
  if (body.digest) lines.push(`digest: ${body.digest}`);
  if (body.errors.length) lines.push(`errors (${body.errors.length}):`, ...body.errors.map(findingLine));
  if (body.warnings.length) lines.push(`warnings (${body.warnings.length}):`, ...body.warnings.map(findingLine));
  return lines;
}

const noteLines = (body) => (body.notes || []).map((n) => `note: ${n}`);

// ---------------------------------------------------------------------------
// Subcommands

function inspectionBody(subcommand, dir) {
  const inspection = plugins.inspect(dir);
  const scanRoot = inspection.in_scan_root;
  const notes = [];
  if (scanRoot) notes.push(`This plugin is inside ${scanRoot}. It does not load when exceptd runs inside that directory.`);
  if (plugins.pluginsOff()) notes.push(OFF_NOTE);
  const body = { verb: 'plugin', subcommand, ...inspection, signed_by_exceptd: false, notes };
  if (!inspection.ok) body.error = `The plugin was not accepted: ${inspection.errors.length} error(s).`;
  return body;
}

function check(dir, out) {
  const body = inspectionBody('check', dir);
  if (body.ok) body.next_step = 'exceptd plugin enable <directory>';
  out.emit(body, out.pretty, (b) => [
    ...inspectionLines(b), ...noteLines(b),
    b.ok ? 'The plugin was accepted. Nothing was turned on. Next: exceptd plugin enable <directory>' : b.error,
  ].join('\n'));
}

function enable(dir, out) {
  const body = inspectionBody('enable', dir);
  if (!body.ok) {
    out.emit(body, out.pretty, (b) => [...inspectionLines(b), ...noteLines(b), `${b.error} Nothing was turned on.`].join('\n'));
    return;
  }
  let collectorsAllowed = false;
  body.record = updateRecord((list) => {
    const previous = list.find((p) => p.id === body.id);
    if (previous && previous.directory !== body.directory) {
      throw new PluginCommandError(`Plugin "${body.id}" is already turned on from ${previous.directory}. Run \`exceptd plugin disable ${body.id}\` first.`);
    }
    if (!previous && list.length >= plugins.LIMITS.PLUGINS) throw new PluginCommandError(`The record already has ${plugins.LIMITS.PLUGINS} plugins. Turn one off first.`);
    const kept = previous && previous.collectors_allowed && previous.collectors_allowed.digest === body.digest ? previous.collectors_allowed : null;
    collectorsAllowed = kept !== null;
    const entry = {
      id: body.id, version: body.version, directory: body.directory, digest: body.digest,
      files: body.files, enabled_at: new Date().toISOString(), collectors_allowed: kept,
    };
    return previous ? list.map((p) => (p === previous ? entry : p)) : [...list, entry];
  });
  body.collectors_allowed = collectorsAllowed;
  body.warning = CONTENT_WARNING;
  if (body.collectors.length && !collectorsAllowed) {
    body.next_step = `exceptd plugin allow-collectors ${body.id}`;
    body.notes.push(`The collectors of this plugin are off. To read what allowing them means, run: ${body.next_step}`);
  }
  out.emit(body, out.pretty, (b) => [...inspectionLines(b), ...noteLines(b), b.warning, b.in_scan_root
    ? `Plugin ${b.id} ${b.version} is on, but it does not load when exceptd runs in ${b.in_scan_root}. Move it to a directory outside of the project that you scan.`
    : `Plugin ${b.id} ${b.version} is on.`].join('\n'));
}

/** The recorded entry of a plugin, loaded from disk. Throws when it is absent or does not load. */
function loadedEntry(id) {
  const entry = usableRecord().plugins.find((p) => p.id === id);
  if (!entry) throw new PluginCommandError(`Plugin "${plugins.printable(id, 80)}" is not turned on.`);
  const loaded = plugins.loadEntry(entry);
  if (!loaded.ok) throw new PluginCommandError(loaded.reason);
  return { entry, loaded };
}

function allowCollectors(id, digest, out) {
  const { entry, loaded } = loadedEntry(id);
  if (loaded.content.collectors.size === 0) throw new PluginCommandError(`Plugin "${id}" has no collectors.`);
  const body = {
    ok: false, verb: 'plugin', subcommand: 'allow-collectors', id, version: entry.version, digest: entry.digest,
    collectors: [...loaded.content.collectors.keys()],
    files: entry.files.filter((f) => f.path.startsWith('collectors/')),
    collectors_allowed: loaded.collectors_allowed,
    signed_by_exceptd: false,
    warning: collectorWarning(id),
  };
  if (digest !== entry.digest) {
    body.error = digest === undefined
      ? 'Nothing was changed. This command needs --digest with the digest of the plugin.'
      : 'Nothing was changed. The value of --digest is not the digest of the plugin.';
    body.command = `exceptd plugin allow-collectors ${id} --digest ${entry.digest}`;
    out.emit(body, out.pretty, (b) => [
      b.warning, 'files:', ...b.files.map((f) => `  ${f.sha256}  ${f.path}`), b.error, `To allow these collectors, run:\n  ${b.command}`,
    ].join('\n'));
    return;
  }
  body.record = updateRecord((list) => {
    const current = list.find((p) => p.id === id);
    if (!current || current.digest !== digest) throw new PluginCommandError(`Plugin "${id}" changed while this command ran. Nothing was changed.`);
    return list.map((p) => (p === current ? { ...p, collectors_allowed: { digest, allowed_at: new Date().toISOString() } } : p));
  });
  body.ok = true;
  body.collectors_allowed = true;
  if (plugins.pluginsOff()) body.notes = [OFF_NOTE];
  out.emit(body, out.pretty, (b) => [
    `The collectors of plugin ${b.id} ${b.version} are allowed: ${b.collectors.join(', ')}`, b.warning, ...noteLines(b),
  ].join('\n'));
}

function disable(id, out) {
  const known = usableRecord().plugins.find((p) => p.id === id);
  if (!known) throw new PluginCommandError(`Plugin "${plugins.printable(id, 80)}" is not turned on.`);
  const record = updateRecord((list) => list.filter((p) => p.id !== id));
  out.emit({
    ok: true, verb: 'plugin', subcommand: 'disable', id, version: known.version, directory: known.directory, record,
  }, out.pretty, (b) => `Plugin ${b.id} ${b.version} is off. Its files in ${b.directory} were not changed.`);
}

function list(out) {
  const record = plugins.record();
  if (record.reason && record.state !== 'off') throw new PluginCommandError(record.reason);
  const body = { ok: true, verb: 'plugin', subcommand: 'list', record: record.path, plugins: plugins.status(), notes: record.state === 'off' ? [OFF_NOTE] : [] };
  out.emit(body, out.pretty, (b) => {
    const lines = noteLines(b);
    if (!b.plugins.length) lines.push('No plugin is turned on.');
    for (const p of b.plugins) {
      lines.push(`plugin: ${p.id} ${p.version} (not signed by exceptd)`, `  directory: ${p.directory}`, `  digest: ${p.digest}`);
      if (!p.loaded) {
        lines.push(`  not loaded: ${p.reason}`);
        continue;
      }
      lines.push(
        `  playbooks: ${listText(p.playbooks)}`, `  skills: ${listText(p.skills)}`,
        `  collectors: ${listText(p.collectors)}${p.collectors.length ? (p.collectors_allowed ? ' (allowed)' : ' (not allowed)') : ''}`,
        ...p.warnings.map((w) => `  warning: ${findingLine(w).trim()}`),
      );
    }
    return lines.join('\n');
  });
}

/**
 * Runs one `exceptd plugin` command. `args` is the parsed command line and
 * `out` holds emit, emitError and pretty of the CLI. Every failure exits 1.
 */
function run(args, out) {
  const [subcommand, target, ...extra] = args._;
  const usage = (message) => out.emitError(`plugin: ${message}`, { verb: 'plugin', usage: USAGE }, out.pretty);
  const withTarget = { check, enable, disable, 'allow-collectors': (id) => allowCollectors(id, args.digest, out) };
  if (subcommand !== 'list' && !Object.hasOwn(withTarget, subcommand ?? '')) {
    return usage(subcommand === undefined ? 'name a command: check, enable, allow-collectors, disable or list.' : `unknown command "${plugins.printable(subcommand, 80)}".`);
  }
  const accepted = new Set(['_', '_jsonMode', 'json', 'pretty', 'quiet', 'verbose', 'json-stdout-only', 'air-gap', ...(subcommand === 'allow-collectors' ? ['digest'] : [])]);
  const refused = Object.keys(args).find((k) => !accepted.has(k));
  if (refused) return usage(`--${plugins.printable(refused, 80)} does not apply to \`plugin ${subcommand}\`.`);
  if (subcommand === 'list' ? target !== undefined : (target === undefined || extra.length > 0)) {
    return usage(subcommand === 'list' ? '`plugin list` takes no argument.' : `\`plugin ${subcommand}\` takes one argument.`);
  }
  try {
    return subcommand === 'list' ? list(out) : withTarget[subcommand](target, out);
  } catch (e) {
    if (!(e instanceof PluginCommandError)) throw e;
    return out.emitError(`plugin ${subcommand}: ${e.message}`, { verb: 'plugin', subcommand }, out.pretty);
  }
}

module.exports = { run };
