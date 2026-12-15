'use strict';

/**
 * Loader for operator plugins: local directories of playbooks, skills and
 * collectors that the operator turned on with `exceptd plugin enable`.
 *
 * The record of plugins is <EXCEPTD_HOME or ~/.exceptd>/plugins.json. It holds
 * the directory and the SHA-256 of every file of each plugin. A plugin loads
 * only when its files are exactly the recorded ones.
 *
 * This module reads. It does not write the record (lib/plugin-cli.js does) and
 * it does not run a collector (lib/plugin-collector.js does). The hashes detect
 * a change; they do not show that the content of a plugin is safe.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { isPluginId, splitPluginId, RESERVED_PLUGIN_ID_RE } = require('./id-validation');

const PACKAGE_ROOT = path.resolve(__dirname, '..');
const MANIFEST_NAME = 'exceptd-plugin.json';
const RECORD_NAME = 'plugins.json';
const RECORD_SCHEMA_VERSION = 1;

const LIMITS = Object.freeze({
  PLUGINS: 32,
  FILES: 200,
  DIRECTORIES: 200,
  DEPTH: 6,
  FILE_BYTES: 1024 * 1024,
  TOTAL_BYTES: 8 * 1024 * 1024,
  RECORD_BYTES: 4 * 1024 * 1024,
  // Characters in the path of one file, from the plugin directory.
  PATH_CHARACTERS: 1000,
  JSON_DEPTH: 64,
  // Links in one path. Windows itself follows at most 63.
  LINKS: 63,
  // Characters in one condition or precondition of a playbook.
  CONDITION_CHARACTERS: 2000,
  // Findings of one kind of check listed for one plugin.
  FINDINGS: 200,
});

const FILE_NAME_RE = /^[A-Za-z0-9._-]*[A-Za-z0-9_-]$/;
const WINDOWS_DEVICE_RE = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;
const SHA256_RE = /^[0-9a-f]{64}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const VERSION_RE = /^(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})$/;
const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const CONTENT_DIRS = ['playbooks', 'skills', 'collectors'];

// Control, format, private-use, surrogate, separator and default-ignorable
// characters: text that a terminal or an editor hides, or acts on.
const UNSAFE_CHARACTER_RE = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;
const UNSAFE_RUN_RE = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]+/gu;

const codePointName = (ch) => `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;

/** Text with every unsafe character written as its code point, at most `max` characters long. */
function printable(value, max = 400) {
  const text = String(value).replace(UNSAFE_CHARACTER_RE, (ch) => `<${codePointName(ch)}>`);
  return text.length > max ? `${text.slice(0, max)}...` : text;
}

/** The index of the first unsafe character, or -1. Tab, newline, and CR before a newline are accepted. */
function unsafeCharacterIndex(text) {
  for (const m of text.matchAll(UNSAFE_CHARACTER_RE)) {
    if (m[0] === '\t' || m[0] === '\n' || (m[0] === '\r' && text[m.index + 1] === '\n')) continue;
    return m.index;
  }
  return -1;
}

/** Text with the characters that unsafeCharacterIndex() finds removed. */
function stripUnsafeCharacters(text) {
  return String(text).replace(UNSAFE_CHARACTER_RE, (ch, at, whole) => (
    ch === '\t' || ch === '\n' || (ch === '\r' && whole[at + 1] === '\n') ? ch : ''
  ));
}

/** A copy of `value` for text output: every string and key is one line, with a space for each run of unsafe characters. */
function singleLine(value) {
  if (typeof value === 'string') return value.replace(UNSAFE_RUN_RE, ' ');
  if (Array.isArray(value)) return value.map(singleLine);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [singleLine(k), singleLine(v)]));
}

const sha256 = (buffer) => crypto.createHash('sha256').update(buffer).digest('hex');

/** The digest of a plugin: its [{ path, sha256 }] list, sorted by path, hashed under a fixed first line. */
function digestOf(files) {
  const lines = files.map((f) => `${f.sha256}  ${f.path}\n`);
  return `sha256:${sha256(`exceptd-plugin-v1\n${lines.join('')}`)}`;
}

const byPath = (a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);

// ---------------------------------------------------------------------------
// Paths

/** A UNC, \\?\ or \\.\ path. Opening one can start a network connection. */
const isNetworkPath = (p) => process.platform === 'win32' && /^[\\/]{2}/.test(p);

// `\dir` on Windows is absolute to path.isAbsolute, but its drive is the drive
// of the working directory.
const isFullyAbsolute = (p) => path.isAbsolute(p) && !(process.platform === 'win32' && /^[\\/](?![\\/])/.test(p));

/** True when `child` is `parent` or is below it. */
function isInside(parent, child) {
  const rel = path.relative(parent, child);
  return rel === '' || (rel.split(path.sep)[0] !== '..' && !path.isAbsolute(rel));
}

/**
 * On Windows, why `p` cannot be opened without following a link to the network,
 * or null. Each component is read with lstat and readlink, which do not follow
 * it. null also means that `p` does not exist. Windows does not follow a
 * junction to a network path, so such a junction counts as missing.
 */
function linkProblem(p) {
  if (process.platform !== 'win32') return null;
  const followed = [];
  const queue = [path.resolve(p)];
  while (queue.length) {
    const full = queue.pop();
    if (isNetworkPath(full)) return `${printable(full)} is a network path or a device path.`;
    let at = path.parse(full).root;
    const rest = full.slice(at.length).split(path.sep).filter(Boolean);
    while (rest.length) {
      at = path.join(at, rest.shift());
      let target;
      try {
        const stat = fs.lstatSync(at, { throwIfNoEntry: false });
        if (!stat) break;
        if (!stat.isSymbolicLink()) continue;
        target = fs.readlinkSync(at);
      } catch (e) {
        return `${printable(at)} cannot be read (${e.code || 'unknown error'}).`;
      }
      if (isNetworkPath(target) || /^\\\?\?\\/.test(target)) return `${printable(at)} is a link to a network path or a device path: ${printable(target)}`;
      if (followed.length >= LIMITS.LINKS) return `${printable(p)} has more than ${LIMITS.LINKS} links.`;
      // Windows can resolve a relative target from the path through a junction
      // or from the place that the junction points to, so both are checked.
      const names = [at];
      for (const name of path.isAbsolute(target) ? [] : names) {
        for (const [link, place] of followed) {
          const other = path.join(link, path.relative(place, name));
          if (isInside(place, name) && !names.includes(other) && names.length < LIMITS.LINKS) names.push(other);
        }
      }
      followed.push([at, path.resolve(path.dirname(at), target)]);
      queue.push(...names.map((name) => path.join(path.resolve(path.dirname(name), target), ...rest)));
      break;
    }
  }
  return null;
}

/** The native real path, or null when it cannot be resolved. */
function realPath(p) {
  try { return fs.realpathSync.native(p); } catch { return null; }
}

const _scanDirs = new Set();

/** The working directory and every directory given to addScanDir(), each as given and with links resolved. */
function scanDirs() {
  let cwd = null;
  try { cwd = process.cwd(); } catch { /* the working directory was removed */ }
  const dirs = [cwd, ..._scanDirs].filter((dir) => dir !== null);
  return [...new Set(dirs.flatMap((dir) => [path.resolve(dir), realPath(dir) || path.resolve(dir)]))];
}

/**
 * The home directory that the operating system has for this account, or null.
 * HOME and USERPROFILE are not read: a build job can set them to its workspace,
 * and the scanned files are in the workspace.
 */
function accountHomeDir() {
  let home = null;
  try { home = os.userInfo().homedir; } catch { /* this user id has no account */ }
  return home ? (realPath(home) || path.resolve(home)) : null;
}

/**
 * The directories that exceptd may be scanning: each of scanDirs(), and every
 * Git work tree that contains one of them. A submodule or a nested checkout has
 * its own .git, and the files of the outer work tree are from the same source.
 * A directory that contains the home directory of the account does not count by
 * itself, because every file of the user is below it. A Git work tree always counts.
 */
function scanRoots() {
  const roots = new Set();
  const userHome = accountHomeDir();
  for (const start of scanDirs()) {
    if (!userHome || !isInside(start, userHome)) roots.add(start);
    for (let at = start; ; at = path.dirname(at)) {
      if (fs.lstatSync(path.join(at, '.git'), { throwIfNoEntry: false })) roots.add(at);
      if (path.dirname(at) === at) break;
    }
  }
  return [...roots];
}

/** The scan root that contains one of `paths`, or null. */
function enclosingScanRoot(paths) {
  const roots = scanRoots();
  return roots.find((root) => paths.some((p) => p && isInside(root, p))) || null;
}

// ---------------------------------------------------------------------------
// Operator record

function recordHome() {
  if (process.env.EXCEPTD_HOME) return process.env.EXCEPTD_HOME;
  let home = null;
  try { home = os.homedir(); } catch { /* HOME is not set and this user id has no account */ }
  return home ? path.join(home, '.exceptd') : null;
}

/**
 * Whether EXCEPTD_PLUGINS turns plugins off. The documented value is `off`. Any
 * other value also does, except an empty one and the usual words for "on", so
 * that a misspelled value or a YAML `false` does not leave plugins on.
 */
const pluginsOff = () => !['', 'on', '1', 'true', 'yes'].includes((process.env.EXCEPTD_PLUGINS || '').trim().toLowerCase());

/**
 * `p` as one argument of a shell command, or null when no quoting is safe. On
 * Windows the text must be literal in cmd, PowerShell and Git Bash, so a path
 * with a character that one of them expands inside double quotes gives null.
 */
function shellQuote(p, platform = process.platform) {
  if (/^[A-Za-z0-9_./:][A-Za-z0-9_./:-]*$/.test(p)) return p;
  if (platform !== 'win32') return `'${p.replaceAll("'", "'\\''")}'`;
  return /^[\p{L}\p{N} _.,:\\/()[\]+=@~&#'-]+$/u.test(p) && !p.endsWith('\\') ? `"${p}"` : null;
}

/** `<command> <path>` in backticks, or the command with a placeholder when the path cannot be quoted safely. */
function commandText(command, p, placeholder, platform = process.platform) {
  const quoted = shellQuote(p, platform);
  return quoted === null ? `\`${command} ${placeholder}\` with this path: ${p}` : `\`${command} ${quoted}\``;
}

/**
 * The directory beside `home` that also contains a scanned directory, or null.
 * A checkout without .git has no marker that shows how far up it reaches. The
 * home directory of the account, and a directory that contains it, do not count.
 */
function sharedParent(home) {
  const userHome = accountHomeDir();
  const record = realPath(path.join(home, RECORD_NAME));
  const homes = [path.resolve(home), realPath(home), record && path.dirname(record)].filter(Boolean);
  const parents = homes.flatMap((h) => [path.dirname(h), realPath(path.dirname(h))]).filter(Boolean);
  return parents.find((parent) => !(userHome && isInside(parent, userHome)) && scanDirs().some((dir) => isInside(parent, dir))) || null;
}

/** linkProblem() of the record as an error text, or null. */
function recordLinkProblem(recordPath) {
  const problem = linkProblem(recordPath);
  return problem && `The plugin record ${printable(recordPath)} is not opened. ${problem} Set EXCEPTD_HOME to a local directory.`;
}

/**
 * Why the record in `home` cannot be trusted where it is, or null. The record
 * and its directory may be missing. A repository that exceptd scans can write
 * any file inside itself, so a record inside a scanned directory is refused.
 */
function locationProblem(home) {
  if (!home) return 'The home directory of this user is not known, so there is no place for the plugin record. Set EXCEPTD_HOME to an absolute path.';
  if (!isFullyAbsolute(home)) {
    return `EXCEPTD_HOME is "${printable(home)}", which is a relative path, so the working directory would choose the plugin record. Set EXCEPTD_HOME to an absolute path.`;
  }
  if (isNetworkPath(home)) return `The plugin record cannot be on a network path: ${printable(home)}. Set EXCEPTD_HOME to a local directory.`;
  const recordPath = path.join(home, RECORD_NAME);
  const link = recordLinkProblem(recordPath);
  if (link) return link;
  if (isNetworkPath(realPath(recordPath) || realPath(home) || '')) return `The plugin record ${recordPath} resolves to a network path. Set EXCEPTD_HOME to a local directory.`;
  const root = enclosingScanRoot([path.resolve(home), realPath(home), realPath(recordPath)]);
  if (root) {
    return `The plugin record ${recordPath} is inside ${root}, which exceptd may be scanning, so plugins are not loaded here. ` +
      'A directory counts as scanned when it is the working directory, a --cwd value, or a Git work tree that contains one of them. ' +
      'If your home directory is itself a Git work tree, every directory in it counts. ' +
      'Run exceptd from a directory outside of it, or set EXCEPTD_HOME to an absolute path outside of it.';
  }
  const parent = sharedParent(home);
  if (parent) {
    return `The plugin record ${recordPath} is in ${parent}, which also contains the directory that exceptd may be scanning, so plugins are not loaded here. ` +
      `Set EXCEPTD_HOME to an absolute path outside of ${parent}.`;
  }
  return null;
}

/**
 * On POSIX, why the owner or the mode of one of `entries` ([path, Stats]) is
 * refused, as { problem, remedy }, or null. `remedy` has the command to run.
 */
function permissionRefusal(entries) {
  if (process.platform === 'win32') return null;
  const allowedOwners = [process.geteuid(), 0];
  for (const [p, stat, isParent] of entries) {
    const command = `chmod go-w ${shellQuote(p, 'posix')}`;
    if (!allowedOwners.includes(stat.uid)) {
      return { problem: `${p} belongs to user id ${stat.uid}, and the plugin record and the directories above it must belong to you or to root.`, remedy: ` Take ownership of it, then run: ${command}` };
    }
    // In a sticky directory such as /tmp, only its owner and the owner of an entry can replace the entry.
    if (isParent && (stat.mode & 0o1000) !== 0) continue;
    if ((stat.mode & 0o022) !== 0) {
      return { problem: `${p} can be written by other users, so the plugin record in it is not trusted.`, remedy: ` Run: ${command}` };
    }
  }
  return null;
}

/** The permissionRefusal() entries of directories given by their real path, with each directory above them. */
function directoryEntries(dirs) {
  const entries = dirs.map((d) => [d, fs.statSync(d)]);
  if (process.platform === 'win32') return entries;
  const seen = new Set(dirs);
  for (const dir of dirs) {
    for (let p = path.dirname(dir); !seen.has(p); p = path.dirname(p)) {
      seen.add(p);
      entries.push([p, fs.statSync(p), true]);
    }
  }
  return entries;
}

/** permissionRefusal() as one text, or null. */
function permissionProblem(entries) {
  const refusal = permissionRefusal(entries);
  return refusal && refusal.problem + refusal.remedy;
}

/** The own keys of `value` are exactly `keys`. */
function hasExactKeys(value, keys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(value, k));
}

const isTimestamp = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T[0-9:.]{8,12}Z$/.test(v);

const isRecordedPath = (p) => typeof p === 'string' && p.length <= LIMITS.PATH_CHARACTERS
  && p.split('/').length <= LIMITS.DEPTH + 1
  && p.split('/').every((part) => FILE_NAME_RE.test(part));

/** Why a parsed record is not valid, or null. */
function recordProblem(doc) {
  if (doc && typeof doc === 'object' && Number.isInteger(doc.schema_version) && doc.schema_version > RECORD_SCHEMA_VERSION) {
    return `it has schema_version ${doc.schema_version}, which a newer exceptd wrote. Update exceptd`;
  }
  if (!hasExactKeys(doc, ['schema_version', 'plugins']) || doc.schema_version !== RECORD_SCHEMA_VERSION || !Array.isArray(doc.plugins)) {
    return 'it must have the fields schema_version and plugins and no other field';
  }
  if (doc.plugins.length > LIMITS.PLUGINS) return `it has more than ${LIMITS.PLUGINS} plugins`;
  const ids = new Set();
  for (const [i, p] of doc.plugins.entries()) {
    const at = `plugins[${i}]`;
    if (!hasExactKeys(p, ['id', 'version', 'directory', 'digest', 'files', 'enabled_at', 'collectors_allowed'])) return `${at} has a missing or an unknown field`;
    if (!isPluginId(p.id)) return `${at}.id is not a plugin id`;
    if (ids.has(p.id)) return `plugin "${p.id}" is in it twice`;
    ids.add(p.id);
    if (typeof p.version !== 'string' || !VERSION_RE.test(p.version)) return `${at}.version is not a version`;
    if (typeof p.directory !== 'string' || !isFullyAbsolute(p.directory) || singleLine(p.directory) !== p.directory) return `${at}.directory is not an absolute path`;
    if (!isTimestamp(p.enabled_at)) return `${at}.enabled_at is not a time`;
    if (!Array.isArray(p.files) || p.files.length === 0 || p.files.length > LIMITS.FILES) return `${at}.files is not a list of files`;
    const seen = new Set();
    for (const f of p.files) {
      if (!hasExactKeys(f, ['path', 'sha256']) || !isRecordedPath(f.path) || typeof f.sha256 !== 'string' || !SHA256_RE.test(f.sha256)) return `${at}.files has an entry that is not a path and a SHA-256`;
      if (seen.has(f.path)) return `${at}.files has "${f.path}" twice`;
      seen.add(f.path);
    }
    if (typeof p.digest !== 'string' || digestOf([...p.files].sort(byPath)) !== p.digest) return `${at}.digest does not match ${at}.files`;
    const c = p.collectors_allowed;
    if (c !== null && !(hasExactKeys(c, ['digest', 'allowed_at']) && typeof c.digest === 'string' && DIGEST_RE.test(c.digest) && isTimestamp(c.allowed_at))) {
      return `${at}.collectors_allowed is not valid`;
    }
  }
  return null;
}

/**
 * Reads the record from disk: { state, path, plugins, reason, problem }. `state`
 * is none (there is no record file), unknown (the directory cannot be searched,
 * so there may be one), refused (its place, owner or mode is not trusted),
 * invalid (its content is not valid) or ok. `problem` is `reason` without the
 * command that turns a plugin on again.
 */
function readRecord() {
  const home = recordHome();
  const recordPath = home ? path.join(home, RECORD_NAME) : null;
  const result = (state, problem, remedy = '') => ({ state, path: recordPath, plugins: [], ...(problem ? { reason: problem + remedy, problem } : {}) });
  // A record is never written to a network path, so none is looked for there.
  if (!home || isNetworkPath(home)) return result('none');
  const link = recordLinkProblem(recordPath);
  if (link) return result('refused', link);
  try {
    if (!fs.statSync(recordPath, { throwIfNoEntry: false })) return result('none');
  } catch (e) {
    const state = e.code === 'EACCES' || e.code === 'EPERM' ? 'unknown' : 'refused';
    return result(state, `The plugin record ${recordPath} cannot be read (${e.code || 'unknown error'}).`);
  }
  let fd = null;
  try {
    const placed = locationProblem(home);
    if (placed) return result('refused', placed);
    const real = fs.realpathSync.native(recordPath);
    fd = fs.openSync(real, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) return result('refused', `The plugin record ${recordPath} is not a regular file.`);
    const dirs = [...new Set([realPath(home), path.dirname(real)])];
    const denied = permissionRefusal([[real, stat], ...directoryEntries(dirs)]);
    if (denied) return result('refused', denied.problem, denied.remedy);
    const repair = ` Repair or delete ${recordPath}, then turn on each plugin again with \`exceptd plugin enable <directory>\`.`;
    let doc;
    try {
      const buffer = readDescriptor(fd, LIMITS.RECORD_BYTES);
      if (buffer === null) return result('invalid', `The plugin record is larger than ${LIMITS.RECORD_BYTES} bytes.`, repair);
      doc = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buffer));
    } catch {
      return result('invalid', 'The plugin record is not valid JSON.', repair);
    }
    const problem = recordProblem(doc);
    if (problem) return result('invalid', `The plugin record is not valid: ${problem}.`, repair);
    return { state: 'ok', path: recordPath, realPath: real, plugins: doc.plugins };
  } catch (e) {
    return result('refused', `The plugin record ${recordPath} cannot be read (${e.code || 'unknown error'}).`);
  } finally {
    if (fd !== null) fs.closeSync(fd);
  }
}

/** The content of an open file, or null when it is longer than `limit` bytes. */
function readDescriptor(fd, limit) {
  const chunks = [];
  let total = 0;
  for (;;) {
    const chunk = Buffer.allocUnsafe(64 * 1024);
    const n = fs.readSync(fd, chunk, 0, chunk.length, null);
    if (n === 0) return Buffer.concat(chunks, total);
    total += n;
    if (total > limit) return null;
    chunks.push(chunk.subarray(0, n));
  }
}

// ---------------------------------------------------------------------------
// Reading a plugin directory

/** The findings of one plugin: { file, message } lists whose text is printable. */
function findingList() {
  const list = [];
  const seen = new Set();
  return {
    list,
    add(file, message) {
      const finding = { file: printable(file), message: printable(message, 1000) };
      const key = `${finding.file}\0${finding.message}`;
      if (seen.has(key) || list.length >= LIMITS.FINDINGS) return;
      seen.add(key);
      list.push(finding);
    },
  };
}

/**
 * Reads every file below `root` once and returns { files, directories, problems }:
 * `files` is [{ path, sha256, buffer }] sorted by path. The hash and every later
 * use come from the same buffer. Links, devices, .git, node_modules and names
 * outside [A-Za-z0-9._-] are problems and are not read.
 */
function readTree(root) {
  const problems = findingList();
  const files = [];
  const directories = [];
  const byLowerCase = new Map();
  let totalBytes = 0;
  let full = false;

  const visit = (rel, depth) => {
    const dir = path.join(root, rel);
    // A directory that was replaced by a link resolves somewhere else.
    if (realPath(dir) !== dir) {
      problems.add(rel, 'This directory resolves to a different place. Links are not accepted in a plugin.');
      return;
    }
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of entries) {
      if (full) return;
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      const lower = entry.name.toLowerCase();
      if (lower === '.git') {
        problems.add(relPath, 'A plugin directory cannot contain .git. Point at a subdirectory of the repository, or at an exported copy of it.');
        continue;
      }
      if (lower === 'node_modules') {
        problems.add(relPath, 'A plugin directory cannot contain node_modules. A collector can use Node.js built-in modules and its own files only.');
        continue;
      }
      if (!FILE_NAME_RE.test(entry.name) || WINDOWS_DEVICE_RE.test(entry.name)) {
        problems.add(relPath, 'This name is not accepted. Use letters, digits, dots, underscores and hyphens, do not end with a dot, and do not use a Windows device name.');
        continue;
      }
      const other = byLowerCase.get(relPath.toLowerCase());
      if (other) {
        problems.add(relPath, `This name differs from ${other} only in letter case.`);
        continue;
      }
      byLowerCase.set(relPath.toLowerCase(), relPath);
      const abs = path.join(dir, entry.name);
      const stat = fs.lstatSync(abs);
      if (entry.isSymbolicLink() || stat.isSymbolicLink()) {
        problems.add(relPath, 'This is a link. Links are not accepted in a plugin.');
        continue;
      }
      if (stat.isDirectory()) {
        directories.push(relPath);
        if (directories.length > LIMITS.DIRECTORIES) {
          problems.add('', `The plugin has more than ${LIMITS.DIRECTORIES} directories.`);
          full = true;
          return;
        }
        if (depth >= LIMITS.DEPTH) problems.add(relPath, `This directory is more than ${LIMITS.DEPTH} levels deep.`);
        else visit(relPath, depth + 1);
        continue;
      }
      if (!stat.isFile()) {
        problems.add(relPath, 'This is not a regular file.');
        continue;
      }
      if (relPath.length > LIMITS.PATH_CHARACTERS) {
        problems.add(relPath, `The path of this file is longer than ${LIMITS.PATH_CHARACTERS} characters.`);
        continue;
      }
      if (files.length >= LIMITS.FILES) {
        problems.add('', `The plugin has more than ${LIMITS.FILES} files.`);
        full = true;
        return;
      }
      const buffer = readRegularFile(abs, relPath, problems);
      if (buffer === null) continue;
      totalBytes += buffer.length;
      if (totalBytes > LIMITS.TOTAL_BYTES) {
        problems.add('', `The files of the plugin are larger than ${LIMITS.TOTAL_BYTES} bytes together.`);
        full = true;
        return;
      }
      files.push({ path: relPath, sha256: sha256(buffer), buffer });
    }
  };
  visit('', 0);
  files.sort(byPath);
  return { files, directories, problems: problems.list };
}

/** The bytes of one file, opened once without following a link, or null after adding a problem. */
function readRegularFile(abs, relPath, problems) {
  let fd;
  try {
    fd = fs.openSync(abs, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  } catch (e) {
    problems.add(relPath, `This file cannot be read (${e.code || 'unknown error'}).`);
    return null;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      problems.add(relPath, 'This is not a regular file.');
      return null;
    }
    const buffer = stat.size > LIMITS.FILE_BYTES ? null : readDescriptor(fd, LIMITS.FILE_BYTES);
    if (buffer === null) problems.add(relPath, `This file is larger than ${LIMITS.FILE_BYTES} bytes.`);
    return buffer;
  } finally {
    fs.closeSync(fd);
  }
}

// ---------------------------------------------------------------------------
// Validation

/** The text of a file, or null after adding an error. */
function decodeText(file, errors) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(file.buffer);
  } catch {
    errors.add(file.path, 'This file is not valid UTF-8.');
    return null;
  }
  const at = unsafeCharacterIndex(text);
  if (at === -1) return text;
  const before = text.slice(0, at).split('\n');
  errors.add(file.path, `${codePointName(text.slice(at))} at line ${before.length}, column ${before[before.length - 1].length + 1} is a control character or an invisible character. Remove it.`);
  return null;
}

/**
 * Parses a JSON file whose strings, keys and depth are accepted, or returns
 * undefined after adding an error. A \u escape can hide a character from the
 * check of the raw text, so decoded strings are checked too.
 */
function parseJson(file, errors) {
  const text = decodeText(file, errors);
  if (text === null) return undefined;
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    errors.add(file.path, `This file is not valid JSON: ${e.message}`);
    return undefined;
  }
  const stack = [{ value: doc, at: '', depth: 1 }];
  while (stack.length) {
    const { value, at, depth } = stack.pop();
    if (typeof value === 'string') {
      const i = unsafeCharacterIndex(value);
      if (i !== -1) {
        errors.add(file.path, `${codePointName(value.slice(i))} at character ${i + 1} of ${at || '/'} is a control character or an invisible character. Remove it.`);
        return undefined;
      }
      continue;
    }
    if (value === null || typeof value !== 'object') continue;
    if (depth > LIMITS.JSON_DEPTH) {
      errors.add(file.path, `The JSON is nested more than ${LIMITS.JSON_DEPTH} levels deep.`);
      return undefined;
    }
    for (const key of Object.keys(value)) {
      if (!Array.isArray(value)) {
        const i = unsafeCharacterIndex(key);
        if (i !== -1) {
          errors.add(file.path, `${codePointName(key.slice(i))} in a key of ${at || '/'} is a control character or an invisible character. Remove it.`);
          return undefined;
        }
        if (RESERVED_KEYS.has(key)) {
          errors.add(file.path, `The key "${key}" in ${at || '/'} is not accepted.`);
          return undefined;
        }
      }
      stack.push({ value: value[key], at: `${at}/${key}`, depth: depth + 1 });
    }
  }
  return doc;
}

const readJsonFile = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));

/** The manifest of the plugin, or null after adding an error. */
function checkManifest(tree, errors) {
  const file = tree.files.find((f) => f.path === MANIFEST_NAME);
  if (!file) {
    errors.add(MANIFEST_NAME, `This file is missing. A plugin directory needs ${MANIFEST_NAME}.`);
    return null;
  }
  const manifest = parseJson(file, errors);
  if (manifest === undefined) return null;
  const { validate } = require('./validate-playbooks');
  const findings = validate(manifest, readJsonFile(path.join(__dirname, 'schemas', 'plugin.schema.json')), 'manifest');
  for (const f of findings) errors.add(file.path, f.message);
  if (findings.length) return null;
  // The schema bounds count UTF-16 code units, so both are checked again in characters.
  const characters = [...manifest.description].length;
  if (characters < 10) errors.add(file.path, 'manifest.description: string shorter than minLength 10');
  if (characters > 300) errors.add(file.path, 'manifest.description: string longer than maxLength 300');
  if (/[\t\r\n]/.test(manifest.description)) errors.add(file.path, 'manifest.description: must be one line without tabs');
  if (RESERVED_PLUGIN_ID_RE.test(manifest.id)) errors.add(file.path, `manifest.id: "${manifest.id}" is reserved`);
  return manifest;
}

/** Sorts the files of the plugin into its parts and reports every file in the wrong place. */
function checkLayout(tree, pluginId, errors) {
  const layout = { playbooks: new Map(), skills: new Map(), collectors: new Map() };
  const counts = 'Every file in the plugin directory counts, including files that an editor or the operating system adds.';
  const ownId = (id) => { const s = splitPluginId(id); return s !== null && s.plugin === pluginId; };
  for (const entry of [...tree.directories, ...tree.files.map((f) => f.path)]) {
    if (!entry.includes('/') && !CONTENT_DIRS.includes(entry) && CONTENT_DIRS.includes(entry.toLowerCase())) {
      errors.add(entry, `Write this name in lower case: ${entry.toLowerCase()}.`);
    }
  }
  for (const f of tree.files) {
    if (CONTENT_DIRS.includes(f.path)) errors.add(f.path, 'This must be a directory.');
    const [top, name, ...rest] = f.path.split('/');
    if (name === undefined) continue;
    if (top === 'playbooks') {
      const id = name.replace(/\.json$/, '');
      if (rest.length || !name.endsWith('.json') || !ownId(id)) errors.add(f.path, `playbooks/ can contain only files named ${pluginId}--<name>.json. ${counts}`);
      else layout.playbooks.set(id, f);
    } else if (top === 'skills') {
      if (!rest.length) errors.add(f.path, `skills/ can contain only directories named ${pluginId}--<name>. ${counts}`);
      else if (rest.length === 1 && rest[0] === 'skill.md' && ownId(name)) layout.skills.set(name, f);
    } else if (top === 'collectors') {
      const id = name.replace(/\.js$/, '');
      if (name === 'lib' && rest.length) continue;
      if (rest.length || !name.endsWith('.js') || !ownId(id)) errors.add(f.path, `collectors/ can contain only files named ${pluginId}--<name>.js and the directory lib. ${counts}`);
      else layout.collectors.set(id, f);
    }
  }
  for (const dir of tree.directories) {
    const [top, name, ...rest] = dir.split('/');
    if (name === undefined || rest.length) continue;
    if (top === 'playbooks') errors.add(dir, 'playbooks/ cannot contain a directory.');
    if (top === 'skills' && !ownId(name)) errors.add(dir, `skills/ can contain only directories named ${pluginId}--<name>.`);
    else if (top === 'skills' && !layout.skills.has(name)) errors.add(dir, 'This skill has no skill.md.');
    if (top === 'collectors' && name !== 'lib') errors.add(dir, 'collectors/ can contain only one directory, lib.');
  }
  if (layout.playbooks.size === 0 && layout.skills.size === 0) errors.add('', 'The plugin has no playbook and no skill.');
  for (const [id, f] of layout.collectors) {
    if (!layout.playbooks.has(id)) errors.add(f.path, `A collector needs a playbook with the same id, playbooks/${id}.json.`);
  }
  return layout;
}

/**
 * Calls `fn(string, path, evaluated)` for every string below a key that holds a
 * condition. `evaluated` is false below _meta.preconditions: its checks and
 * descriptions do not reach the condition evaluator of the runner.
 */
function eachCondition(playbook, fn) {
  const stack = [{ value: playbook, at: '', inCondition: false, evaluated: true }];
  while (stack.length) {
    const { value, at, inCondition, evaluated } = stack.pop();
    if (typeof value === 'string') {
      if (inCondition) fn(value, at, evaluated);
    } else if (value !== null && typeof value === 'object') {
      for (const key of Object.keys(value)) {
        stack.push({
          value: value[key], at: `${at}/${key}`,
          inCondition: inCondition || (!Array.isArray(value) && ['condition', 'trigger_condition', 'preconditions'].includes(key)),
          evaluated: evaluated && !(at === '/_meta' && key === 'preconditions'),
        });
      }
    }
  }
}

/**
 * True when a condition has the `matches` operator, which builds a regular
 * expression from its operand, or when its quotes do not show whether it has.
 *
 * evalCondition() splits a condition only outside of quoted values, and takes
 * `matches` as the operator only outside of them, with a slash or a quote after
 * it. This scan reads quotes and backslashes the way evalCondition() does.
 */
function hasMatchesOperator(condition) {
  if (!/\bmatches\b/.test(condition)) return false;
  let unquoted = '';
  let quote = null;
  for (let i = 0; i < condition.length; i++) {
    const ch = condition[i];
    if (quote !== null) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      // An apostrophe in a word is not the start of a value.
      if (/\w$/.test(unquoted)) return true;
      quote = ch;
    }
    unquoted += ch;
  }
  return quote !== null || /(?<![\w.-])matches\s+['"/]/.test(unquoted);
}

/** Checks one parsed playbook. An id that a catalog does not have is a warning; every other finding is an error. */
function checkPlaybook(id, file, playbook, ctx, errors, warnings) {
  const { validate, checkCrossRefs, conditionParses } = ctx.validator;
  // checkCrossRefs evaluates conditions, so the length limit and the operator
  // that builds a regular expression come first.
  let refused = false;
  const refuse = (message) => { refused = true; errors.add(file.path, message); };
  eachCondition(playbook, (text, at, evaluated) => {
    if (text.length > LIMITS.CONDITION_CHARACTERS) {
      refuse(`${at}: this text has ${text.length} characters. A condition or a precondition of a plugin can have at most ${LIMITS.CONDITION_CHARACTERS}.`);
    } else if (evaluated && hasMatchesOperator(text)) {
      refuse(`${at}: the "matches" operator is not accepted in a condition of a plugin. To use the word in a value, put the whole value in quotes.`);
    }
  });
  if (refused) return;
  const seen = new Set();
  const report = (candidate, prefix) => {
    const findings = validate(candidate, ctx.schema, 'playbook', 'playbook');
    const shapeOk = findings.length === 0;
    try {
      findings.push(...checkCrossRefs(candidate, ctx.refs, ctx.playbookIds));
      for (const [i, ref] of (candidate._meta.fed_by || []).entries()) {
        if (!ctx.playbookIds.has(ref)) findings.push({ message: `_meta.fed_by[${i}]: unresolved playbook_id "${ref}"` });
      }
      for (const [i, ec] of (candidate.phases.analyze.escalation_criteria || []).entries()) {
        if (ec.target_playbook != null && !ctx.playbookIds.has(ec.target_playbook)) {
          findings.push({ message: `phases.analyze.escalation_criteria[${i}].target_playbook: unresolved playbook_id "${ec.target_playbook}"` });
        }
      }
    } catch (e) {
      if (shapeOk) findings.push({ message: `The references of this playbook cannot be checked: ${e.message}` });
    }
    for (const f of findings) {
      if (seen.has(f.message)) continue;
      seen.add(f.message);
      (f.kind === 'catalog_ref' ? warnings : errors).add(file.path, prefix + f.message);
    }
  };
  report(playbook, '');
  const own = (v, k) => (v !== null && typeof v === 'object' && Object.hasOwn(v, k) ? v[k] : undefined);
  if (own(own(playbook, '_meta'), 'id') !== id) errors.add(file.path, `_meta.id must be "${id}", the name of the file.`);

  // The runner merges phase_overrides into the phases at run time, and the
  // schema types an override only as an object.
  const directives = own(playbook, 'directives');
  for (const d of Array.isArray(directives) ? directives : []) {
    const overrides = own(d, 'phase_overrides');
    if (overrides === null || typeof overrides !== 'object') continue;
    const phases = { ...own(playbook, 'phases') };
    for (const [phase, override] of Object.entries(overrides)) {
      phases[phase] = Object.hasOwn(phases, phase) ? ctx.deepMerge(phases[phase], override) : override;
    }
    // The merged phases are those of this directive only, so no other directive is checked against them.
    const { phase_overrides: _merged, ...directive } = d;
    report({ ...playbook, phases, directives: [directive] }, `directive ${d.id} with its phase_overrides: `);
  }

  eachCondition(playbook, (text, at) => {
    if (at.endsWith('/trigger_condition') && !conditionParses(text)) warnings.add(file.path, `${at}: exceptd cannot evaluate this condition, so it is never true: "${text.slice(0, 200)}"`);
  });
  const preconditions = own(own(playbook, '_meta'), 'preconditions');
  for (const [i, pc] of (Array.isArray(preconditions) ? preconditions : []).entries()) {
    const check = own(pc, 'check');
    if (typeof check !== 'string') continue;
    // A longer name, such as agent_has_command_exec, is an ordinary signal.
    const used = check.match(/agent_has_command(?![\w-])/gi) || [];
    const valid = check.match(/agent_has_command(?:\(['"][a-z0-9._+-]+['"]\)|(?![\w(-]))/g) || [];
    if (used.length !== valid.length) {
      const name = typeof own(pc, 'id') === 'string' ? `"${pc.id}"` : `[${i}]`;
      errors.add(file.path, `_meta.preconditions ${name}: agent_has_command must name one command, with the characters a-z, 0-9, dot, underscore, plus and hyphen. The check is: ${check.slice(0, 200)}`);
    }
  }
}

// Validation results by digest and directory list. The contexts they need hold
// the whole CVE catalog, so the results are kept and the contexts are not.
const _validated = new Map();

/**
 * Validates the files of a plugin: { manifest, errors, warnings, content }.
 * `content` holds the decoded text that the loader serves.
 */
function validateTree(tree) {
  const digest = digestOf(tree.files);
  const key = [digest, ...[...tree.directories].sort()].join('\n');
  const cached = _validated.get(key);
  if (cached) return cached;

  const errors = findingList();
  const warnings = findingList();
  const content = { playbooks: new Map(), skills: new Map(), collectors: new Map(), sources: new Map() };
  const manifest = checkManifest(tree, errors);
  if (manifest && isPluginId(manifest.id)) {
    const layout = checkLayout(tree, manifest.id, errors);
    if (layout.playbooks.size) {
      const runner = require('./playbook-runner');
      const validator = require('./validate-playbooks');
      const refs = validator.loadContext();
      for (const id of layout.skills.keys()) refs.skillKeys.add(id);
      const ctx = {
        validator, refs, deepMerge: runner._deepMerge, schema: readJsonFile(validator.SCHEMA_PATH),
        playbookIds: new Set([...runner.listPlaybooks(), ...layout.playbooks.keys()]),
      };
      const mutexes = new Map();
      for (const [id, file] of layout.playbooks) {
        const playbook = parseJson(file, errors);
        if (playbook === undefined) continue;
        checkPlaybook(id, file, playbook, ctx, errors, warnings);
        content.playbooks.set(id, file.buffer.toString('utf8'));
        const mutex = playbook?._meta?.mutex;
        mutexes.set(id, new Set(Array.isArray(mutex) ? mutex : []));
      }
      for (const [id, others] of mutexes) {
        for (const other of others) {
          const file = layout.playbooks.get(id).path;
          if (mutexes.has(other)) {
            if (!mutexes.get(other).has(id)) errors.add(file, `_meta.mutex lists "${other}", so "${other}" must list "${id}". Without that, the order in which the two start decides whether they run at the same time.`);
          } else if (ctx.playbookIds.has(other)) {
            warnings.add(file, `_meta.mutex lists the built-in playbook "${other}", which does not list this one. This playbook does not start while "${other}" runs, but "${other}" can start while this playbook runs.`);
          }
        }
      }
    }
    if (layout.skills.size) {
      const linter = require('./lint-skills');
      const ctx = linter.loadContext();
      for (const [id, file] of layout.skills) {
        const text = decodeText(file, errors);
        if (text === null) continue;
        const raw = linter.extractFrontmatterBlock(text).frontmatter;
        const reserved = raw && raw.match(/^\s*(__proto__|constructor|prototype)\s*:/m);
        if (reserved) {
          errors.add(file.path, `The front matter key "${reserved[1]}" is not accepted.`);
          continue;
        }
        const { frontmatter, findings } = linter.lintSkillText(id, text, ctx);
        for (const f of findings) (f.kind === 'frontmatter' ? errors : warnings).add(file.path, f.message);
        for (const key of ['name', 'version']) {
          if (frontmatter && Object.hasOwn(frontmatter, key) && typeof frontmatter[key] !== 'string') {
            errors.add(file.path, `The front matter field "${key}" must be text.`);
          }
        }
        content.skills.set(id, { text, frontmatter });
      }
    }
    for (const file of tree.files) {
      if (!/^collectors\/.*\.(?:js|json)$/.test(file.path)) continue;
      const accepted = file.path.endsWith('.json') ? parseJson(file, errors) !== undefined : decodeText(file, errors) !== null;
      if (accepted) content.sources.set(file.path, file.buffer.toString('utf8'));
    }
    for (const [id, file] of layout.collectors) content.collectors.set(id, file.path);
  }
  const result = { digest, manifest, errors: errors.list, warnings: warnings.list, content };
  if (_validated.size >= LIMITS.PLUGINS * 2) _validated.clear();
  _validated.set(key, result);
  return result;
}

/** Why a plugin directory cannot be used, whatever it contains, or null. `dir` is a native real path. */
function directoryProblem(dir) {
  const packageRoot = realPath(PACKAGE_ROOT) || PACKAGE_ROOT;
  if (isInside(packageRoot, dir) || isInside(dir, packageRoot)) return `${dir} is inside the exceptd package or contains it. Copy the plugin to another directory.`;
  const home = recordHome();
  const recordPlaces = home && isFullyAbsolute(home) && !isNetworkPath(home) && !linkProblem(path.join(home, RECORD_NAME)) ? [path.resolve(home), realPath(home), realPath(path.join(home, RECORD_NAME))] : [];
  if (recordPlaces.some((p) => p && isInside(dir, p))) return `${dir} contains the plugin record. Move the plugin to its own directory.`;
  return null;
}

/**
 * Reads and validates a plugin directory that need not be turned on. Returns
 * { ok, directory, id, version, description, digest, files, playbooks, skills,
 * collectors, errors, warnings, in_scan_root }. Runs no code of the plugin.
 */
function inspect(dir) {
  const refuse = (message) => ({ ok: false, directory: null, id: null, version: null, description: null, digest: null, files: [], playbooks: [], skills: [], collectors: [], errors: [{ file: '', message }], warnings: [], in_scan_root: null });
  if (typeof dir !== 'string' || dir === '') return refuse('Name the plugin directory.');
  if (isNetworkPath(dir)) return refuse('A network path or a device path is not accepted. Copy the plugin to a local directory.');
  if (/^[a-z][a-z0-9+.-]+:(?:\/\/|[^\\/])/i.test(dir) || /^git@/i.test(dir)) return refuse(`"${printable(dir)}" is not a directory on this computer; only a local directory is accepted.`);
  const link = linkProblem(dir);
  if (link) return refuse(`The directory is not opened. ${link} Copy the plugin to a local directory.`);
  const real = realPath(dir);
  if (real === null) {
    const tilde = /^~[\\/]/.test(dir) ? ' This shell did not replace ~ with your home directory, so give the full path.' : '';
    return refuse(`There is no directory "${printable(dir)}"; only a local directory is accepted.${tilde}`);
  }
  if (isNetworkPath(real)) return refuse('This directory is on a network path. Copy the plugin to a local directory.');
  if (singleLine(real) !== real) return refuse('The path of this directory contains a control character or an invisible character.');
  const place = directoryProblem(real);
  if (place) return refuse(place);
  let tree;
  try {
    if (!fs.statSync(real).isDirectory()) return refuse(`"${printable(dir)}" is a file; only a local directory is accepted.`);
    tree = readTree(real);
  } catch (e) {
    return refuse(`The directory cannot be read (${e.code || e.message}).`);
  }
  const { digest, manifest, content, errors, warnings } = validateTree(tree);
  const all = [...tree.problems, ...errors];
  if (manifest) {
    const taken = [...require('./playbook-runner').listPlaybooks(), ...builtInSkillNames()];
    if (taken.includes(manifest.id)) all.push({ file: MANIFEST_NAME, message: `manifest.id: "${manifest.id}" is the id of a built-in playbook or skill` });
  }
  return {
    ok: all.length === 0,
    directory: real,
    id: manifest ? manifest.id : null,
    version: manifest ? manifest.version : null,
    description: manifest ? manifest.description : null,
    digest: tree.problems.length ? null : digest,
    files: tree.files.map(({ path: p, sha256: h }) => ({ path: p, sha256: h })),
    playbooks: [...content.playbooks.keys()],
    skills: [...content.skills.keys()],
    collectors: [...content.collectors.keys()],
    errors: all,
    warnings,
    in_scan_root: enclosingScanRoot([real]),
  };
}

function builtInSkillNames() {
  try { return readJsonFile(path.join(PACKAGE_ROOT, 'manifest.json')).skills.map((s) => s.name); } catch { return []; }
}

// ---------------------------------------------------------------------------
// Loading

/** The first items of a list as one text, with the number of the others. */
function firstOf(list, separator, max = 10) {
  const rest = list.length - max;
  return list.slice(0, max).join(separator) + (rest > 0 ? `${separator}and ${rest} more` : '');
}

const findingText = (f) => (f.file ? `${f.file}: ${f.message}` : f.message);

/**
 * Loads one entry of the record: { ok: true, ... } or
 * { ok: false, reason, problem, added, missing, changed }. `reason` is for the
 * user and names paths, files and commands. `problem` is for an assistant: it
 * holds only text from this file and numbers, because a file name or a finding
 * can carry instructions that the author of the plugin wrote.
 */
function loadEntry(entry) {
  const opening = `Plugin "${entry.id}" did not load`;
  const refuse = (cause, detail, remedy = '', diff = {}) => ({
    ok: false, reason: `${opening}${detail}${remedy}`, problem: `${opening}: ${cause}.`, added: [], missing: [], changed: [], ...diff,
  });
  const enable = commandText('exceptd plugin enable', entry.directory, '<directory>');
  const again = ` Review the files, then run ${enable}`;
  try {
    const network = 'its directory is a network path or a device path';
    if (isNetworkPath(entry.directory)) return refuse(network, `: ${network}.`);
    const link = linkProblem(entry.directory);
    if (link) return refuse('its directory is not opened because of a link in its path', `: its directory is not opened. ${link}`);
    const real = realPath(entry.directory);
    if (real === null) return refuse('its directory does not exist or cannot be read', `: the directory ${entry.directory} does not exist or cannot be read.`, ` To remove the plugin, run \`exceptd plugin disable ${entry.id}\`.`);
    if (isNetworkPath(real) || real !== entry.directory) return refuse('its path resolves to a different directory', `: ${entry.directory} resolves to a different directory, ${printable(real)}.`, again);
    const place = directoryProblem(real);
    if (place) return refuse('its directory is not in a place that a plugin can load from', `: ${place}`);
    const root = enclosingScanRoot([real]);
    if (root) return refuse('its directory is inside a directory that exceptd may be scanning', `: its directory ${real} is inside ${root}, which exceptd may be scanning. A scanned directory cannot supply a plugin. Move the plugin, or run exceptd from another directory.`);

    const tree = readTree(real);
    if (tree.problems.length) {
      return refuse(`its directory has files that are not accepted (problems: ${tree.problems.length})`, `: ${firstOf(tree.problems.map(findingText), ' ')}`, again);
    }
    const recorded = new Map(entry.files.map((f) => [f.path, f.sha256]));
    const present = new Map(tree.files.map((f) => [f.path, f.sha256]));
    const diff = {
      added: [...present.keys()].filter((p) => !recorded.has(p)),
      missing: [...recorded.keys()].filter((p) => !present.has(p)),
      changed: [...present.keys()].filter((p) => recorded.has(p) && recorded.get(p) !== present.get(p)),
    };
    const parts = Object.entries({ Added: diff.added, Missing: diff.missing, Changed: diff.changed })
      .filter(([, list]) => list.length).map(([label, list]) => `${label}: ${firstOf(list, ', ')}.`);
    if (parts.length) {
      return refuse(
        `its files are not the ones that were turned on (added: ${diff.added.length}, missing: ${diff.missing.length}, changed: ${diff.changed.length})`,
        ` because its files are not the ones that were turned on. ${parts.join(' ')} Every file in the directory counts. A program that converts line endings, for example Git, also changes files.`, again, diff,
      );
    }
    const { digest, manifest, content, errors, warnings } = validateTree(tree);
    if (errors.length) return refuse(`its files are not valid (errors: ${errors.length})`, `: ${firstOf(errors.map(findingText), ' ')}`, ` Correct the files, then run ${enable}`);
    const mismatch = `the plugin record does not match ${MANIFEST_NAME}`;
    if (manifest.id !== entry.id || manifest.version !== entry.version || digest !== entry.digest) return refuse(mismatch, `: ${mismatch}.`, again);
    return {
      ok: true,
      id: entry.id,
      version: entry.version,
      digest,
      directory: entry.directory,
      warnings,
      content,
      collectors_allowed: entry.collectors_allowed !== null && entry.collectors_allowed.digest === digest,
    };
  } catch (e) {
    return refuse('its files cannot be read', `: ${printable((e && e.message) || e)}`);
  }
}

let _record = null;
const _loaded = new Map();

/** Forgets the record and every loaded plugin, so the next call reads them from disk. */
function reset() {
  _record = null;
  _loaded.clear();
}

/**
 * Calls fn() with `dir` counted as a scanned directory, then restores the
 * directories that were counted before. Forgets the loaded plugins before and after.
 */
function withScanDir(dir, fn) {
  const resolved = path.resolve(dir);
  const added = !_scanDirs.has(resolved);
  _scanDirs.add(resolved);
  reset();
  try {
    return fn();
  } finally {
    if (added) _scanDirs.delete(resolved);
    reset();
  }
}

/** Adds a directory that this process scans besides the working directory. */
function addScanDir(dir) {
  _scanDirs.add(path.resolve(dir));
  reset();
}

/** The record as this process uses it. `state` is off when pluginsOff(), otherwise see readRecord(). */
function record() {
  if (pluginsOff()) {
    const reason = 'The environment variable EXCEPTD_PLUGINS turns off all plugins.';
    return { state: 'off', plugins: [], path: null, reason, problem: reason };
  }
  if (_record === null) _record = readRecord();
  return _record;
}

/** Loads a plugin by its id. The result is kept until reset(). */
function load(pluginId) {
  const missing = (reason, problem = reason) => ({ ok: false, reason, problem, added: [], missing: [], changed: [] });
  const { reason, problem, plugins } = record();
  if (reason) {
    const opening = `Plugin "${printable(pluginId)}" is not loaded.`;
    return missing(`${opening} ${reason}`, `${opening} ${problem}`);
  }
  const entry = plugins.find((p) => p.id === pluginId);
  if (!entry) return missing(`Plugin "${printable(pluginId)}" is not turned on.`);
  if (!_loaded.has(pluginId)) _loaded.set(pluginId, loadEntry(entry));
  return _loaded.get(pluginId);
}

const itemError = (code, reason, problem = reason) => Object.assign(new Error(reason), { code, problem });

/**
 * The loaded plugin that an item id belongs to. Throws EXCEPTD_PLUGIN_NOT_LOADED
 * with the reason, or EXCEPTD_PLUGIN_ITEM_NOT_FOUND when the plugin loads and
 * does not have the item. `problem` of the error is the text for an assistant, see loadEntry().
 */
function owner(id, part) {
  const split = splitPluginId(id);
  if (split === null) throw itemError('EXCEPTD_PLUGIN_ITEM_NOT_FOUND', `"${printable(id)}" is not the id of a plugin item.`);
  const plugin = load(split.plugin);
  if (!plugin.ok) throw itemError('EXCEPTD_PLUGIN_NOT_LOADED', plugin.reason, plugin.problem);
  if (!plugin.content[part].has(id)) throw itemError('EXCEPTD_PLUGIN_ITEM_NOT_FOUND', `Plugin "${split.plugin}" has no ${part.replace(/s$/, '')} "${id}".`);
  return plugin;
}

/** The error type that results report for an error of owner(), or null for any other error. */
function itemErrorType(err) {
  return { EXCEPTD_PLUGIN_NOT_LOADED: 'plugin_not_loaded', EXCEPTD_PLUGIN_ITEM_NOT_FOUND: 'plugin_item_not_found' }[err && err.code] || null;
}

const identityOf = (plugin) => ({ id: plugin.id, version: plugin.version, digest: plugin.digest, signed_by_exceptd: false });

/** { id, version, digest, signed_by_exceptd: false } for an item id whose plugin loads, else null. */
function identity(id) {
  const split = splitPluginId(id);
  if (split === null) return null;
  const plugin = load(split.plugin);
  return plugin.ok ? identityOf(plugin) : null;
}

/**
 * The `plugin` field of a stored attestation as a result may report it, or null
 * for a built-in playbook. A repository can supply an attestation file, so a
 * version or a digest that is not well-formed, or belongs to another plugin, is null.
 */
function recordedIdentity(playbookId, stored) {
  const split = splitPluginId(playbookId);
  if (split === null) return null;
  const from = stored !== null && typeof stored === 'object' && stored.id === split.plugin ? stored : {};
  return {
    id: split.plugin,
    version: typeof from.version === 'string' && VERSION_RE.test(from.version) ? from.version : null,
    digest: typeof from.digest === 'string' && DIGEST_RE.test(from.digest) ? from.digest : null,
    signed_by_exceptd: false,
  };
}

/** A freshly parsed copy of a plugin playbook. */
function playbook(id) {
  return JSON.parse(owner(id, 'playbooks').content.playbooks.get(id));
}

/** A plugin skill: { name, version, description, last_threat_review, text, plugin }. */
function skill(id) {
  const plugin = owner(id, 'skills');
  const { text, frontmatter } = plugin.content.skills.get(id);
  return {
    name: id, version: frontmatter.version, description: frontmatter.description,
    last_threat_review: frontmatter.last_threat_review, text, plugin: identityOf(plugin),
  };
}

/**
 * The verified source text of a collector and of every file it can load:
 * { entry, sources: [{ path, text }], allowed, plugin }. Does not run any of it.
 */
function collectorFiles(id) {
  const plugin = owner(id, 'collectors');
  return {
    entry: plugin.content.collectors.get(id),
    sources: [...plugin.content.sources].map(([p, text]) => ({ path: p, text })),
    allowed: plugin.collectors_allowed,
    plugin: identityOf(plugin),
  };
}

/** The ids of one part of every loaded plugin, and { id, reason } of each plugin that did not load. */
function listPart(part, reasonField = 'reason') {
  const rec = record();
  if (rec.state === 'refused' || rec.state === 'invalid') return { ids: [], errors: [{ id: null, reason: rec[reasonField] }] };
  const ids = [];
  const errors = [];
  for (const { id } of rec.plugins) {
    const plugin = load(id);
    if (plugin.ok) ids.push(...plugin.content[part].keys());
    else errors.push({ id, reason: plugin[reasonField] });
  }
  return { ids, errors };
}

// `reasonField` is 'problem' for the text that an assistant can read, see loadEntry().
const listPlaybooks = (reasonField) => listPart('playbooks', reasonField);
const listSkills = (reasonField) => listPart('skills', reasonField);

/** The playbook ids in the record, without opening any plugin. */
function recordedPlaybookIds() {
  return record().plugins.flatMap((p) => p.files)
    .map((f) => f.path.match(/^playbooks\/([a-z0-9-]+)\.json$/))
    .filter((m) => m && splitPluginId(m[1]) !== null)
    .map((m) => m[1]);
}

/** One row for each plugin in the record, with the reason when it does not load. */
function status() {
  return record().plugins.map((entry) => {
    const plugin = load(entry.id);
    const part = (name) => (plugin.ok ? [...plugin.content[name].keys()] : []);
    return {
      id: entry.id, version: entry.version, directory: entry.directory, digest: entry.digest,
      loaded: plugin.ok,
      ...(plugin.ok ? {} : { reason: plugin.reason }),
      playbooks: part('playbooks'), skills: part('skills'), collectors: part('collectors'),
      collectors_allowed: plugin.ok && plugin.collectors_allowed,
      signed_by_exceptd: false,
      warnings: plugin.ok ? plugin.warnings : [],
    };
  });
}

module.exports = {
  LIMITS,
  RECORD_NAME,
  RECORD_SCHEMA_VERSION,
  record,
  recordProblem,
  readRecord,
  recordHome,
  locationProblem,
  permissionProblem,
  directoryEntries,
  pluginsOff,
  inspect,
  load,
  loadEntry,
  listPlaybooks,
  playbook,
  listSkills,
  skill,
  collectorFiles,
  identity,
  recordedIdentity,
  itemErrorType,
  recordedPlaybookIds,
  status,
  addScanDir,
  withScanDir,
  reset,
  isInside,
  printable,
  singleLine,
  commandText,
  stripUnsafeCharacters,
  unsafeCharacterIndex,
  hasMatchesOperator,
};
