'use strict';

/**
 * Runs the collector of a plugin for `exceptd collect`, in a separate process
 * (lib/plugin-collector-host.js), and checks what it returns.
 *
 * A collector is a program with the permissions of the user. The recorded
 * hashes show that its files are the ones the operator allowed, and the separate
 * process keeps its output apart from the output of exceptd. Neither one limits
 * what the collector can do.
 */

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const plugins = require('./plugins');
const { splitPluginId } = require('./id-validation');

const HOST = path.join(__dirname, 'plugin-collector-host.js');
const TIMEOUT_MS = 10 * 60 * 1000;
const MAX_RESULT_BYTES = 32 * 1024 * 1024;
const MAX_DEPTH = 64;

const OBJECT_FIELDS = ['precondition_checks', 'artifacts', 'signal_overrides', 'signals', 'evidence_locations', 'collector_meta'];
const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isText = (v) => typeof v === 'string' && v.trim() !== '';
const isLocation = (v) => isText(v) || (isObject(v) && isText(v.uri) && (v.startLine === undefined || (Number.isInteger(v.startLine) && v.startLine > 0)));

/** Throws unless `submission` has only the fields and the shapes that a collector can return. */
function checkSubmission(id, submission) {
  const refuse = (text) => { throw new Error(`The collector ${id} ${text}`); };
  if (!isObject(submission)) refuse('did not return an object.');
  for (const [key, value] of Object.entries(submission)) {
    if (key === 'collector_errors') {
      if (!Array.isArray(value) || !value.every(isObject)) refuse('returned collector_errors that is not an array of objects.');
    } else if (!OBJECT_FIELDS.includes(key)) {
      refuse(`returned the field "${plugins.printable(key, 80)}", which is not accepted. Accepted fields: ${[...OBJECT_FIELDS, 'collector_errors'].join(', ')}.`);
    } else if (!isObject(value)) {
      refuse(`returned ${key} that is not an object.`);
    }
  }
  for (const [name, value] of Object.entries(submission.precondition_checks || {})) {
    if (typeof value !== 'boolean') refuse(`returned the precondition "${plugins.printable(name, 80)}" with a value that is not true or false.`);
  }
  for (const [name, artifact] of Object.entries(submission.artifacts || {})) {
    const at = `the artifact "${plugins.printable(name, 80)}"`;
    if (!isObject(artifact)) refuse(`returned ${at}, which is an artifact that is not an object.`);
    if (typeof artifact.captured !== 'boolean') refuse(`returned ${at} without captured: true or captured: false.`);
    if (!artifact.captured && !isText(artifact.reason)) refuse(`returned ${at} with captured: false and no reason.`);
  }
  for (const [name, locations] of Object.entries(submission.evidence_locations || {})) {
    if (!Array.isArray(locations) || !locations.every(isLocation)) {
      refuse(`returned evidence_locations for "${plugins.printable(name, 80)}" that is not an array of paths or of { uri, startLine } objects.`);
    }
  }
  const stack = [[submission, 1]];
  while (stack.length) {
    const [value, depth] = stack.pop();
    if (value === null || typeof value !== 'object') continue;
    if (depth > MAX_DEPTH) refuse(`returned a value that is nested more than ${MAX_DEPTH} levels deep.`);
    for (const key of Object.keys(value)) {
      if (RESERVED_KEYS.has(key)) refuse(`returned the key "${key}", which is not accepted.`);
      stack.push([value[key], depth + 1]);
    }
  }
  return submission;
}

/**
 * Runs the collector of plugin playbook `id` in the directory `cwd` and returns
 * { submission, plugin, airGap }. The run is offline when `airGap` is true, when
 * EXCEPTD_AIR_GAP is 1, or when the playbook in the same copy of the plugin
 * requires it. Throws when `cwd` is missing, when the plugin does not load, when
 * the operator has not allowed its collectors, and when the collector fails.
 * `quiet` discards what the collector prints; otherwise it goes to stderr.
 */
function collect(id, options) {
  const given = options && options.cwd;
  if (typeof given !== 'string' || given === '') throw new Error(`The collector ${id} needs the directory to scan in cwd.`);
  // The collector gets the directory with its links resolved. Both that path and
  // the path as given count as scanned directories during the call.
  const cwd = fs.realpathSync.native(given);
  // The record and the files are read again, so a permission that the operator
  // withdrew while this process was running has no effect here. A plugin or a
  // record inside the directory is not loaded.
  return plugins.withScanDir(given, () => plugins.withScanDir(cwd, () => runCollector(id, { ...options, cwd })));
}

function runCollector(id, { cwd, args = {}, airGap = false, quiet = false, timeout = TIMEOUT_MS, maxBuffer = MAX_RESULT_BYTES }) {
  const { entry, sources, allowed, plugin } = plugins.collectorFiles(id);
  if (!allowed) {
    const err = new Error(`The collectors of plugin "${splitPluginId(id).plugin}" are not allowed to run. To read what allowing them means, run: exceptd plugin allow-collectors ${plugin.id}`);
    err.code = 'EXCEPTD_COLLECTORS_NOT_ALLOWED';
    throw err;
  }
  const offline = airGap || process.env.EXCEPTD_AIR_GAP === '1' || plugins.playbook(id)._meta.air_gap_mode === true;
  if (!quiet) process.stderr.write(`[collect ${id}] running code from plugin ${plugin.id} ${plugin.version} with your user permissions\n`);
  const output = quiet ? 'ignore' : 2;
  const child = spawnSync(process.execPath, [HOST], {
    input: JSON.stringify({ playbook_id: id, entry, sources, cwd, args }),
    stdio: ['pipe', output, output, 'pipe'],
    env: { ...process.env, NoDefaultCurrentDirectoryInExePath: '1', ...(offline ? { EXCEPTD_AIR_GAP: '1' } : {}) },
    shell: false, windowsHide: true, timeout, killSignal: 'SIGKILL', maxBuffer,
  });
  const fail = (text) => { throw new Error(`The collector ${id} ${text}`); };
  if (child.error) {
    if (child.error.code === 'ETIMEDOUT') fail(`did not finish in ${timeout / 1000} seconds and was stopped.`);
    if (child.error.code === 'ENOBUFS') fail(`returned more than ${maxBuffer} bytes and was stopped.`);
    fail(`could not run (${child.error.code || child.error.message}).`);
  }
  const bytes = child.output && child.output[3];
  if (!bytes || bytes.length === 0) fail(`ended without a result (exit code ${child.status}${child.signal ? `, signal ${child.signal}` : ''}).`);
  let result;
  try { result = JSON.parse(bytes.toString('utf8')); } catch { fail('returned a result that is not valid JSON.'); }
  if (!isObject(result)) fail('returned a result that is not valid.');
  if (Object.hasOwn(result, 'error')) fail(`failed: ${plugins.printable(result.error, 1000)}`);
  return { submission: checkSubmission(id, result.submission), plugin, airGap: offline };
}

/** A copy of a submission for text output: each string is one line without control or invisible characters. */
function oneLineText(submission) {
  const clean = (value) => {
    if (typeof value === 'string') return plugins.stripUnsafeCharacters(value).replace(/\s+/g, ' ');
    if (Array.isArray(value)) return value.map(clean);
    return isObject(value) ? Object.fromEntries(Object.entries(value).map(([k, v]) => [clean(k), clean(v)])) : value;
  };
  const copy = clean(submission);
  for (const artifact of Object.values(isObject(copy.artifacts) ? copy.artifacts : {})) {
    for (const key of ['value', 'reason']) {
      if (artifact[key] != null && typeof artifact[key] !== 'string') artifact[key] = JSON.stringify(artifact[key]);
    }
  }
  return copy;
}

module.exports = { collect, checkSubmission, oneLineText };
