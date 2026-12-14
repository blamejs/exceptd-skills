"use strict";

/**
 * Starts programs by name without looking in the current directory.
 *
 * Windows looks for a program in the current directory before PATH when it is
 * started by its bare name. exceptd runs inside directories the operator is
 * scanning, so a git.exe or openssl.exe there would run. On Windows this module
 * finds the program in the absolute directories of PATH and starts it by its
 * full path. Linux and macOS use PATH only, so the name is passed on as it is.
 */

const childProcess = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const WINDOWS = process.platform === "win32";
// Windows starts these two without a shell.
const PROGRAM_EXTENSIONS = [".com", ".exe"];

/** An environment variable. A worker thread on Windows has a case-sensitive copy, with names such as "Path". */
function envValue(name) {
  if (!WINDOWS || process.env[name] !== undefined) return process.env[name];
  const key = Object.keys(process.env).find((k) => k.toUpperCase() === name);
  return key === undefined ? undefined : process.env[key];
}

/** The full path of the first of `files` in a directory of PATH, or null. On Windows, absolute directories only. */
function findInPath(files) {
  for (const entry of (envValue("PATH") || "").split(path.delimiter)) {
    const dir = WINDOWS ? entry.replace(/"/g, "") : entry || ".";
    // Only "C:\" and "\\server\share\" roots are fixed. "\tools", "///tools" and "C:tools" depend on the current directory.
    if (WINDOWS && !/^(?:[a-z]:\\|\\\\.)/i.test(path.parse(path.normalize(dir)).root)) continue;
    for (const file of files) {
      const full = path.join(dir, file);
      try {
        if (!fs.statSync(full).isFile()) continue;
        if (!WINDOWS) fs.accessSync(full, fs.constants.X_OK);
        return full;
      } catch { /* not in this directory, or not executable */ }
    }
  }
  return null;
}

function withExtensions(name, extensions) {
  const given = extensions.some((ext) => name.toLowerCase().endsWith(ext));
  return [...(given ? [name] : []), ...extensions.map((ext) => name + ext)];
}

/** Whether PATH has a command `name`. Starts no process. */
function commandOnPath(name) {
  if (!WINDOWS) return findInPath([name]) !== null;
  const extensions = (envValue("PATHEXT") ||".COM;.EXE;.BAT;.CMD").toLowerCase().split(";").filter(Boolean);
  return findInPath(withExtensions(name, extensions)) !== null;
}

/** The file and options for a start of `name`, or null when PATH does not have it. */
function resolveStart(name, options) {
  if (!WINDOWS) return { file: name, options };
  const file = findInPath(withExtensions(name, PROGRAM_EXTENSIONS));
  if (file === null) return null;
  // The started program uses the same lookup for the programs it starts.
  return { file, options: { ...options, env: { ...(options.env || process.env), NoDefaultCurrentDirectoryInExePath: "1" } } };
}

function notFound(call, name, args) {
  return Object.assign(new Error(`${call} ${name} ENOENT`), { code: "ENOENT", syscall: `${call} ${name}`, path: name, spawnargs: args });
}

/** child_process.spawnSync for a program of PATH. */
function spawnProgram(name, args = [], options = {}) {
  const start = resolveStart(name, options);
  if (start) return childProcess.spawnSync(start.file, args, start.options);
  return { pid: 0, status: null, signal: null, output: null, stdout: null, stderr: null, error: notFound("spawnSync", name, args) };
}

/** child_process.execFileSync for a program of PATH. */
function execProgram(name, args = [], options = {}) {
  const start = resolveStart(name, options);
  if (!start) throw notFound("spawnSync", name, args);
  return childProcess.execFileSync(start.file, args, start.options);
}

module.exports = { commandOnPath, spawnProgram, execProgram };
