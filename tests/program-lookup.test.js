"use strict";
/**
 * lib/program-lookup.js: on Windows, a program that exceptd starts by its bare
 * name comes from PATH and never from the directory exceptd runs in.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const { commandOnPath, spawnProgram, execProgram } = require("../lib/program-lookup.js");
const VARIABLE = "NoDefaultCurrentDirectoryInExePath";
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== VARIABLE.toLowerCase()));
const WINDOWS = process.platform === "win32";
const onWindows = { skip: !WINDOWS && "Windows only" };

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "program-lookup-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** A directory with `programs`, each a copy of hostname.exe. */
function dirWith(t, programs) {
  const dir = tempDir(t);
  for (const p of programs) fs.copyFileSync(path.join(process.env.SystemRoot, "System32", "hostname.exe"), path.join(dir, `${p}.exe`));
  return dir;
}

/** Runs `script` in `cwd` without the variable set, and returns what it prints. */
function probe(cwd, script, extraPath = "") {
  const Path = [extraPath, process.env.PATH].filter(Boolean).join(path.delimiter);
  const base = Object.fromEntries(Object.entries(env).filter(([k]) => k.toLowerCase() !== "path"));
  const r = spawnSync(process.execPath, ["-e", script], { cwd, env: { ...base, PATH: Path }, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}

const LIB = `const cp = require("child_process"); const lib = require(${JSON.stringify(path.join(ROOT, "lib", "program-lookup.js"))});
  const name = "zz-exceptd-probe"; const word = (r) => (r.error ? r.error.code : "ran");
  const execWord = () => { try { lib.execProgram(name); return "ran"; } catch (e) { return e.code; } };`;

test("a program in the current directory does not run", onWindows, (t) => {
  const cwd = dirWith(t, ["zz-exceptd-probe"]);
  const script = `${LIB} process.stdout.write([word(cp.spawnSync(name)), word(lib.spawnProgram(name)), execWord(), lib.commandOnPath(name)].join(" "));`;
  assert.equal(probe(cwd, script), "ran ENOENT ENOENT false");
  // These forms in PATH depend on the current directory or drive, so they are not used either.
  const drive = cwd.slice(2);
  for (const entry of [".", drive, `\\\\${drive}`, `//${drive}`, `${cwd.slice(0, 2)}.`]) {
    assert.equal(probe(cwd, script, entry), "ran ENOENT ENOENT false", entry);
  }
  assert.equal(probe(os.tmpdir(), script, `"${cwd}"`), "ran ran ran true");
});

test("a program in the current directory does not run in a worker thread", onWindows, (t) => {
  const cwd = dirWith(t, ["zz-exceptd-probe"]);
  const inWorker = `${LIB} require("worker_threads").parentPort.postMessage(word(cp.spawnSync(name)) + " " + word(lib.spawnProgram(name)) + " " + execWord());`;
  const script = `new (require("worker_threads").Worker)(${JSON.stringify(inWorker)}, { eval: true }).on("message", (m) => process.stdout.write(m));`;
  assert.equal(probe(cwd, script), "ran ENOENT ENOENT");
});

test("a worker thread finds programs when the variable is named Path", onWindows, (t) => {
  const dir = dirWith(t, ["zz-exceptd-probe"]);
  const base = Object.fromEntries(Object.entries(env).filter(([k]) => !["path", "pathext"].includes(k.toLowerCase())));
  const inWorker = `${LIB} require("worker_threads").parentPort.postMessage([process.env.PATH, word(lib.spawnProgram(name)), execWord(), lib.commandOnPath(name)].join(" "));`;
  const script = `new (require("worker_threads").Worker)(${JSON.stringify(inWorker)}, { eval: true }).on("message", (m) => process.stdout.write(m));`;
  const r = spawnSync(process.execPath, ["-e", script], { cwd: os.tmpdir(), env: { ...base, Path: dir, PathExt: ".EXE" }, encoding: "utf8" });
  assert.equal(r.stdout, " ran ran true", r.stderr);
});

test("the started program gets the options and the variable, and this process keeps its own", onWindows, () => {
  const saved = process.env[VARIABLE];
  const r = spawnProgram("cmd", ["/d", "/c", `echo %${VARIABLE}% %EXTRA%`], { encoding: "utf8", env: { ...process.env, EXTRA: "extra" } });
  assert.equal(r.stdout.trim(), "1 extra");
  assert.equal(process.env[VARIABLE], saved);
});

test("a program on PATH runs, and an absent one gives the error of child_process", () => {
  const name = path.basename(process.execPath, ".exe");
  const saved = process.env.PATH;
  process.env.PATH = path.dirname(process.execPath) + path.delimiter + saved;
  try {
    assert.equal(commandOnPath(name), true);
    assert.equal(spawnProgram(name, ["-p", "1+1"], { encoding: "utf8" }).stdout.trim(), "2");
    assert.equal(execProgram(name, ["-p", "1+1"], { encoding: "utf8" }).trim(), "2");
  } finally {
    process.env.PATH = saved;
  }
  assert.equal(commandOnPath("zz-exceptd-absent"), false);
  const r = spawnProgram("zz-exceptd-absent", ["a"]);
  assert.equal(r.status, null);
  assert.equal(r.error.code, "ENOENT");
  assert.equal(r.error.path, "zz-exceptd-absent");
  assert.throws(() => execProgram("zz-exceptd-absent"), { code: "ENOENT" });
});

test("commandOnPath needs a file that can run", { skip: WINDOWS && "POSIX only" }, (t) => {
  const dir = tempDir(t);
  fs.writeFileSync(path.join(dir, "plain"), "");
  fs.writeFileSync(path.join(dir, "tool"), "", { mode: 0o755 });
  fs.mkdirSync(path.join(dir, "folder"));
  const saved = process.env.PATH;
  process.env.PATH = dir;
  try {
    assert.deepEqual(["plain", "tool", "folder"].map(commandOnPath), [false, true, false]);
    // Like a start by name on these systems, a relative entry counts.
    process.env.PATH = path.relative(process.cwd(), dir);
    assert.equal(commandOnPath("tool"), true);
  } finally {
    process.env.PATH = saved;
  }
});

test("an exceptd run starts programs by their full path", onWindows, (t) => {
  const cwd = dirWith(t, ["git"]);
  const home = path.join(cwd, "home");
  const log = path.join(cwd, "spawned.txt");
  const hook = path.join(cwd, "hook.js");
  fs.writeFileSync(hook, [
    'const cp = require("child_process"); const fs = require("fs"); const real = cp.spawnSync;',
    `cp.spawnSync = (cmd, ...rest) => { fs.appendFileSync(${JSON.stringify(log)}, cmd + "\\n"); return real(cmd, ...rest); };`,
  ].join("\n"));
  const { EXCEPTD_HOME: _, ...userEnv } = env;
  spawnSync(process.execPath, ["--require", hook, path.join(ROOT, "bin", "exceptd.js"), "run", "sbom", "--evidence", "-", "--json"], {
    cwd, env: { ...userEnv, HOME: home, USERPROFILE: home }, input: "{}", encoding: "utf8",
  });
  const started = fs.readFileSync(log, "utf8").trim().split("\n");
  assert.ok(started.some((l) => /[\\/]git\.exe$/i.test(l)), started.join(" "));
  for (const line of started) {
    assert.ok(path.isAbsolute(line), line);
    assert.notEqual(path.dirname(line).toLowerCase(), cwd.toLowerCase());
  }
});

test("shipped code starts a program by name through program-lookup.js only", () => {
  // validate-package.js runs npm in the exceptd package itself, not in a scanned directory.
  const exempt = new Set(["lib/validate-package.js", "lib/program-lookup.js"]);
  const files = ["bin", "lib", "lib/collectors", "orchestrator"].flatMap((d) =>
    fs.readdirSync(path.join(ROOT, d)).filter((f) => f.endsWith(".js")).map((f) => `${d}/${f}`));
  const bare = [];
  let ownProgram = 0;
  for (const f of files) {
    if (exempt.has(f)) continue;
    const text = fs.readFileSync(path.join(ROOT, f), "utf8");
    if (!/child_process["']\)/.test(text)) continue;
    for (const m of text.matchAll(/\b(?:spawn|spawnSync|execFile|execFileSync|execSync|fork)\(\s*([^\s,)]+)/g)) {
      if (m[1] === "process.execPath") ownProgram++;
      else bare.push(`${f}: ${m[0].trim()}`);
    }
  }
  assert.deepEqual(bare, []);
  assert.ok(ownProgram >= 10, `found ${ownProgram} starts of Node.js`);
});
