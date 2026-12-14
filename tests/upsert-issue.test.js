"use strict";
/** scripts/upsert-issue.js keeps one open issue per scheduled report. */

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const upsertIssue = require(path.resolve(__dirname, "..", "scripts", "upsert-issue.js"));

function fake(issues) {
  const calls = [];
  const record = (name, result) => async (args) => { calls.push([name, args]); return result; };
  return {
    calls,
    context: { repo: { owner: "o", repo: "r" } },
    github: { rest: { issues: {
      listForRepo: async () => ({ data: issues }),
      create: record("create", { data: { number: 99 } }),
      update: record("update", {}),
      createComment: record("createComment", {}),
    } } },
  };
}
const base = { prefix: "[pin]", title: "[pin] New", body: "text", labels: ["version-pin", "automation"] };

test("creates the issue when none is open", async () => {
  const f = fake([{ number: 1, title: "[other] x", body: "" }, { number: 2, title: "[pin] a PR", body: "", pull_request: {} }]);
  assert.deepEqual(await upsertIssue({ ...f, ...base }), { action: "created", number: 99 });
  assert.equal(f.calls.length, 1);
  assert.deepEqual(f.calls[0][1].labels, ["version-pin", "automation"]);
});

test("replaces title and body in place, without a comment", async () => {
  const f = fake([{ number: 5, title: "[pin] Old", body: "old" }]);
  assert.deepEqual(await upsertIssue({ ...f, ...base }), { action: "updated", number: 5 });
  assert.deepEqual(f.calls, [["update", { owner: "o", repo: "r", issue_number: 5, title: "[pin] New", body: "text" }]]);
});

test("writes nothing when the report is unchanged", async () => {
  const f = fake([{ number: 5, title: "[pin] New", body: "line\r\nline" }]);
  assert.deepEqual(await upsertIssue({ ...f, ...base, body: "line\nline" }), { action: "unchanged", number: 5 });
  assert.equal(f.calls.length, 0);
});

test("a partial report leaves an open issue as it is and still creates a first one", async () => {
  const f = fake([{ number: 5, title: "[pin] a, b", body: "both" }]);
  assert.deepEqual(await upsertIssue({ ...f, ...base, partial: true }), { action: "unchanged", number: 5 });
  assert.deepEqual(await upsertIssue({ ...f, ...base, body: null, partial: true }), { action: "unchanged", number: 5 });
  assert.equal(f.calls.length, 0);
  assert.equal((await upsertIssue({ ...fake([]), ...base, partial: true })).action, "created");
});

test("a null body closes the open issue, or does nothing without one", async () => {
  const f = fake([{ number: 5, title: "[pin] Old", body: "old" }]);
  assert.deepEqual(await upsertIssue({ ...f, ...base, body: null }), { action: "closed", number: 5 });
  assert.equal(f.calls[0][1].state, "closed");
  assert.deepEqual(await upsertIssue({ ...fake([]), ...base, body: null }), { action: "none", number: null });
});

test("cuts a body that exceeds GitHub's issue size limit", async () => {
  const f = fake([]);
  await upsertIssue({ ...f, ...base, body: "x".repeat(70_000) });
  assert.ok(f.calls[0][1].body.length < 65_536);
  assert.match(f.calls[0][1].body, /cut off here/);
});
