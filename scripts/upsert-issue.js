"use strict";
/**
 * Keeps one open issue per scheduled report. Called from github-script steps:
 *
 *   const upsertIssue = require('./scripts/upsert-issue.js');
 *   await upsertIssue({ github, context, prefix, title, body, labels });
 *
 * The issue is the open one that carries labels[0] and whose title starts with
 * `prefix`. A report with a body creates it or replaces its title and body, and
 * writes nothing when both are unchanged. A null body closes it. No comments are
 * posted, so a report that repeats daily does not notify anyone daily. With
 * `partial: true`, for a run that could not read every source, an open issue is
 * left as it is.
 *
 * Resolves to { action, number }, where action is "created", "updated",
 * "unchanged", "closed" or "none".
 */

const MAX_BODY = 60_000;

module.exports = async function upsertIssue({ github, context, prefix, title, body, labels, partial = false }) {
  const repo = { owner: context.repo.owner, repo: context.repo.repo };
  const open = await github.rest.issues.listForRepo({ ...repo, state: "open", labels: labels[0], per_page: 100 });
  const match = open.data.find((i) => !i.pull_request && i.title.startsWith(prefix));

  if (partial && match) return { action: "unchanged", number: match.number };
  if (body === null) {
    if (!match) return { action: "none", number: null };
    await github.rest.issues.update({ ...repo, issue_number: match.number, state: "closed", state_reason: "completed" });
    return { action: "closed", number: match.number };
  }

  const text = body.length > MAX_BODY ? `${body.slice(0, MAX_BODY)}\n\nThe report is cut off here. The full text is in the workflow run.` : body;
  if (!match) {
    const made = await github.rest.issues.create({ ...repo, title, body: text, labels });
    return { action: "created", number: made.data.number };
  }
  if (match.title === title && (match.body || "").replace(/\r\n/g, "\n") === text) return { action: "unchanged", number: match.number };
  await github.rest.issues.update({ ...repo, issue_number: match.number, title, body: text });
  return { action: "updated", number: match.number };
};
