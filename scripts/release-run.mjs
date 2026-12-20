import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import {
  checkRecovery,
  checkRun,
  needsRegistration,
  prepare,
  publish,
  releaseAction,
} from "./release.mjs";

function git(...args) {
  return execFileSync("git", args, { encoding: "utf8" }).trim();
}

const head = git("rev-parse", "HEAD");
checkRun(process.env, head);
const tag = git("tag", "--sort=-version:refname", "--list", "v*")
  .split("\n")
  .find((name) => /^v\d+\.\d+\.\d+$/.test(name));
// A semantic-release tag points directly at the commit.
const tagHead = tag && git("rev-parse", "refs/tags/" + tag);
let complete = false;
if (tag) {
  const response = await fetch(
    `https://api.github.com/repos/risu729/recludat/releases/tags/${tag}`,
    {
      redirect: "error",
      signal: AbortSignal.timeout(15000),
      headers: { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` },
    },
  );
  if (response.status !== 404) {
    if (!response.ok) throw new Error(`Cannot check GitHub Release (HTTP ${response.status})`);
    const release = await response.json();
    if (release.draft || release.tag_name !== tag)
      throw new Error("Check the existing GitHub Release");
    complete = true;
  }
}

// Checkout can reset origin/main to the original event commit on a rerun.
const mainHead = execFileSync(
  "gh",
  ["api", "repos/risu729/recludat/git/ref/heads/main", "--jq", ".object.sha"],
  { encoding: "utf8" },
).trim();
const action = releaseAction({ head, tagHead, complete, mainHead });
if (action === "resume") {
  const ref = "refs/notes/semantic-release-" + tag;
  git(
    "fetch",
    "--no-tags",
    "--no-write-fetch-head",
    "https://github.com/risu729/recludat.git",
    `${ref}:${ref}`,
  );
  checkRecovery(process.env.GITHUB_RUN_ATTEMPT, git("notes", "--ref=" + ref, "show", head));
  const context = { nextRelease: { gitHead: head, version: tag.slice(1) } };
  await prepare({}, context);
  await publish({}, context);
  execFileSync("gh", ["release", "create", tag, "--verify-tag", "--generate-notes"], {
    stdio: "inherit",
  });
} else if (action === "release" && (await needsRegistration(tag))) {
  const message = "Waiting for both npm package registrations. No tag or release was created.";
  const guide = "https://github.com/risu729/recludat/blob/main/docs/npm-release.md";
  console.log(`::notice::${message} ${guide}`);
  appendFileSync(
    process.env.GITHUB_STEP_SUMMARY,
    `${message} [Set up npm and re-run Release](${guide}).\n`,
  );
} else if (action === "release") {
  execFileSync("semantic-release", [], { stdio: "inherit" });
} else {
  console.log("This commit has already been released or main has advanced.");
}
