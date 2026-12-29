# Working on tokmap

## Commit messages

- Subject: imperative, at most 72 characters, no trailing period. Then a blank line.
- Body: what changed and why, as plain facts. Wrap at 72 characters.
- Say what was tested and how. If something is only unit-tested, or not tested, say so.
- No comparisons with other tools, and do not name other scanners.
- No performance or accuracy claims, no benchmark numbers, no words like "faster", "better",
  "beats" or "outperforms". Benchmark results belong in reports, not in history.
- No legal or licensing opinions.
- No secrets, tokens, email addresses, real hostnames or IP addresses, or personal paths.
- No tool attribution lines unless asked for.
- One logical change per commit. Never commit evidence, drafts, downloaded data files or
  scratch scripts.
- Never push to main, and never rewrite history that is already pushed.

## Workflow

- Commit every change as soon as it works and its tests pass, however small: a fix, a new
  signature, a test, a doc line. Do not batch unrelated changes into one commit.
- Each commit must build and pass the tests on its own. Never commit broken or empty work
  just to have a commit.
- Push the working branch after each commit or small group of commits, so CI runs early.
- Keep branches short-lived. Open a pull request into main as soon as a piece of work is
  usable, and merge with a merge commit, not a squash, so every commit stays in main's
  history. Contributions only count once they are on main.
- The person merges. Claude opens and updates the pull request but does not merge it.

`.githooks/commit-msg` checks the mechanical rules. Enable it once per clone:

```
git config core.hooksPath .githooks
```
