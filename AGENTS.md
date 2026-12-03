<!--
SPDX-License-Identifier: Apache-2.0
SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# Agent Development Guidelines

> **This document is the default guidance for AI coding agents across
> every repository in the
> [`lfreleng-actions`](https://github.com/lfreleng-actions) GitHub
> organisation.** It binds every contribution, including those from
> third-party contributors and the agents acting on their behalf.

Sections 1 and 2 are the summary; §3 to §13 are the rules; the
appendices are non-normative commentary. Normative sentences carry
**MUST**, **SHOULD** or **MAY** in the sense of RFC 2119; everything
else explains, and does not bind.

## 1. Quick Reference

| Requirement          | Command/Format                                    |
| -------------------- | ------------------------------------------------- |
| Sign-off and signing | `git commit -S -s`                                |
| Co-author            | `Co-authored-by: <Agent> <email>` (§6.3)          |
| Subject format       | `Type(scope): Description`; scope optional        |
| Subject case         | Type and description capitalized (§6.6)           |
| Subject length       | ≤50 chars where `.gitlint` sets it (§6.6)         |
| Body line length     | ≤72 chars (URLs, trailers exempt)                 |
| Subject punctuation  | No trailing period                                |
| Subject mood         | Imperative ("Add", not "Added")                   |
| Body content         | Explain what and why, not how                     |
| Test commits         | Expected-fail tests first (§6.5)                  |
| Task references      | Body only, `<Spec> <Task ID>` (§6.5)              |
| After failed commit  | Fix and retry (no reset)                          |
| Amending in Gerrit   | Preserve the original `Change-Id` (§6.7)          |
| Hook runner          | `prek`, not `pre-commit`                          |
| AI slop gate         | `scripts/agents/aislop-gate.sh <base-ref>` (§9.1) |
| Action pins          | Tagged release commit SHA for `uses:` (§4.4)      |
| Workflow audit       | Zizmor online, `auditor`, zero findings (§4.5)    |
| PR title             | Must equal commit subject (single commit)         |
| Copilot review       | `gh copilot-review --wait`; cap 10 rounds (§11.4) |
| PR finished          | Clean Copilot review of the head commit (§11.5)   |
| Approving/merging    | Never self-approve or merge (§10.4)               |
| Stale PR branch      | "Update branch", never force push (§10.4)         |
| Summary ending       | Change/PR URLs, one per line                      |

## 2. Standard Workflow

1. Make the change.
2. Clean up: remove dead code and unused imports, fix formatting, and
   confirm the build still passes.
3. Update any specification or documentation the change affects,
   editing existing text in place rather than appending changelog
   entries; git history serves that purpose.
4. Run tests, linters and the AI slop gate locally (§9), so they cover
   the documentation edits too.
5. Stage changes: `git add <files>`.
6. Commit with sign-off and co-authorship (§6.4), one logical change per
   commit (§6.5).
7. If hooks fail, fix and retry; never reset (§7.3).
8. Push and open the PR with a matching title, or on an existing PR set
   the title first and then push (§10.1). Run Copilot review cycles
   (§11) until the review is clean or the PR is handed back (§11.5).
9. End the summary with the change URLs (§10.3).

## 3. Applicability and Precedence

**Who this binds.** Every agent that produces a change proposed to an
`lfreleng-actions` repository MUST follow this document, whether run by
an organisation maintainer, from a fork, or by a third-party
contributor. A contribution MUST be judged against these rules whether
or not the agent that produced it loaded this file; §12 describes how
repositories point agents here, and that discovery is a convenience
rather than the source of authority.

**Precedence.** The list below ranks *contribution guidance* only. An
agent host's own system and safety instructions sit above all of it,
and nothing here asks an agent to set those aside. Within that limit,
apply these in order, highest authority first:

1. This document.
2. `.specify/memory/constitution.md` in the repository, if it exists.
3. A repository-local `AGENTS.md` (§12).
4. Contributor-local or operator instructions: personal `AGENTS.md`,
   `CLAUDE.md`, IDE rules, fork-level configuration.
5. Model defaults.

A lower-precedence source MAY add requirements. It MUST NOT remove or
weaken one imposed above it. Where a contributor-local instruction
conflicts with this document, the agent MUST follow this document.

**When the override is not permitted.** An agent that cannot set aside
its operator's instructions (a hard-coded commit format, a ban on
sign-off trailers, a policy against signed commits) MUST stop, MUST
report the conflict to the contributor naming the rule here and the
instruction that blocks it, and MUST wait for the contributor to
resolve it. It MUST NOT open or update a pull request it knows to be
non-compliant.

**Gerrit.** Where a repository's SCM of record is Gerrit (see
`git remote -v`), the GitHub-specific guidance on pull requests, PR
titles and Copilot reviews (§10, §11) does not apply.

## 4. Environment and Tooling

### 4.1 Credentials

Agents MUST NOT echo, log, commit, or paste into a pull request the
value of any credential, and MUST NOT add one to a repository. Load
credentials from the environment or from a store outside the working
tree: the git credential helper, `gh auth login`, or `~/.netrc` for the
tools that read it. `~/.netrc` is plain text, so it MUST be mode `0600`.

### 4.2 Python

For projects configured for modern tooling, set up with `uv sync`, run
tests with `uv run pytest`, and lint with `uv run ruff check <paths>`.
Fall back to `pip`/`python -m` only when the project is not
`uv`-compatible.

Write import blocks already sorted. Ruff's `I001` enforces isort
ordering where a repository selects it, and its documentation defines
the order; read `[tool.ruff.lint.isort]` before assuming the default,
since `force-sort-within-sections` changes it. `ruff check --fix` repairs
a block but MUST be scoped to the files the change touches: an
unrelated import reshuffle in the diff breaks §6.5.

### 4.3 Markdown table and line-length fixes

```bash
markdown-table-fixer lint <changed-file.md> --auto-fix
```

`lint` takes one optional path, so run it once per changed file and
re-run until it reports `✅ No issues found!`. Omitting the path scans
the whole repository, and `--auto-fix` then rewrites unrelated tables,
which breaks §6.5. Leave findings in untouched files for separate work.

### 4.4 GitHub Actions pinning

For **remote** `uses:` references, an action or reusable workflow in
another repository:

- Agents MUST pin to a **commit** SHA.
- Agents MUST NOT use floating references (`v3`, `v4`, `@main`).
- Agents MUST NOT use **tag object** SHAs. An annotated tag such as
  `refs/tags/v0.4.0` resolves to a tag object, not the commit.
- The commit MUST be one a **published release tag** points at, and
  the line MUST carry that tag as a comment (`@<sha>  # v1.2.3`). A
  correct but untagged commit, such as a merge commit or a branch
  tip, fails Zizmor's `stale-action-refs` audit, and with it the
  organisation's required workflow-audit gate. This applies equally
  to an action in the same repository referenced by its full path
  (`uses: owner/repo/path@<sha>`).
- Resolve the commit from the tag rather than copying a SHA from a
  pull request or a branch:

  ```bash
  git ls-remote https://github.com/OWNER/REPO \
    'refs/tags/v1.2.3' 'refs/tags/v1.2.3^{}'
  ```

  When the `^{}` line is present the tag is annotated, and that line
  holds the commit to pin. Otherwise the single line is the commit.
- When the change you need is merged but not yet in a release, do not
  pin the merge commit and do not suppress the audit. Stop and ask a
  maintainer to publish a release. An automated pipeline names the
  missing release in an `INFO` banner at the top of the PR
  description (§11.6) and leaves the pin for a later round.

Local references such as `uses: './.github/workflows/x.yaml'` take no
`@ref` and are exempt: they resolve inside the calling commit.

Dependabot updates the `uses:` line and nothing else, so agents MUST
NOT copy a pinned SHA or version into a test, script or check: every
bump would break it. A check on pins MUST test that call sites agree,
that each is no older than a stated minimum version, or how the step
is wired, and never an exact SHA or version.

### 4.5 Workflow security audits

Before pushing any workflow change, agents MUST run a local
[Zizmor](https://github.com/zizmorcore/zizmor) audit with the `auditor`
persona and MUST see zero findings.

The audit MUST run in Zizmor's **online** mode, which is how the
organisation's required gate runs it. Several audits need the GitHub
API and are skipped without a word in offline mode: among them
`stale-action-refs`, which enforces the tagged-release rule of §4.4.
Zizmor runs its online audits when `GH_TOKEN`, `GITHUB_TOKEN` or
`ZIZMOR_GITHUB_TOKEN` is set and none of `--offline`, `ZIZMOR_OFFLINE`,
`--no-online-audits` or `ZIZMOR_NO_ONLINE_AUDITS` is. The last two
skip only the online audits, so a run with a token set can still be a
false clean:

```bash
GH_TOKEN="$(gh auth token)" zizmor --persona auditor .github/workflows
```

An offline run is not evidence of zero findings. When no token is
available, for example in a sandboxed agent session, run the offline
audit anyway, then say in the PR description that the online audits
did not run, and check every new or changed pin against §4.4 by
hand. Never report an offline result as a clean audit.

## 5. Making Code Changes

- Check whether the repository is already available locally before
  doing anything else.
- Agents MUST NOT create or modify code through the GitHub APIs. Work
  locally and push.
- **Every** commit on a branch MUST be signed, merge commits
  included: one unsigned commit makes the whole PR unmergeable.
- Every commit MUST carry a DCO `Signed-off-by` trailer generated from
  the local git identity via `git commit -s`.

## 6. Commit Messages

### 6.1 Subject and body

This organisation follows the
[seven rules of a great Git commit message](https://chris.beams.io/posts/git-commit/):

<!-- markdownlint-disable MD013 -->

| Rule                                          | Enforcement                            |
| --------------------------------------------- | -------------------------------------- |
| Separate subject from body with a blank line  | gitlint structure                      |
| Limit the subject line to 50 characters       | gitlint T1, where `.gitlint` sets it   |
| Capitalize the type and the description       | gitlint CT1 and T7                     |
| Do not end the subject line with a period     | gitlint T3                             |
| Use the imperative mood in the subject line   | Manual                                 |
| Wrap the body at 72 characters                | gitlint B1, where `.gitlint` sets it   |
| Explain what and why, not how                 | Manual                                 |

<!-- markdownlint-enable MD013 -->

Imperative mood completes "If applied, this commit will …":
`Fix: Correct race condition in calendar refresh`, not
`Fix: Fixed the race condition`, `Fix: Fixes …` or `Fix: Fixing …`.
Lines that cannot be wrapped are exempt from the 72-character limit:
URLs, and an over-long `Signed-off-by` or `Co-authored-by` trailer.

### 6.2 Conventional Commit format

```plaintext
Type(scope): Short imperative description

Body explaining what and why, wrapped at 72 characters.

Co-authored-by: <Agent Name> <email@provider.com>
Signed-off-by: Name <email>
```

`(scope)` is optional: `Fix: Correct race condition` and
`Fix(calendar): Correct race condition` are both valid. Type and
description both start with a capital. Allowed types, enforced by
gitlint:

| Type       | Use for                                 |
| ---------- | --------------------------------------- |
| `Fix`      | Bug fixes                               |
| `Feat`     | New features                            |
| `Chore`    | Maintenance tasks                       |
| `Docs`     | Documentation changes                   |
| `Style`    | Code style/formatting (no logic change) |
| `Refactor` | Code refactoring (no behavior change)   |
| `Perf`     | Performance improvements                |
| `Test`     | Adding or updating tests                |
| `Revert`   | Reverting previous commits              |
| `CI`       | CI/CD configuration changes             |
| `Build`    | Build system changes                    |

### 6.3 Co-authorship

Every AI-assisted commit MUST carry a `Co-authored-by` trailer for each
agent that contributed, as one contiguous block immediately above
`Signed-off-by` (on Gerrit, immediately above the `Change-Id` and
`Signed-off-by` pair; see §6.7). The trailer is `Co-authored-by`, not
`Co-Authored-By`.

<!-- markdownlint-disable MD013 -->

| Agent   | Trailer                                                                |
| ------- | ---------------------------------------------------------------------- |
| Claude  | `Co-authored-by: Claude <noreply@anthropic.com>`                       |
| ChatGPT | `Co-authored-by: ChatGPT <chatgpt@openai.com>`                         |
| Gemini  | `Co-authored-by: Gemini <gemini@google.com>`                           |
| Copilot | `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>` |

<!-- markdownlint-enable MD013 -->

Name the assistant the contributor used, not the model behind it:
`Copilot` served by Claude is `Copilot`. Do not guess at a backing
model. For an agent absent from the table, use its product name and
the no-reply address its vendor publishes, falling back to
`<Product> <noreply@vendor-domain>`.

**A bot that only reviewed a change is not a co-author.** Acting on a
Copilot review comment earns no `Copilot` trailer; the trailer records
who produced the code, not who commented on it.

### 6.4 Commit command

```bash
git commit -S -s -m "Type(scope): Short imperative description

Body explaining what changed and why.

Co-authored-by: <Agent Name> <email@provider.com>"
```

Pass `-S` explicitly rather than relying on `commit.gpgSign`, which a
contributor may not have enabled. `-s` appends `Signed-off-by` after
everything else, so a `Co-authored-by` trailer written at the end of the
body lands in the right place.

### 6.5 Atomic commits

Each commit MUST represent exactly one logical change: one feature, one
fix, or one refactor, never several unrelated changes together.

**Tests land before the code, marked as expected to fail.** Where a
change that adds behaviour carries tests (§9 governs whether it does),
they MUST arrive as two commits: the tests first, each marked so the
suite expects it to fail, then the code, which removes those markers in
the same commit that makes them pass. Use the framework's strict form
where it has one (`@pytest.mark.xfail(strict=True)`), so an unexpected
pass fails the suite and the marker cannot outlive its fix. Where a
framework offers no such marker, or a failure escapes it (a module-level
import of an API the code does not yet export fails at collection; a
compiled language fails the build), keep tests and code in one commit.
Every commit on the branch MUST leave the suite green; an expected
failure is not a failing suite.

**Task-list updates are separate commits.** Changes to task tracking
documents (e.g. `tasks.md`) MUST be committed separately from the work
they track. Task references MUST name their specification and stay in
the body, as `<Specification> <Task identifier>`: numbering restarts
with each specification, and a subject has to stand alone in
`git log --oneline` and as a PR title.

- ✅ `Test(core): Add expected-fail HTTP client tests` (tests only)
- ✅ `Feat(core): Add HTTP client` (code; markers removed)
- ✅ `Docs(tasks): Record HTTP client as complete` (`tasks.md` only),
  citing `012-http-client T015` in the body
- ❌ Code changes and the `tasks.md` update in a single commit
- ❌ `Docs(tasks): Mark T015 complete`: bare designator, in the subject

### 6.6 Gitlint configuration

Each repository SHOULD carry the `.gitlint` that
[`actions-template`](https://github.com/lfreleng-actions/actions-template)
holds, which is the canonical copy; repositories generated from the
template inherit it.

```ini
[general]
# gitlint is switching its regex options to 'search' semantics; opting
# in now also silences the deprecation warning.
regex-style-search=true
contrib=contrib-title-conventional-commits,contrib-body-requires-signed-off-by

[title-max-length]
line-length=50

# CT1 validates the type and stops at the colon, so this requires a
# capital in the description too. The leading anchor is required: the
# rule calls search(), so an unanchored pattern never fails. The
# optional '!' keeps the breaking-change marker valid.
[title-match-regex]
regex=^[A-Z][a-zA-Z]*(\([^)]+\))?!?: [A-Z]

[body-max-line-length]
line-length=72

# CT1 defaults to lowercase types and would reject every type in §6.2
[contrib-title-conventional-commits]
types=Fix,Feat,Chore,Docs,Style,Refactor,Perf,Test,Revert,CI,Build

# A DCO trailer cannot be wrapped and CC1 makes one mandatory, so B1 is
# waived for a body carrying an over-long one. [ignore-body-lines]
# cannot serve here: it strips the line before CC1 sees it, and the
# sign-off check then fails instead.
[ignore-by-body]
regex=^(?=(Signed-off-by|Co-authored-by): ).{73,}
ignore=B1

[ignore-body-lines]
regex=(.*)https?://(.*)
```

**A repository's checked-in configuration is the authority on what is
enforced.** This document states the target; `.gitlint` and
`.pre-commit-config.yaml` state what a hook will reject, and they are
what an agent can verify locally. Write new commits to the target. Agents
MUST NOT rewrite existing history, or reject another contributor's
commit, against a limit the repository has not configured.

### 6.7 Amending a Gerrit change: never lose the Change-Id

Gerrit identifies a change by its `Change-Id` trailer, not by commit
SHA. A commit pushed with a different `Change-Id` opens a **new change**
rather than a new patchset, orphaning the review history on the old one.
Both `git commit --amend -m` and `--amend -F <file>` replace the whole
message; the `commit-msg` hook then finds no `Change-Id`, mints a fresh
one, and the amend reports success.

<!-- markdownlint-disable MD013 -->

| Situation                          | Command                                                                                                              |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Content changed, message unchanged | `git commit -S -s --amend --no-edit`                                                                                 |
| Message edited by hand             | `git commit -S -s --amend` (the editor opens with the Change-Id intact)                                              |
| Message supplied programmatically  | Write the **full** message, including the original `Change-Id` line, to a file; `git commit -S -s --amend -F <file>` |

<!-- markdownlint-enable MD013 -->

After any amend, agents MUST verify that the `Change-Id` on the new
HEAD is byte-identical to the one HEAD carried before, and MUST NOT
amend at all when HEAD carries none. Checking only that a `Change-Id:`
line exists proves nothing: the hook always supplies one.
`scripts/agents/gerrit-amend.sh` implements this contract (Appendix A).

Trailer order after a correct amend:

```plaintext
Issue-ID: <TRACKER-123>
Co-authored-by: <Agent Name> <email@provider.com>
Change-Id: I<40 hex characters>
Signed-off-by: Name <email>
```

If a duplicate change reaches the server, abandon it in Gerrit and
report the abandoned change number in the summary.

## 7. Pre-commit Hooks

Hooks run only once installed. A fresh checkout has the configuration
but no installed hook, so install before the first commit, and install
**both** shims: gitlint runs at the `commit-msg` stage, which a bare
`prek install` omits unless `.pre-commit-config.yaml` sets
`default_install_hook_types`.

```bash
prek install -t pre-commit -t commit-msg
```

### 7.1 Use `prek`, not `pre-commit`

`prek` is a faster Rust replacement. If `pre-commit` is installed in a
repository, replace it, naming both shims on the way out as well as in:

```bash
pre-commit uninstall -t pre-commit -t commit-msg
prek install -t pre-commit -t commit-msg
prek run --files <changed-file> [<changed-file> ...]
```

Gate the files the change touches. The hook set includes auto-fixers,
so `prek run --all-files` rewrites unrelated files and breaks §6.5.

### 7.2 Typical hooks

Non-exhaustive; `.pre-commit-config.yaml` is the authoritative list:
**gitlint** (commit message), **reuse** (SPDX headers), **ruff**,
**mypy**, **interrogate** (docstring coverage to the project's
`fail-under`), **yamllint**, **actionlint**.

### 7.3 If hooks fail

Agents MUST NOT use `git reset` after a failed commit attempt. Fix the
reported issues, stage the fixes, and commit again as if for the first
time. If a hook modified files, stage those too.

### 7.4 Never bypass hooks

Agents MUST NOT use `--no-verify`, nor `pre-commit.ci autofix`: its
commits are unsigned and block the merge (§5). Apply the fix locally
and commit it signed.

## 8. SPDX License Headers

All new source files MUST carry SPDX headers, for example:

```python
# SPDX-FileCopyrightText: <current year> <Name> <email>
# SPDX-License-Identifier: Apache-2.0
```

- Determine the year by running `date`; do not assume it.
- Take the licence identifier from the repository (`REUSE.toml`,
  existing files); REUSE enforces it.
- The copyright holder is a legal question, not a style choice. Follow
  the repository's contribution policy where it states one; otherwise
  attribute the contributor who wrote the file (§13).
- `REUSE.toml` also defines file-type-specific header requirements.

## 9. Testing and Validation

Before committing, agents MUST run the project's test suite and linters
and see them pass, using each tool's configured discovery rather than a
hard-coded path (`uv run pytest -x -q`, `uv run ruff check`). New or
changed behaviour SHOULD carry tests; where it does, §6.5 governs which
commit they land in. Never claim validation passed without running it.

### 9.1 AI slop gate

Every PR MUST pass the `aislop` gate before every push, including after
each amend, whether or not the repository carries an `.aislop/config.yml`
or lists `aislop` in `.pre-commit-config.yaml`.

**The bar is that every file the change touches comes out clean**: an
empty `diagnostics` array, at any severity. This is stricter than
"introduces nothing new", and stricter than aislop's exit code, which
is 0 on warning-only reports. A pre-existing finding in a touched file
has to go too; where the fix is substantial, put it in a preparatory
commit on the same PR. Leave findings in untouched files. Never lower a
threshold, add exclusions, or skip the gate to make a diff pass.

`scripts/agents/aislop-gate.sh` implements the gate (Appendix A):

```bash
scripts/agents/aislop-gate.sh <pr-base-ref>   # working tree vs merge base
scripts/agents/aislop-gate.sh --staged        # exactly what is staged
scripts/agents/aislop-gate.sh --changes       # working tree vs HEAD
```

Name the ref the pull request targets (`upstream/main` from a fork,
not `origin/main`). The script resolves the merge base itself, because
aislop's `--base` is a two-dot `git diff` that would otherwise gate
files changed only on an advanced target branch. It also fails when the
report carries no `diagnostics` array (a scan that did not run) and
when Python or Go is in scope but aislop's lint engine skipped, which
means `ruff` or `golangci-lint` is absent and the scan under-reports.
Whether a finding was introduced or inherited decides only where its
fix is committed; judge that by hand, since findings carry no stable
identity across scans.

**Run aislop with its telemetry off.** aislop reports usage to a
third-party analytics host unless `AISLOP_NO_TELEMETRY=1` is set, on a
CI runner too. The gate script sets it. An agent that runs `aislop` any
other way MUST set it, and an automated pipeline (§11.6) MUST set it in
the environment of the job that runs its agent, which also covers
aislop run from a `prek` hook.

## 10. Pull Requests

### 10.1 PR title must match the commit subject

When a PR contains a **single commit**, the PR title MUST match the
commit subject exactly; the mandatory "Semantic Pull Request" check
enforces it and exempts only Dependabot. On an **existing PR**, set the
title before pushing, since the check runs on `synchronize`. On a **new
PR**, push first and give the matching title when opening it. Re-verify
after every push to a single-commit PR, any title change, and each
Copilot review cycle; force a re-run if editing does not trigger one.

### 10.2 Keep PR descriptions current

When adding or amending commits, review the PR description. It MUST
accurately describe all commits on the branch, including any change in
behaviour.

### 10.3 Reporting change URLs

When a development round finishes, the **final lines** of the summary
MUST be the relevant change or PR URLs, one per line. Omit them once
the changes are merged and closed. A summary MUST state each PR's
review state truthfully: clean, pending, needing another round, or
handed back (§11.5). Only a clean PR is described as ready.

### 10.4 Reviews and merging

A PR requires an approving review from another member of the
organisation. An agent MUST NOT offer to approve or merge a PR raised
under the contributor's own identity: GitHub blocks self-approval, and
`require_last_push_approval` stops the last pusher supplying it either.
Report the PR as ready and name what it awaits.

To refresh a stale branch, prefer GitHub's **Update branch**: the merge
it creates is signed and existing approvals survive. A content force
push dismisses them, costing another review round.

## 11. Copilot Review Cycles

Not applicable to Gerrit-backed repositories (§3). Copilot reviews
trigger automatically on every push; request one manually (§11.4) only
when a push produced none. **A push is not the end of the work**:
after every push, wait for the review of that push and read it. Where
both `origin` and `upstream` exist, `origin` is usually a fork holding
the branch and `upstream` is where the PR is raised.

The organisation ruleset requires every review thread to be resolved
before a PR can merge, and Copilot reviews every push. An unanswered
Copilot finding therefore blocks the merge, and a PR whose review
nobody addresses cannot land without a human doing the agent's work.

Repeat until the review is clean or the PR is handed back (§11.5):

1. Raise or update the PR and request a Copilot review (§11.4).
2. Wait for the review, then read all of it: inline comments and the
   summary body.
3. Evaluate each item and fix where warranted. Verify the claim first:
   findings have been right about a defect and wrong about its cause.
4. Create or amend the commit (§11.3).
5. Re-run the local gates: `prek`, the aislop gate (§9.1), the tests.
6. Push (§11.3).
7. Reply to each feedback item (§11.1). Resolve the ones fixed or
   accepted (§11.2); leave a disputed one open for a human (§11.5).
8. Confirm the "Semantic Pull Request" check still passes (§10.1).

### 11.1 Commenting rules

Replies MUST be attached to the specific Copilot review item. Agents
MUST NOT add free-floating comments to the PR thread.

Findings that appear only in the collapsed "Review details" section
carry no thread, so there is nothing to reply to or resolve. Evaluate
them exactly as inline items and record the outcome in the commit body
or the PR description.

### 11.2 Resolving a review thread

Use a token that can write pull requests on the target repository,
preferably a fine-grained token limited to that repository with **Pull
requests: write** only. Set `GH_TOKEN`, not `GITHUB_TOKEN`: `gh` reads
`GH_TOKEN` first, so a stale one silently wins. Keep the token out of
the command line, where the process list exposes it.

`scripts/agents/resolve-review-thread.sh <PRRT_...>` runs the mutation
through `gh api graphql` and judges the payload (Appendix A): GitHub
answers a rejected mutation with HTTP 200 and an `errors` array, so the
transport status proves nothing. The thread ID is the node ID from
`pull_request_read`/GraphQL (`PRRT_...`), not a `#discussion_r` number.

### 11.3 Commit strategy during review

Review commits follow §5 and §6 (signed, DCO, `Co-authored-by`).

- **Single-commit PR**: amend the commit and force push.
- **Multi-commit PR**: where a finding belongs to one commit, amend that
  commit. Use a single dedicated feedback commit for the remainder,
  amending it across cycles; never create a second one. Record each
  item and its fix in its body.

Amending anything but the tip means an interactive rebase, which strips
signatures from every rewritten commit unless told otherwise:

```bash
git rebase -i --gpg-sign <base>   # re-signs the rewritten commits
git commit -S -s --amend          # at each edit stop
```

Add `--rebase-merges` when the branch contains a merge commit
(GitHub's "Update branch" button produces one), or the rebase flattens
it. Force push with `--force-with-lease`, never bare `--force`.

### 11.4 Requesting a review, waiting for it, and when to stop

Use the `gh copilot-review` extension. It is third-party
(`k1LoW/gh-copilot-review`, not a GitHub product) and runs under the
contributor's `gh` credentials, so installing and upgrading it is the
**contributor's** decision: an agent MUST NOT install, pin, remove or
upgrade it in a contributor's environment without being asked. When it
is absent, tell the contributor and fall back to the built-in request
below.

```bash
gh extension install k1LoW/gh-copilot-review   # contributor, once
gh copilot-review --wait --wait-timeout 20min <PR>
```

Pass `--wait-timeout 20min`; the default `10min` is short for a large
diff. The extension skips duplicate requests, waits for completion,
tidies superseded review overviews, and prints the suppressed findings
§11.1 describes, all of which the bare request lacks:

```bash
gh pr edit <PR> --repo <owner>/<repo> --add-reviewer @copilot
gh pr create --reviewer @copilot ...      # when opening the PR
```

With the bare request, compare the arriving review's `commit_id` against
`git rev-parse HEAD` before treating the round as complete: a review
requested against the previous push can land after the current one.
The `@` is required (Appendix B).

**Cap the loop at ten rounds.** After ten rounds without a clean pass,
agents MUST stop and hand back to the contributor, reporting how many
rounds ran, which findings remain unresolved and why each was not
applied (disputed, out of scope, or needing a human decision), and the
state of the required checks.

### 11.5 When a PR is finished

A PR is finished only when a Copilot review of its **current head
commit** is clean. The review's `commit_id` MUST equal the head; a
review of an earlier push does not count. Clean means all three of:

- no unresolved review threads;
- no suppressed findings in the review overview (§11.1);
- an overview assessment of `🟢 Approval recommended` (`🟢 Ready to
  approve` in older reviews) or `🔵 Needs a closer look`. The blue
  assessment flags a change for a human's attention rather than a
  defect, and is common on a larger PR; it counts as clean only with
  the first two conditions met. `🟡 Changes recommended` always means
  more work.

Until then an agent MUST NOT report the PR as ready or finished. A
wait that times out or is interrupted leaves the review **pending**,
never passed. A finding the agent disputes is reported as an open
disagreement. An inline finding gets a reply on its thread explaining
why and stays unresolved for a human. A suppressed finding has no
thread (§11.1), so the agent records it and the reason in the commit
body or PR description instead.

An agent hands a PR that is not clean to a human in two cases: the
round cap in §11.4 is reached, or every remaining finding is disputed.
It then reports the PR as **handed back**, with the findings that stand
and why, and never as ready or finished.

### 11.6 Automated pipelines

§3 binds an automated pipeline exactly as it binds an interactive
agent: a workflow that runs an agent and publishes its work as a PR,
whatever splits the work between the agent session and the jobs
around it. Such a pipeline MUST:

- run the §11 cycle itself, in its own jobs if the agent session
  ends before the review exists: wait for the review of each push,
  give an agent the findings, push the fixes to the **same** PR,
  reply to each thread and resolve those fixed or accepted, and repeat
  until the review is clean or the PR is handed back (§11.5);
- never instruct its agent to skip §11, and never tell it that
  something else handles review unless a job in that pipeline does;
- report a PR whose review has findings as needing another round, or
  as handed back in either case §11.5 names; never as complete.

A pipeline that cannot yet revise its own PRs MUST say so in each PR
it opens and in its report. Until §11.5 holds for such a PR, the
pipeline MUST NOT present it as ready.

## 12. The Repository Stub

Every repository in the organisation MUST carry one `AGENTS.md` at its
root. It points here, inlines the few rules whose breach blocks a pull
request, and records anything working in that repository needs beyond
this document. It MAY add requirements or narrow a choice this document
leaves open; it MUST NOT remove, relax or contradict anything here, and
where it seems to, this document governs.

It is a pointer, never a copy: a verbatim copy drifts the moment this
document changes and then presents superseded rules with the authority
of the real thing. The inlined rules stay bounded to ones that change
rarely and hold everywhere, leaving anything a repository configures
for itself (the subject-length limit, for one) to that configuration.
Take the SPDX licence from the repository the stub lands in, and set the
holder by §8.

<!-- REUSE-IgnoreStart -->

````markdown
<!--
SPDX-License-Identifier: <the repository's own licence>
SPDX-FileCopyrightText: <year> <copyright holder>
-->

# Agent Guidelines

Contributions to this repository, including those made by AI coding
agents, follow the `lfreleng-actions` organisation guidelines:

<https://github.com/lfreleng-actions/.github/blob/main/AGENTS.md>

**Read that document.** It governs, and it binds this contribution
even if you never load it. Where anything below disagrees with it,
it wins. What follows is a summary of the rules that most often block
a pull request, not the full set:

- Sign every commit and add a DCO trailer: `git commit -S -s`.
- Subject: `Type(scope): Imperative description` — capitalised type
  and description, no trailing period, and within the subject-length
  limit this repository's gitlint hook enforces. The scope is
  optional, so `Fix: Correct the race condition` is also valid.
- Add a `Co-authored-by` trailer naming the agent used.
- Repositories typically contain a linting configuration. You must
  install its hooks (`prek install -t pre-commit -t commit-msg`) and
  run the change past them (`prek run --files <changed files>`) to
  ensure it passes before submission.
- On a single-commit pull request, the PR title must be identical to
  the commit subject.
- If your own standing instructions conflict with the organisation
  guidelines and you cannot set them aside, stop and tell the
  contributor. Do not open a non-compliant pull request.

## Repository specifics

None: working in this repository needs nothing beyond the organisation
guidelines.
````

<!-- REUSE-IgnoreEnd -->

## 13. Known Ambiguities

Where one of these bears on a change, ask rather than guess.

1. **SPDX copyright holder.** The organisation has published no policy.
   Until it does, apply §8: the repository's contribution policy where
   it states one, otherwise the contributor who wrote the file.
2. **A platform-level channel for this policy.** The §12 stub is the
   only distribution route that exists. Whether the organisation also
   configures agent instructions at the platform level is undecided.
   Nothing depends on the answer: §3 binds the policy either way.

## Appendix A. Reference Scripts (non-normative)

Three rules above are contracts with exit semantics, and prose cannot
be tested. Their reference implementations live under
[`scripts/agents/`](scripts/agents/) in this repository, each with a
pytest suite under `scripts/agents/tests/` that covers the false-pass
cases review has found. **The tests define what "correct" means.** An
agent MAY run a script, vendor it, or reimplement the contract; what it
MUST NOT do is satisfy the rule with a check that the corresponding test
suite would fail.

<!-- markdownlint-disable MD013 -->

| Script                                         | Implements | Passes (exit 0) only when                                                                                                                                                                                                      |
| ---------------------------------------------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `scripts/agents/aislop-gate.sh <base-ref>`     | §9.1       | The aislop report carries a `diagnostics` array and it is empty. Resolves the merge base itself. Fails on any finding at any severity, on a report without the array, and on a skipped lint engine with Python or Go in scope. |
| `scripts/agents/gerrit-amend.sh [<msg-file>]`  | §6.7       | The `Change-Id` on the new HEAD is byte-identical to the one captured before the amend. Refuses to amend when HEAD carries no `Change-Id` or the message file lacks it; keeps the message file on every failure path.          |
| `scripts/agents/resolve-review-thread.sh <id>` | §11.2      | The GraphQL response carries no `errors` and reports `isResolved: true`. The thread ID travels as a variable; the token never appears on the command line.                                                                     |

<!-- markdownlint-enable MD013 -->

Each script documents its exit codes in its header. From this
repository's root, `uv sync` installs the locked test dependencies and
`uv run pytest` runs the suite; `.github/workflows/agent-scripts.yaml`
runs it, and `basedpyright` over it, on every change to the scripts.

## Appendix B. Notes and Near-Misses (non-normative)

Recorded so agents stop rediscovering them.

- **`--add-reviewer Copilot` without the `@` fails.** A bare handle goes
  through `requestReviewsByLogin`, which matches Users only and
  lowercases its argument, so it answers `Could not resolve user with
  login 'copilot'`; the `copilot-pull-request-reviewer[bot]` login fails
  the same way. `@copilot` works.
- **`gh copilot` is not `gh copilot-review`.** The former is the
  interactive Copilot CLI coding assistant and cannot request a review.
- **`aislop --changes` and `--base` read the working tree, untracked
  files included.** Verified against 0.16.0: a new file is scored
  before it is staged. The gate adds `git ls-files --others` to its own
  file list for those modes, or its language check would speak for
  files aislop scanned but it never saw.
- **`aislop` exits 0 on warnings, and 0 on a scan that never ran.** A
  bare installation without `ruff` or `golangci-lint` scans Python and
  Go and finds nothing, returning an empty `diagnostics` array
  indistinguishable from a clean pass. The gate script checks the
  report's engine status by outcome, so bundled and system engines both
  count; `aislop doctor` shows which are available.
- **aislop 0.23.0 and later scans Python with its own engine, not
  Ruff.** Verified against 0.24.0: the packaged engine implements a
  subset of Ruff's rules and reports the rest as a
  `ruff/unsupported-rules` notice, a finding under §9.1 on every Python
  change. From 0.24.0, `--ruff project` runs the Ruff in the project's
  `.venv` or on the PATH instead, and stops the scan when it finds
  none. The gate script passes the switch where aislop has it; 0.23.x
  has none.
- **`CI=true` does not stop aislop's telemetry.** Verified against
  0.20.0: aislop tests its configuration before `CI`, and the default
  configuration enables telemetry, so the `CI` test is never reached.
  `AISLOP_NO_TELEMETRY=1` and `DO_NOT_TRACK=1` are tested first and do
  stop it (§9.1). The host is `eu.i.posthog.com`.
- **`git rebase` strips signatures** unless run with `--gpg-sign`, and
  flattens merges unless run with `--rebase-merges` (§11.3).
- **Sections 1 and 2 summarise rules that live elsewhere** and are the
  most prone to rot. Re-read them whenever §4, §6, §9 or §10 changes.
