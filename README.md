<!--
SPDX-License-Identifier: Apache-2.0
SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# .github — Organisation-Wide Configuration

This repository contains shared configuration and community health files
for the [lfreleng-actions](https://github.com/lfreleng-actions) GitHub
organisation (Linux Foundation Release Engineering).

Community health files placed here are automatically inherited by all
repositories in the organisation unless overridden at the repository
level. Each entry below says how the rest reach repositories.

## Contents

### Contributor Guidance

- **[`AGENTS.md`](AGENTS.md)** — The default guidance document for AI
  coding agents working on any repository in the organisation. Covers
  commit format, signing and DCO, pre-commit hooks, testing gates, and
  pull request review cycles. It binds every contribution, including
  those from third parties and the agents acting on their behalf, even
  when the agent that produced it never read the file.

  Each repository carries a thin `AGENTS.md` that points here, in the
  shape §12 of that document defines; a stub may add requirements, but
  cannot relax these.
- **[`scripts/agents/`](scripts/agents/)** — Reference implementations
  of the three `AGENTS.md` rules that are contracts with exit
  semantics: the AI-slop gate (`aislop-gate.sh`), the Change-Id
  preserving Gerrit amend (`gerrit-amend.sh`), and review-thread
  resolution (`resolve-review-thread.sh`). Each has a pytest suite
  under `scripts/agents/tests/` covering the false-pass cases review
  has found; the tests define what "correct" means, and agents in
  other repositories may run, vendor or reimplement the scripts against
  them. `agent-scripts.yaml` runs the suite on every pull request that
  touches them.
- **[`llms.txt`](llms.txt)** — The entry point for AI agents building
  workflows, in [llmstxt.org](https://llmstxt.org/) format. It indexes
  the action catalogue in [`profile/README.md`](profile/README.md) by
  category, the reusable workflow repositories, and the workflow
  conventions, linking to them rather than copying entries, so the
  action list lives in one place. Maintainers edit it by hand, and its
  content overlaps the catalogue: a new category in `profile/README.md`
  needs a matching link in `llms.txt`, and a change to a category's
  entries can outdate the phrase `llms.txt` uses to describe it. Check
  both files whenever either changes; the weekly `repo-audit.yaml`
  messages carry the same reminder, and `llms-audit.yaml` checks the
  links and the categories on each pull request that changes either.

### Organisation Profile

- **[`profile/README.md`](profile/README.md)** — The public-facing
  organisation profile displayed at
  [github.com/lfreleng-actions](https://github.com/lfreleng-actions).
  Contains a categorised directory of all actions, tools, and test
  fixtures in the organisation.

### Shared Configuration

- **[`release-drafter.yml`](release-drafter.yml)** — Organisation-wide
  [release-drafter](https://github.com/release-drafter/release-drafter)
  configuration. Provides default categories, autolabeler rules (mapping
  Conventional Commits prefixes to labels), and version-resolver settings.
  Any repository without its own `.github/release-drafter.yml` inherits
  this configuration automatically.
- **[`.github/harden-runner/`](.github/harden-runner/)** — Shared
  [harden-runner](https://github.com/step-security/harden-runner) egress
  allow-lists. Organisation workflows run harden-runner in `block` mode
  and load
  [`allow_list.txt`](.github/harden-runner/lfreleng-actions/allow_list.txt)
  at runtime, so harden-runner denies any host the list omits. Jobs
  that talk to nothing beyond GitHub and a project Gerrit can load the
  shorter
  [`gerrit_servers.txt`](.github/harden-runner/lf-gerrit-servers/gerrit_servers.txt)
  instead. Each bot's agent job has a list of its own under
  [`bots/`](.github/harden-runner/bots/). See
  [Harden-runner egress allow-list](#harden-runner-egress-allow-list)
  below for the wildcard matching rules, which are easy to get wrong.

### Workflows

- **[`allow-list-bump.yaml`](.github/workflows/allow-list-bump.yaml)** —
  A scheduled (Monday 05:00 UTC) sweep that bumps stale
  `step-security/harden-runner` egress allow-list pins across the
  organisation's repositories and opens a pull request per repository,
  authored by the organisation's bot. These
  pins are values of `config:` and `default:` keys rather than `uses:`
  references, so Dependabot cannot see them and they drift. See
  [Allow-list bump sweep](#allow-list-bump-sweep) below for setup.
- **[`allow-list-dns-check.yaml`](.github/workflows/allow-list-dns-check.yaml)**
  — A scheduled (daily, 04:30 UTC) check that every non-wildcard
  hostname in each harden-runner egress allow-list still resolves, on
  the default branch and at the latest release. It finds the lists
  itself: every `*.txt` file under `.github/harden-runner/`.
  harden-runner fails open when any such entry fails to resolve (it
  never pre-resolves wildcards, so neither does the check), so the
  workflow posts the offending records to `#releng-scm` for removal or
  correction. A manual run can send a test message to verify the
  Slack wiring; a run outside `lfreleng-actions` never posts (see
  [Slack Setup](#slack-setup)). On a pull request that changes a list or the workflow,
  it checks the lists at the head commit and fails on any record that
  does not resolve, without secrets or Slack.
- **[`repo-audit.yaml`](.github/workflows/repo-audit.yaml)** — Runs on
  a weekly schedule (Monday 10:00 UTC). Compares the current list of
  repositories in the organisation against the profile README and sends a
  Slack notification to `#releng-scm` when it finds new repositories
  that lack documentation or an explicit exclusion entry, or archived
  repositories that the README still lists; a run outside
  `lfreleng-actions` never posts (see [Slack Setup](#slack-setup)).
  It also audits [`llms.txt`](llms.txt) and reports links that no
  longer resolve, catalogue categories without a link, and archived
  repositories it still names.
- **[`llms-audit.yaml`](.github/workflows/llms-audit.yaml)** — Runs
  the same audit of [`llms.txt`](llms.txt) on a pull request that
  changes it or a file it links into (`profile/README.md`, `README.md`
  or `AGENTS.md`), and fails on a link that no longer resolves or a
  catalogue category without a link. It reads the checkout alone, with
  no token, and leaves the check for archived repositories to the
  weekly audit.
- **[`zizmor.yaml`](.github/workflows/zizmor.yaml)** — Organisation-wide
  static security audit of GitHub Actions workflows and composite actions
  using [zizmor](https://docs.zizmor.sh/). Runs on every pull request
  and push, uploads results to GitHub code scanning as SARIF on pushes
  to the default branch after merge, and **blocks** a pull request
  that **adds** a finding relative to its merge base (a *ratchet*:
  pre-existing findings do not block). The `ZIZMOR_GATE_MODE`
  variable selects `absolute` mode instead. The workflow runs across
  the organisation as a *required workflow* via an organisation ruleset;
  see [Organisation-wide zizmor audit](#organisation-wide-zizmor-audit)
  below for the one-time org-admin configuration.
- **[`zizmor-sarif-publish.yaml`](.github/workflows/zizmor-sarif-publish.yaml)**
  — A scheduled (weekday) workflow that publishes zizmor findings to each
  in-scope repository's **default-branch** code scanning. The ruleset-driven
  `zizmor.yaml` runs on pull requests, so it never populates the
  default-branch alert list; this workflow closes that gap so downstream
  reporting reflects reality. See
  [Organisation-wide zizmor SARIF publisher](#organisation-wide-zizmor-sarif-publisher)
  below for setup.
- **[`aislop.yaml`](.github/workflows/aislop.yaml)** — Organisation-wide
  AI-slop / code-quality scan of pull request changes using
  [aislop](https://github.com/scanaislop/aislop). Runs on every pull
  request across the organisation as a *required workflow* via an
  organisation ruleset, scans **the files the PR changes** (not the
  whole repository), and **blocks** a pull request that **adds** a
  finding to those files relative to its merge base, at any severity
  (a *ratchet*: pre-existing findings do not block). The
  `AISLOP_GATE_LEVEL` and `AISLOP_GATE_MODE` organisation or
  repository variables relax or tighten that; see
  [Organisation-wide aislop scan](#organisation-wide-aislop-scan) below
  for the one-time org-admin configuration.
- **[`aislop-sarif-publish.yaml`](.github/workflows/aislop-sarif-publish.yaml)**
  — A scheduled (daily) workflow that runs a **full-repository** aislop
  scan against each in-scope repository, publishes the findings to its
  **default-branch** code scanning as SARIF, and renders a ranked
  organisation-wide score table so the repositories needing the most
  attention are easy to spot. See
  [Organisation-wide aislop SARIF publisher](#organisation-wide-aislop-sarif-publisher)
  below for setup.
- **[`fuzz-sarif-publish.yaml`](.github/workflows/fuzz-sarif-publish.yaml)**
  — A scheduled (daily) workflow that finds every in-scope repository
  carrying a Python fuzz harness, fuzzes each harness for a bounded
  time in a job that holds no secret, and publishes what fails to that
  repository's **default-branch** code scanning under the `fuzz` tool,
  through the per-repository
  [`fuzz-sarif-repository.yaml`](.github/workflows/fuzz-sarif-repository.yaml).
  See
  [Organisation-wide fuzz SARIF publisher](#organisation-wide-fuzz-sarif-publisher)
  below for setup and the harness contract.
- **[`linting.yaml`](.github/workflows/linting.yaml)** —
  Organisation-wide pre-commit linting, replacing pre-commit.ci. A thin
  caller of the `linting.yaml` reusable workflow in
  [generic-workflows](https://github.com/lfreleng-actions/generic-workflows)
  that runs on every pull request across the organisation through an
  organisation ruleset. By default it runs the hooks a repository lists
  under `ci.skip`, the ones pre-commit.ci cannot run; the
  `LINTING_MODE` and `LINTING_SKIP_HOOKS` variables widen or narrow
  that. See [Organisation-wide linting](#organisation-wide-linting)
  below for setup and migration.
- **[`agent-scripts.yaml`](.github/workflows/agent-scripts.yaml)** —
  Runs the contract tests for the `AGENTS.md` reference scripts under
  `scripts/agents/` on every pull request that touches them.

### Repository Exclusions

- **`excluded-repos.json`** — A JSON file listing repository names to
  exclude from the weekly audit. This covers forks of upstream
  actions, placeholder/template repositories not yet developed, and backup
  directories that are not real repositories.

## How It Works

### Release Drafter Inheritance

When a repository in the `lfreleng-actions` organisation runs the
`release-drafter/release-drafter` action and does **not** have its own
`.github/release-drafter.yml`, GitHub automatically falls back to the
configuration in this repository. The shared configuration uses the
`$OWNER/$REPOSITORY` template variables so that release notes, download
badges, and issue links resolve to the correct URLs for any inheriting
repository.

Repositories that need custom categories or version-resolver rules can
override the defaults by adding their own `.github/release-drafter.yml`.

### Harden-runner egress allow-list

Organisation workflows run
[harden-runner](https://github.com/step-security/harden-runner) under
`egress-policy: block`, which denies every outbound connection the
policy does not name. The permitted endpoints live in
[`.github/harden-runner/lfreleng-actions/allow_list.txt`](.github/harden-runner/lfreleng-actions/allow_list.txt),
loaded at runtime by
[harden-runner-block-action](https://github.com/lfreleng-actions/harden-runner-block-action).
The [directory README](.github/harden-runner/README.md) covers the file
format and layout, including the list of Gerrit servers under
[`lf-gerrit-servers/`](.github/harden-runner/lf-gerrit-servers/) and
the bot agent lists under [`bots/`](.github/harden-runner/bots/).

#### How entries match

harden-runner documents none of this. It comes from the source of its
agent, [`step-security/agent`](https://github.com/step-security/agent)
(`matchWildcardDomain` and `matchAnyWildcard` in `dnsproxy.go`,
`parseEndpoints` in `config.go`), which is the same code on amd64 and
arm64. The
[allow-list probe workflow](.github/workflows/allow-list-probe.yaml)
checks it on both architectures under `egress-policy: block`:

<!-- markdownlint-disable MD013 -->

| Rule                                                                                 | Example                                                    |
| ------------------------------------------------------------------------------------ | ---------------------------------------------------------- |
| A `*.host` wildcard matches any name ending in `.host`, at any depth                 | `*.ubuntu.com` covers `azure.archive.ubuntu.com`           |
| A wildcard does not match its bare apex                                              | `sonarcloud.io:443` sits beside `*.sonarcloud.io:443`      |
| A wildcard opens **one** port: the first listed for that pattern                     | `*.ubuntu.com:443` then `*.ubuntu.com:80` opens 443 alone  |
| An explicit entry overrides any wildcard for its host, and opens its own ports alone | `archive.ubuntu.com:80` alone would close 443 to that host |

<!-- markdownlint-enable MD013 -->

The agent resolves a wildcard-matched name when a job looks it up, then
opens its address on the wildcard's first port. This sorted file puts
`:443` first, so a `*.host:80` line never takes effect: a host reached
over plain HTTP needs explicit entries for every port it uses. Audit
mode never enforces `allowed-endpoints`, so it cannot show these rules.

An August 2026 probe read the third rule as a label limit:
`*.ubuntu.com` admitted `archive.ubuntu.com` over HTTPS but refused
`azure.archive.ubuntu.com`, which apt reaches over HTTP. The same rule
later broke every arm64 job that installed packages, once
harden-runner v2.22.0 began enforcing block mode on arm64: the arm64
runners' mirror, `ports.ubuntu.com`, resolved through `*.ubuntu.com`,
and its port 80 stayed closed.

Two consequences when editing the allow-list:

- Name a host explicitly, with every port it needs, when a workflow
  reaches it on any port other than its wildcard's first. Deleting such
  an entry as "redundant" breaks the workflows that reach it.
- Choose wildcards with their reach in mind: one admits every host
  below it, so `*.blob.core.windows.net` would admit any Azure storage
  account, anyone's included.

#### Distribution package mirrors

Use [apt-https-enforce-action][apt-https] before installing apt packages
on Debian and Ubuntu. The [allow-list probe workflow][apt-probe] tests
HTTPS under block mode without any port 80 entries on amd64 and arm64.

For emergency HTTP fallback, set the repository or organisation Actions
variable `APT_HTTP_FALLBACK` to `true`. Wire
`${{ vars.APT_HTTP_FALLBACK }}` to the action's `http_fallback_override`
input and unset the variable once HTTPS works again. Keep the mirror
`:80` entries for consumers that still use HTTP and because block mode
would deny the emergency retry without them.

[apt-https]: https://github.com/lfreleng-actions/apt-https-enforce-action
[apt-probe]: .github/workflows/allow-list-probe.yaml

One gap no allow-list can close: Fedora, EPEL, CentOS Stream, Rocky,
AlmaLinux, openSUSE and Arch ship repository configuration that resolves
a metalink or mirrorlist, then downloads from whichever third-party
mirror it returns. Those mirrors share no parent domain and change by
source IP and by the hour, so a vendor wildcard admits the mirror list
and then the next connection fails.

Pin the repository `baseurl` to the vendor-owned HTTPS host and clear
`metalink`/`mirrorlist` in the job instead. The allow-list header names
the host to use for each distribution.

### Organisation-wide zizmor audit

The `zizmor.yaml` workflow performs static security analysis of GitHub
Actions workflows and composite actions across every repository in the
organisation. It uses [zizmor](https://docs.zizmor.sh/), which detects
common security defects including template-injection vulnerabilities,
credential persistence (`artipacked`), excessive permission scopes,
dangerous triggers (`pull_request_target`), unpinned `uses:` references,
and more.

#### Mode of operation

- **Output**: SARIF, uploaded to GitHub code scanning on pushes to
  the default branch (i.e. after merge). PR runs skip
  the SARIF upload: fork PRs cannot perform the upload because
  `GITHUB_TOKEN` lacks `security-events: write` there, and uploading
  on PRs would publish unreviewed findings before reviewers approve
  the change. Findings appear in each repository's **Security → Code
  scanning** tab once the change lands on the default branch.
- **Severity floor**: `informational` (the workflow reports every
  finding zizmor can produce).
- **Persona**: `auditor` (the broadest persona; it runs the extra audit
  types on top of the default high-signal set).
- **Gating**: zizmor exits `0` when emitting SARIF, so a separate step
  decides the result. On a pull request the workflow also audits the
  **merge base** (in a detached worktree, with the same settings) and
  compares the two SARIF reports through the
  [`findings-ratchet`](actions/findings-ratchet) action. The
  **`ZIZMOR_GATE_MODE`** organisation or repository variable selects
  the comparison:
  - **`ratchet`** (the default when the variable is unset) — the run
    **fails** when the pull request **adds** a finding, at any
    severity, that the merge base does not carry. A pull request may
    still touch a workflow that carries pre-existing findings; the
    step summary tabulates base, head, new and fixed counts per rule
    and file.
  - **`absolute`** — the run fails on **any** finding the head carries,
    pre-existing or not.

  When the workflow cannot audit the merge base (no merge base, a failed
  worktree or a failed base audit), the gate warns and **falls back
  to absolute mode**, so an infrastructure failure never lets a
  finding through. Runs that are not pull requests (pushes, manual
  dispatch) have no base to compare against and always use absolute
  mode. The comparison counts findings per rule and file rather than
  matching lines, so moving code does not count as a new finding, but
  a second finding of a rule already present in the same file does;
  renaming a file makes its findings new, because they then carry a
  new path.
  An org-level **code-scanning ruleset** can also promote selected
  findings to merge-blocking (see *Promoting findings to
  merge-blocking* below).

#### One-time org-admin setup

Unlike `release-drafter.yml` (which GitHub auto-inherits from the
`.github` repository), workflow files in `.github/workflows/` are
**not** automatically run for other repositories. To execute
`zizmor.yaml` against every repository in the organisation without
copying it into each repo, configure it as a *required workflow* via
an organisation ruleset:

1. Go to **Organisation settings** → [**Repository →
   Rulesets**][org-rulesets] (you must be an organisation owner).
2. Click **New ruleset** → **New branch ruleset**.
3. Set:
   - **Ruleset name**: `zizmor security audit`
   - **Enforcement status**: `Active`
   - **Bypass list**: leave empty
   - **Target repositories**: `All repositories` (or use *Dynamic list
     of repositories* with property filters to limit scope; the
     initial rollout should target *All repositories*).
   - **Target branches**: `Default branch` (and `master` if you have
     repositories still using that name; or use `Include by pattern`
     with `main` and `master`).
4. Under **Rules**, enable **Require workflows to pass before merging**
   and click **Add workflow**:
   - **Repository**: `lfreleng-actions/.github`
   - **Workflow file path**: `.github/workflows/zizmor.yaml`
   - **Ref**: `main`
5. For an advisory rollout, leave **Do not require
   workflows to pass before merging** *checked* so the workflow runs
   without blocking merges. Uncheck this option to make the workflow
   required before merging; in the default `ratchet` mode it then
   blocks a pull request that adds a finding and passes one that does not.
6. Click **Create**.

[org-rulesets]: https://github.com/organizations/lfreleng-actions/settings/rules

After saving, every pull request opened in the organisation will
trigger a `zizmor` run sourced from `lfreleng-actions/.github`. The
checks appear in PRs as
`🌈 Zizmor Scan / Audit workflows`,
and findings populate the target repository's **Security → Code
scanning** tab once the change lands on the default branch.

#### Updating zizmor

The audit logic and the pinned zizmor version both live in the
[`zizmor-scan-action`](https://github.com/lfreleng-actions/zizmor-scan-action)
composite action. `zizmor.yaml` pins that action by commit SHA, and the
action reads its `zizmor==<version>` pin from its own bundled
`pyproject.toml` at run time, so this workflow embeds no version string.

The action's own repository owns the zizmor version. Dependabot's `uv`
ecosystem opens a weekly PR there; merging it cuts a new action
release. [Dependabot](.github/dependabot.yml) in this repository then
bumps the pinned action ref under its `github-actions` ecosystem
(`CI(actions): Bump lfreleng-actions/zizmor-scan-action ...`). After
that PR merges, every audited repository picks up the new version on
its next run. The `github-actions` entry exempts `lfreleng-actions/*`
from its 7-day cooldown, so Dependabot proposes a new release of that
action on its next weekly run.

To upgrade manually, bump the pinned action ref in
[`.github/workflows/zizmor.yaml`](.github/workflows/zizmor.yaml) and
merge a PR through the normal review process.

#### Promoting findings to merge-blocking

After the team triages the existing backlog of findings across the
organisation (auto-fixed via `zizmor --fix`, suppressed via inline
`# zizmor: ignore[rule]` comments, or addressed in a per-repo
`zizmor.yml` configuration), a **code-scanning ruleset** can promote
individual rules — or all rules at a chosen severity — to
merge-blocking:

1. Organisation settings → Repository → Rulesets → New ruleset →
   *New code scanning ruleset*.
2. Add `zizmor` (the SARIF *category*) as a tool, set the alert
   threshold to `error` (or the desired severity), and target the
   default branch.

Until an org admin completes that step, code scanning reports `zizmor`
alerts without blocking on them; the workflow's own gate (above) still
blocks a pull request that adds a finding.

### Organisation-wide zizmor SARIF publisher

The `zizmor.yaml` audit runs on `pull_request` events (delivered by an
organisation ruleset) and never uploads SARIF to a repository's
**default-branch** code scanning — organisation rulesets do not deliver a
post-merge `push` event to the target repositories. As a result, each
repository's default-branch **Security → Code scanning** alert list stays
empty even when its workflows contain zizmor findings, and anything built
on that data (e.g. `github-security-report-action`) under-reports zizmor
accordingly.

The `zizmor-sarif-publish.yaml` workflow closes that gap. On a weekday
schedule (`0 6 * * 1-5`, 06:00 UTC) it:

1. Enumerates the in-scope repositories for the target organisation
   (via the shared
   [`repo-discovery.yaml`](.github/workflows/repo-discovery.yaml)
   reusable workflow).
2. Applies the [repository scope policy](#repository-scope-policy) from
   [`.github/scan-scope.json`](.github/scan-scope.json) — the
   per-organisation scan toggles and `include`/`exclude` globs, plus any
   patterns from the `ZIZMOR_SCAN_INCLUDE` / `ZIZMOR_SCAN_EXCLUDE`
   variables.
3. Checks out each repository at its default branch, runs
   [`zizmor-scan-action`](https://github.com/lfreleng-actions/zizmor-scan-action),
   and uploads the SARIF to that repository's code scanning via
   `POST /code-scanning/sarifs` against the **default-branch HEAD** (so
   results land in the default-branch alert list, not a PR-scoped
   analysis).
   Every result first gains a content-based fingerprint; see
   [SARIF alert fingerprints](#sarif-alert-fingerprints).

A final job renders the organisation posture summary to the run's step
summary. When a **scheduled** run under `lfreleng-actions` fails or a
maintainer cancels it, the workflow posts a Slack alert to
`#releng-scm` (reusing the `SLACK_BOT_TOKEN` secret and
`SLACK_CHANNEL_ID` variable documented under
[Slack Setup](#slack-setup)), so a silent daily breakage never slips
past the team. Manual `workflow_dispatch` runs stay quiet, since a
maintainer already watches those, and a fork skips the schedule.

#### Required secret

Writing code-scanning results to *other* repositories is beyond what the
default `GITHUB_TOKEN` can do, so the workflow needs a dedicated PAT in
the **`ZIZMOR_SARIF_PAT`** repository secret. A **classic PAT** needs the
scopes:

| Scope             | For                                       |
| ----------------- | ----------------------------------------- |
| `repo`            | check out repositories (incl. private)    |
| `read:org`        | list organisation repositories            |
| `security_events` | upload SARIF / write code-scanning alerts |

A fine-grained PAT scoped to the organisation works too: Contents read,
Metadata read, and Code scanning alerts **write**.

#### Manual dispatch inputs

**Run workflow** also triggers the workflow on demand, with three
optional inputs (all blank by default):

- **`org`** — scan a different organisation. When blank, the workflow
  targets the organisation it runs in (`github.repository_owner`), which
  matches the scheduled run. The workflow reads that organisation's scope
  policy from `.github/scan-scope.json`; an organisation with no
  entry falls back to the default toggles and the scan variables alone.
- **`repo`** — restrict the run to the named repositories, for
  smoke-testing or to refresh results for a batch of new repositories.
  Give bare names, separated by commas or spaces
  (`repo-a, repo-b repo-c`). The run fails, naming each culprit, when an
  entry is not a bare repository name or the API cannot read the
  repository. The scope policy still applies: the workflow drops, with a
  warning, any named repository that the toggles or scope policy remove
  (a skipped category such as archived, fork, template, private or
  disabled, an `exclude` match, or a repository outside a configured
  `include` allow-list), and publishes nothing when that leaves none.
- **`token`** — override the `ZIZMOR_SARIF_PAT` secret for an ad-hoc run.
  When blank, the workflow uses the secret. **Caution:** GitHub stores and
  shows `workflow_dispatch` inputs in the run parameters without masking
  them, so prefer the secret for routine use and reserve this input for
  testing.

### Organisation-wide aislop scan

The `aislop.yaml` workflow scans pull request changes across every
repository in the organisation using
[aislop](https://github.com/scanaislop/aislop), which detects the
hallmarks of low-quality or AI-generated "slop" code: swallowed
exceptions, narrative/meta comments, formatting drift, lint errors,
excessive complexity, and basic security issues. It scores the scanned
files 0–100 and reports each finding with severity and location.

#### Scan behaviour

- **Scope**: the files **changed on the pull request**, and nothing
  else (via
  `aislop ci --changes --base <merge base>` in ratchet mode, and
  `--base <PR base branch>` otherwise), so the check reports on what
  the PR introduces rather than pre-existing repository state.
  `--base` is a two-dot diff, so diffing against the merge base keeps
  files that differ from it solely through an advanced base branch out
  of the head scan; the merge-base scan does not cover them either.
  Whole-repository scanning belongs to the scheduled
  `aislop-sarif-publish.yaml` workflow. The gate judges coverage notices
  on the head scan alone.
- **Implementation**: the scan itself runs through
  [`aislop-scan-action`](https://github.com/lfreleng-actions/aislop-scan-action)
  (pinned by commit SHA), which installs the aislop CLI from its
  bundled, integrity-checked lock file, renders the step summary, and
  exposes the gate result as an output.
- **Output**: a step summary with the score, per-engine issue counts,
  severity/rule breakdowns and the top findings, plus inline PR
  annotations for the top findings. No SARIF upload happens on pull
  requests.
- **Gating**: the scan step always succeeds; separate steps decide
  enforcement. On a pull request the workflow also scans the **merge
  base** with the same pinned action, over the same files: the files
  the pull request modifies, as they were before it (files the pull
  request adds have no base version). The scan runs in a detached
  worktree of the merge base, left as the base had it, with
  `aislop ci --changes --base <head commit>`. That scope also holds
  the paths the pull request deletes, so the workflow drops the base
  findings on those paths from the base SARIF before comparing.
  `aislop ci` ignores `--include` and `--exclude`, and deleting the
  paths from the worktree instead would also drop scanner
  configuration and manifests (`.aislop/config.yml`, `package.json`)
  from the base scan, counting findings the head newly enables as
  pre-existing. The
  [`findings-ratchet`](actions/findings-ratchet) action then compares
  the two SARIF reports. The **`AISLOP_GATE_MODE`** organisation or
  repository variable selects the comparison:
  - **`ratchet`** (the default when the variable is unset) — the run
    fails when the pull request **adds** findings. A pull request
    may carry pre-existing findings in the files it touches, and may
    remove some, but may not add any. The comparison counts findings
    per rule and file, so moving code does not count as a new
    finding; renaming a file makes its findings new, because they then
    carry a new path.
  - **`absolute`** — the gate behaves as it did before the ratchet
    existed: it fails on every counted finding in the changed files,
    judged from aislop's JSON report, and skips the base scan and the
    comparison.

  When the workflow cannot scan the merge base (no merge base, a failed
  worktree or scan, no SARIF or an unusable one, or a base scan with
  reduced coverage, below), the gate warns and **falls back to
  absolute mode**: it fails on any counted finding in the head SARIF,
  and then applies the `absolute` gate to the JSON report as well, so
  an infrastructure failure never lets a finding through.
  `workflow_dispatch` runs have no base and always use absolute mode.

  Which findings count comes from the organisation variable
  **`AISLOP_GATE_LEVEL`**:
  - **`any`** (the default when the variable is unset) — every
    finding counts, **at any severity**: high, medium and low all
    block.
  - **`high`** — **high-severity** findings alone count (an aislop
    error-severity diagnostic). Medium and low stay advisory.
    This was the previous default; use it as a per-repository escape
    hatch while clearing an existing backlog.
  - **`all`** — high-severity findings count, and the run also fails
    on the score. In `ratchet` mode it fails when the head score is
    below the merge-base score; both come from aislop over the same
    files, so each already reflects the repository's own
    configuration. aislop's score depends on the number of files it
    scans, so when the pull request deletes a path the two scores are
    not comparable: the gate skips the score check with a notice and
    still enforces findings. It does the same when the merge base has
    no score, which aislop withholds when unsupported files dominate
    a repository while still reporting findings. In `absolute` mode,
    or when the ratchet falls back to it, the run fails when aislop's
    own exit status does, as before the ratchet existed. The workflow
    never computes a threshold itself: aislop resolves `extends` and
    its defaults before applying `ci.failBelow`, and its report does
    not expose the result.
  - **`off`** — advisory: the workflow reports without blocking, even
    when the scan itself fails, and runs no base scan.

  **Repository** variables of the same names override the
  organisation values, so a repository carrying a backlog can sit at
  `high` or `absolute` without weakening the estate-wide default.

  For backward compatibility, when `AISLOP_GATE_LEVEL` is unset the
  legacy **`AISLOP_ENFORCE`** `= true` variable still selects the
  `all` tier. Changing the level requires no workflow change.
- **Reduced coverage**: parts of the scan depend on services outside
  the runner. aislop's dependency audit queries the npm registry's
  advisory endpoint with the whole dependency tree, and under registry
  load that request can exceed aislop's 25 s audit timeout. aislop
  records the gap as a **coverage notice**
  (`security/dependency-audit-skipped`; likewise
  `dotnet/projects-skipped` and `cppcheck/chunks-skipped`) rather
  than a finding: its own rationale is "visibility loss, not evidence
  of a defect". The gate leaves those three rules out of every finding
  count and instead raises a job-level warning titled *aislop scan
  coverage degraded* naming the underlying error, so a registry
  outage reads as an infrastructure condition rather than as a
  finding the pull request added. A clean result with reduced
  coverage is not conclusive; re-run the check once the service
  recovers. Set the **`AISLOP_STRICT_COVERAGE`** organisation or
  repository variable to `true` to make reduced coverage block at the
  enforcing gate levels. A missing engine binary (`engines-ready` =
  `false` from the action) counts as reduced coverage in the same
  way. `aislop-scan-action` derives the SARIF from the JSON report of
  a single aislop run; as a check on that conversion, in `ratchet`
  mode a scan also counts as reduced coverage when its SARIF carries
  a coverage notice, or when its JSON report and SARIF disagree on
  the number of other findings.
  On the head that warns, or blocks under `AISLOP_STRICT_COVERAGE`;
  on the merge base the gate discards the base scan and falls back to
  absolute mode, so a finding missing from the base can never excuse
  one on the head.
- **Version pin**: the aislop CLI version pin lives in
  `aislop-scan-action` (its bundled `package.json` / `package-lock.json`);
  bump it there via a PR and release, then update the action pin here.

#### Enabling the check org-wide

Configure `aislop.yaml` as a *required workflow* via an organisation
ruleset, mirroring the zizmor audit:

1. Go to **Organisation settings** → [**Repository →
   Rulesets**][org-rulesets] (you must be an organisation owner).
2. Click **New ruleset** → **New branch ruleset**.
3. Set:
   - **Ruleset name**: `aislop code quality scan`
   - **Enforcement status**: `Active`
   - **Bypass list**: leave empty
   - **Target repositories**: `All repositories`
   - **Target branches**: `Default branch` (and `master` if you have
     repositories still using that name).
4. Under **Rules**, enable **Require workflows to pass before merging**
   and click **Add workflow**:
   - **Repository**: `lfreleng-actions/.github`
   - **Workflow file path**: `.github/workflows/aislop.yaml`
   - **Ref**: `main`
5. The `any` gate level and `ratchet` mode are the defaults, so the
   check blocks a merge whenever a pull request adds a finding of any
   severity to its changed files once you enable **Require workflows
   to pass before merging**. To report without blocking first, either
   leave **Do not require workflows to pass before merging**
   *checked* or set the `AISLOP_GATE_LEVEL` organisation variable to
   `off`; `high` counts high severity alone, `all` also blocks a
   score drop, and `AISLOP_GATE_MODE` = `absolute` blocks on every
   finding in the changed files, pre-existing or not.
6. Click **Create**.

After saving, every pull request opened in the organisation will
trigger an aislop run sourced from `lfreleng-actions/.github`. The
checks appear in PRs as `AI Slop Scan 🧹 / Audit changes`.

### Organisation-wide aislop SARIF publisher

The `aislop.yaml` check runs on `pull_request` events and scans
changed files alone, so it never populates a repository's
**default-branch**
code scanning. The `aislop-sarif-publish.yaml` workflow closes that
gap. On a daily schedule (`0 7 * * *`, 07:00 UTC — offset from the
zizmor publisher at 06:00) it:

1. Enumerates the in-scope repositories for the target organisation
   (via the shared
   [`repo-discovery.yaml`](.github/workflows/repo-discovery.yaml)
   reusable workflow — **the same discovery the zizmor publisher
   uses**, so the two scanners always cover the same repository
   selection).
2. Applies the [repository scope policy](#repository-scope-policy) from
   [`.github/scan-scope.json`](.github/scan-scope.json), plus any
   patterns from the `AISLOP_SCAN_INCLUDE` / `AISLOP_SCAN_EXCLUDE`
   variables.
3. Checks out each repository at its default branch, runs a
   **full-repository** scan with
   [`aislop-scan-action`](https://github.com/lfreleng-actions/aislop-scan-action),
   and uploads the SARIF to that
   repository's code scanning via `POST /code-scanning/sarifs` against
   the **default-branch HEAD**. Findings appear in each repository's
   **Security → Code scanning** tab under the `aislop` tool.
   Every result first gains a content-based fingerprint; see
   [SARIF alert fingerprints](#sarif-alert-fingerprints).
4. Aggregates per-repository score metrics into a ranked, worst-first
   table in the run's step summary, answering "which repositories have
   the biggest problems?" at a glance. A **Coverage** column marks
   repositories whose scan ran with reduced coverage (an audit or
   analyzer could not run, or an engine binary was missing), and the
   summary counts them up front, so a bad day at the npm registry
   reads as one infrastructure event rather than as a wave of newly
   clean repositories.

When a **scheduled** run under `lfreleng-actions` fails or a
maintainer cancels it, the workflow posts a Slack alert to
`#releng-scm` (reusing the `SLACK_BOT_TOKEN` secret and
`SLACK_CHANNEL_ID` variable documented under
[Slack Setup](#slack-setup)), so a silent daily breakage never slips
past the team. Manual `workflow_dispatch` runs stay quiet, since a
maintainer already watches those, and a fork skips the schedule.

#### Publisher token

Writing code-scanning results to *other* repositories is beyond what
the default `GITHUB_TOKEN` can do, so the workflow needs a dedicated
PAT in the **`AISLOP_SARIF_PAT`** repository secret. The aislop and
zizmor publishers use separately scoped credentials by design — they
do not share secrets. A
**classic PAT** needs the scopes `repo`, `read:org` and
`security_events`; a fine-grained PAT scoped to the organisation needs
Contents read, Metadata read, and Code scanning alerts **write**.

#### Manual dispatch

**Run workflow** also triggers the workflow on demand, with the same
three optional inputs as the zizmor publisher (`org`, `repo`, and
`token`); see
[Manual dispatch inputs](#manual-dispatch-inputs) above for their
semantics. The `token` input falls back to the `AISLOP_SARIF_PAT`
secret when blank.

### Organisation-wide linting

pre-commit.ci has grown slow and has at times stopped processing jobs.
The `linting.yaml` workflow replaces it: a thin caller of the
`linting.yaml` reusable workflow in
[generic-workflows](https://github.com/lfreleng-actions/generic-workflows)
(see its `docs/linting.md`), pinned by commit SHA so Dependabot bumps
it, and run on every pull request through an organisation ruleset.
Repositories then move off pre-commit.ci in batches.

#### Hook selection

On the organisation ruleset, variables set on the organisation or
overridden per repository select the hooks a run covers. A thin
caller's inputs take precedence over the corresponding variables.

<!-- markdownlint-disable MD013 -->

| Variable             | Value                  | Effect                                                          |
| -------------------- | ---------------------- | --------------------------------------------------------------- |
| `LINTING_MODE`       | unset, `all`, or other | Runs every hook (the default)                                   |
| `LINTING_MODE`       | `ci-skipped`           | Runs hooks listed under `ci.skip`                               |
| `LINTING_SKIP_HOOKS` | hook ids               | Leaves those hooks out when another CI job already runs them    |

<!-- markdownlint-enable MD013 -->

Variables do not reach pull requests from forks, so fork contributions
use the default and run every hook unless a thin caller passes inputs.
An unrecognised mode also runs every hook, so a typo costs duplicated
work rather than a green check over fewer hooks. A non-empty `hooks`
selection takes precedence over `mode`.

All mode reports `Linting / Lint plan` and
`Linting / Lint: lint-all`. In `ci-skipped` mode or when a caller sets
`hooks`, the reusable names per-hook checks `Lint: <hook>`. A
repository with nothing to lint, such as one without a
`.pre-commit-config.yaml`, gets a fast green exit.

The reusable **fails** a run whose `ci.skip` names a hook the
configuration does not define. Remove a hook and its `ci.skip` entry in
the same change.

#### Calling from a repository

A thin caller can select the mode or hooks, exclude hooks, set
the timeout, or opt in to commit-message checks:

<!-- markdownlint-disable MD013 -->

```yaml
name: Linting
on:
  pull_request:
jobs:
  linting:
    uses: lfreleng-actions/.github/.github/workflows/linting.yaml@<commit sha>  # <tag>
    with:
      mode: ci-skipped
      hooks: check-yaml trailing-whitespace gitlint
      commit_range: '${{ github.event.pull_request.base.sha }}..${{ github.event.pull_request.head.sha }}'
```

<!-- markdownlint-enable MD013 -->

`hooks` takes precedence over `mode`; `skip_hooks` leaves out selected
hooks, and `timeout_minutes` defaults to 30. Commit-message checking is
off by default because Dependabot commits lack the sign-off required by
gitlint. A repository included in the organisation ruleset and running
its own caller runs linting twice.

#### Enabling linting org-wide

<!-- Step 3 quotes GitHub's label for the enforcement status, which
write-good flags; the empty comment inside it stops that and does not
render. -->

Configure `linting.yaml` as a *required workflow* via an organisation
ruleset, mirroring the zizmor audit and aislop scan:

1. Go to **Organisation settings** → [**Repository →
   Rulesets**][org-rulesets] (you must be an organisation owner).
2. Click **New ruleset** → **New branch ruleset**.
3. Set:
   - **Ruleset name**: `pre-commit linting`
   - **Enforcement status**: **Eval<!-- -->uate**
   - **Bypass list**: leave empty
   - **Target repositories**: `All repositories`
   - **Target branches**: `Default branch`
4. Under **Rules**, enable **Require workflows to pass before merging**
   and click **Add workflow**:
   - **Repository**: `lfreleng-actions/.github`
   - **Workflow file path**: `.github/workflows/linting.yaml`
   - **Ref**: `main`
5. Click **Create**.

In that status the workflow runs on every pull request and GitHub
records each outcome in **Rule Insights**, but the ruleset blocks no
merge. A pull request whose run passed stays mergeable when the ruleset
later turns **Active**. The checks appear in PRs as `Linting / Lint
plan` and `Linting / Lint: <hook>`, one per hook.

Watch for two effects during the rollout:

- **Fork pull requests**, bot pull requests from `lfreleng-bot-forks`
  among them, run without the workflow token. `gha-workflow-linter`
  then shares the unauthenticated GitHub API rate limit and can fail
  when it runs out.
- **Repositories with their own `linting.yaml` caller**
  (`gerrit-docker-k8s`, `github-code-monkey-bot`,
  `tailscale-openstack-bastion-action`) run the hooks twice until the
  local caller goes.

#### Migrating a repository off pre-commit.ci

1. Confirm `prek run --all-files` passes on the default branch.
2. Check the effective `LINTING_MODE`, including organisation and
   repository variables. When the effective mode is `ci-skipped`, set
   a repository override to `all`, or change the value at its source;
   do not remove a repository override while an organisation variable
   would restore `ci-skipped`.
3. Remove the repository from the pre-commit.ci app's repository
   access.
4. Delete any local caller of the linting reusable workflow.

Setting `LINTING_MODE=all` is not needed when the effective mode
already defaults to all hooks. Use Dependabot's `pre-commit` package
ecosystem to replace pre-commit.ci's weekly autoupdate pull requests.

Under `all` the workflow ignores the `ci:` block of
`.pre-commit-config.yaml`, so leaving it in place does no harm.

### Organisation-wide fuzz SARIF publisher

The `fuzz-sarif-publish.yaml` workflow fuzzes the Python fuzz harnesses
the organisation's repositories carry and publishes what fails to each
repository's **default-branch** code scanning under the tool name
`fuzz`, category `fuzz`. It runs daily at 08:00 UTC (`0 8 * * *`),
after the aislop publisher.

The local `fuzz_log.py` and `fuzz_handover.py` harnesses exercise log
classification and run-record validation; run either from the root with
`uv run --with atheris python .github/scripts/tests/<harness> -runs=1000`.

Unlike the zizmor and aislop publishers, which read a repository, a
fuzzer **executes** the repository and everything it depends on. So
the token never shares a job with fuzzed code:

<!-- markdownlint-disable MD013 -->

| Job                                     | Trust         | Holds                                  | Does                                                                                                                                                                                               |
| --------------------------------------- | ------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Discover, Find fuzz harnesses           | Trusted       | The discovery token                    | Applies the shared scope, then fetches each default-branch head with git and keeps the repositories carrying at least one harness. Records that commit and the harness paths, and executes nothing |
| Restore saved state, one per repository | **Untrusted** | Nothing                                | Restores the saved state and evidence binding from the cache and hands them to the fuzz job as one artifact                                                                                        |
| Fuzz, one per repository                | **Untrusted** | Nothing                                | Installs, replays saved failures, fuzzes, hands over logs and failing inputs as one artifact                                                                                                       |
| Publish, one per repository             | Trusted       | `FUZZ_SARIF_PAT`, `FUZZ_EVIDENCE_KEY`  | Builds SARIF from the handover, fingerprints, stamps, uploads, waits, signs which input reproduced each result                                                                                     |
| Summarise                               | Trusted       | Nothing beyond the Slack alert's token | Renders the organisation table; alerts on a failed scheduled run                                                                                                                                   |

<!-- markdownlint-enable MD013 -->

The publish job treats the handover as hostile data: it executes,
imports and sources nothing from it or from the target checkout, and
takes it by the artifact ID its own fuzz job reported, never by name.
When the handover is missing, incomplete or fails validation it
uploads nothing and fails; absence never reads as clean. A harness
finding a failure is data, not a job failure.

Code scanning closes an alert when the latest upload in its category
stops reporting it, and a fuzzer does not find the same failure twice
on demand. So the fuzz job saves each failing input and **replays** it
first on the next run: an alert closes when its input passes, and not
before.

For each harness, in path order, the fuzz job:

1. Replays every saved failing input with
   `python <harness> -timeout=10 -rss_limit_mb=2048 <file>`. Exit 0
   means fixed: it names each way the input has failed, letting those
   alerts close, and keeps the input aside, replaying it and naming
   those ways again on each run, until a publication acknowledges it
   (see [Saved fuzz state](#saved-fuzz-state)). Otherwise it keeps the
   input; one that
   now fails another way still reports each way it failed before, and
   those alerts stay open until it passes. A replay that cannot start
   the harness, or overruns its wall-clock limit, gives no verdict, so
   the publish job refuses that handover and uploads nothing rather
   than close the input's alert.
2. Fuzzes from the saved corpus for the harness's share of the budget,
   and saves each new `crash-`, `timeout-` or `oom-` input, unless a
   saved input already fails the same way. When it has no room for a
   new kind of failure, because the harness already holds 20 saved
   inputs, the input is over 1 MiB or its SHA-1 already names a saved
   input, or a saved input has failed in
   more than 4 ways, the fuzz job hands nothing over and fails: a
   result published without its input could later close with no
   replay.
3. Bounds the corpus, minimising it with libFuzzer's merge, or starting
   afresh, past 4000 files or 32 MiB.

Each harness fuzzes for `fuzz_seconds` (300 by default), shared out
evenly when a repository's harnesses would otherwise fuzz for more
than 45 minutes in total. A wall-clock limit surrounds every process;
one that overruns it counts as a harness that did not run.

Each defect becomes one result at level `error`, whatever the count of
inputs that reach it:

<!-- markdownlint-disable MD013 -->

| Failure                     | Rule ID                   | Location                                                        |
| --------------------------- | ------------------------- | --------------------------------------------------------------- |
| Uncaught exception          | `fuzz/uncaught-exception` | The deepest frame inside the repository that is not the harness |
| Input over the time limit   | `fuzz/timeout`            | The most recent such frame                                      |
| Input over the memory limit | `fuzz/out-of-memory`      | The harness file                                                |
| Harness did not run         | `fuzz/harness-error`      | The harness file                                                |

<!-- markdownlint-enable MD013 -->

Messages hold fixed wording, the harness path, the exception type and
the function name, and nothing quoted from the fuzz run; a name that
is not a plain dotted identifier becomes `<unknown>`. A file that is
not a file in the checkout, or a line it does not have, falls back to
the harness file. The fuzz job applies the same rules to the location
it saves beside each failing input, against a second checkout that
nothing installs into or runs, so a file the install generates never
becomes the location a later replay names fixed. Each result carries
the harness path, the exception type and the SHA-1 and SHA-256 of the
failing input as properties. Every result but
a harness error needs a handed-over input that reproduces it, or the
publish job refuses the handover. The builder fingerprints each result
itself, from its rule, file and message, rather than from the flagged
line's text: an edit to the failing line keeps the alert open instead
of closing it and opening another. A clean
repository still gets an upload with no results, so "fuzzed and clean"
differs from "not fuzzed".

When a **scheduled** run under `lfreleng-actions` fails or a
maintainer cancels it, the workflow posts a Slack alert as the aislop
publisher does.

#### Fuzz publisher token and variables

The publish jobs and harness discovery need a PAT in the
**`FUZZ_SARIF_PAT`** repository secret, apart from the other
publishers' credentials. It must be a repository secret, not a
`production` environment secret: the workflow passes it to reusable
workflows at the caller level, which cannot read an environment
secret. A fine-grained PAT scoped to the organisation
needs Code scanning alerts **read and write**, Contents read and
Metadata read. Unlike the other publishers, a dispatch input cannot
override it: every job of the run, the fuzz jobs that execute
repository code included, can read the dispatch event and its inputs.
The **`FUZZ_SCAN_INCLUDE`** / **`FUZZ_SCAN_EXCLUDE`**
variables extend the [repository scope policy](#repository-scope-policy)
as the other publishers' variables do.

The publish jobs also need the **`FUZZ_EVIDENCE_KEY`** repository
secret, passed at the caller level like the PAT: at least 32 random
characters, for example the output of `openssl rand -hex 32`. The
publish jobs alone receive it; they sign with it which input reproduced each
published result (see [Saved fuzz state](#saved-fuzz-state)). Without
it every publish job fails. Rotating it invalidates every binding, so
until each repository's next processed upload a run that needs to close
a fixed alert uploads nothing for it, and its publish job fails.

#### Fuzz publisher manual dispatch

**Run workflow** takes the zizmor publisher's `org` and `repo` inputs
(see [Manual dispatch inputs](#manual-dispatch-inputs)), with no
`token` input, and two more:

- **`fuzz_seconds`** — seconds to fuzz each harness, 300 by default,
  shared out as above. It must be a positive whole number; the
  **Check dispatch inputs** job refuses any other value before any
  repository job starts.
- **`dry_run`** — upload nothing and save no state; the run attaches
  each repository's SARIF as an artifact instead. Dispatch one on a
  repository before its first scheduled run.

#### Saved fuzz state

The fuzz job keeps each repository's state in the Actions cache of
this repository, under a key naming the organisation, the repository
and the run, restored by the newest key for that repository. Per
harness it holds the corpus and at most 20 saved failing inputs of at
most 1 MiB each. Its limits:

- **It can disappear.** GitHub evicts cache entries unused for seven
  days, and evicts the oldest when the repository passes its cache
  quota. A repository that loses its state loses the inputs that kept
  its alerts open. Beside each saved input the state records each way
  it has failed. While the repository has an open `fuzz` alert that the
  run neither reports nor shows fixed by a passing replay, the
  publisher uploads nothing for it and fails its publish job, after
  writing the summary, rather than close that alert without evidence;
  on a scheduled run the Slack alert then reports it. This covers a
  lost state, a restore of a state older than the last one published,
  and saved inputs a run discards. A harness-error alert needs no
  input and closes once its harness runs, unless the run restored no
  state. When a run
  reproduces such an alert and saves its input, the run whose replay
  of that input passes may close it. A maintainer who accepts the loss
  closes or dismisses those alerts by hand.
- **A passing input waits for publication.** A saved input whose replay
  passes stays in the state, and counts against the 20, until code
  scanning has processed an upload that left its alerts out. The
  publish job then saves a publication record under the key of the
  state its run saved, and the next fuzz job, finding the record for
  the state it restores, drops those inputs. Until then each run
  replays them and names their alerts fixed again, so a failed upload,
  or one the evidence check withholds, loses no evidence.
- **The fuzz job checks each save.** The cache's save step succeeds
  even when its upload fails, so the fuzz job then looks its key up
  and fails when the cache lacks it; the publisher uploads nothing for
  that run.
- **Nobody can trust it.** The fuzz job that writes it runs the
  repository's code, and holds the run's Actions runtime token, which
  can write any cache entry of this repository. So each fuzz job
  bounds what it restores (100 000 files, 1 GiB), drops anything but
  plain files and directories, and drops the state of any harness it
  will not run. No job but a fuzz job, which holds nothing, reads it.
- **No job that runs anything extracts it.** The cache action extracts
  an archive wherever its member paths point, outside the path it
  restores too, so a forged archive could replace the fuzz tools, a
  harness or an action and fake a passing replay. A separate restore
  job, which holds nothing and runs no script, restores the state and
  the evidence binding and hands them on as an artifact. The fuzz job
  downloads that artifact by the ID the restore job reported, into a
  directory of its own, and reads it as data; every other cache
  restore step is a lookup.
- **A fixed claim needs a signed binding.** Any fuzz job of the run,
  whatever repository it fuzzes, can write another repository's state,
  and so could pair a harmless input with that repository's alert.
  After code scanning processes an upload, the publish job signs, under
  `FUZZ_EVIDENCE_KEY`, a binding of the repository, the upload's SARIF
  ID and each reported result's rule, path and message with the
  SHA-256 of its input, and saves it in the cache. It never binds the
  SHA-1 libFuzzer names inputs by, since a chosen SHA-1 collision could
  swap a passing input for the bound one. The next run's restore job
  restores the binding and its fuzz job hands it over unread; the
  publish job, which restores no cache, rejects it unless the
  signature matches and the SARIF ID is
  the repository's latest `fuzz` analysis. A passing replay shows an
  alert fixed when its input is the one the binding ties to that
  alert, and not otherwise. A forged, lost, evicted or stale binding
  proves nothing, so the evidence check withholds the upload, as for a
  lost state. A failing replay also reports each earlier way its input
  failed, which the state alone records; the binding ties such an alert
  to that input when the previous binding already did, and not
  otherwise, so a poisoned state cannot attach an alert to an input
  that fails another way.
- **It follows the harness path.** Renaming or moving a harness starts
  its state afresh, and the alerts its old saved inputs held block
  uploads as above.
- **A dry run saves nothing**, so it neither advances nor spoils the
  state the next scheduled run restores.

#### Harness contract, version 1 (Python)

<!-- This contract quotes issue #373 word for word, as harness issues
across the organisation quote it. The empty comments stop write-good
flagging two phrases and do not render. -->

1. **Discovery.** A harness is a tracked `.py` file with a line containing
   `import atheris`. OpenSSF Scorecard and the central job both find harnesses
   by that text, so it appears in harness files and in no other `.py` file,
   comments and strings included.
2. **Invocation.** The central job runs a harness from the repository root, on
   Linux x86_64 with CPython 3.13:
   - `python <harness> [libFuzzer options] [directory ...]` fuzzes. libFuzzer
     writes the inputs it keeps to the first directory.
   - `python <harness> [libFuzzer options] <file> [<file> ...]` runs each named
     input once and exits.

   The harness puts whatever it imports on `sys.path` itself.
3. **Seeds.** Unless an argument names an existing file, the harness appends a
   directory holding its seed inputs after any directories it
   <!-- -->was <!-- -->given. Run with no arguments, it fuzzes from its seeds.
4. **Verdict.** An input that breaks the contract under test raises out of the
   fuzzed function, and the process exits non-zero. A run in which every input
   held exits 0. The verdict depends on the input alone: no clock, randomness,
   network, credential or environment variable, and no file outside a temporary
   directory.
5. **Limits.** Each input finishes within 10 seconds and 2 GiB of memory.
   libFuzzer sizes the inputs it generates from the largest seed, so a target
   that needs long inputs carries a seed that long.
6. **Imports.** The standard library, the repository's own code, the packages
   `uv sync --frozen` installs from the repository's `uv.lock`, and `atheris`. A
   repository without `uv.lock` gets the first two and `atheris`.
7. **Without Atheris.** `import atheris` sits inside the function that starts
   fuzzing, so the module imports on any platform. The check
   being <!-- -->fuzzed is a plain function, and the repository's unit suite
   runs every seed through it.
8. **Nothing else.** The repository carries no fuzz workflow, no Atheris pin and
   no Dependabot entry for one. The central job brings its own pinned Atheris.

The central job's Atheris pin lives, hash-pinned and bumped by
Dependabot, in
[`.github/fuzz/requirements.txt`](.github/fuzz/requirements.txt).

#### Harness contract, version 1 (Go)

1. **Discovery.** A target is a function declared on a line matching
   `^func Fuzz[A-Z][A-Za-z0-9_]*\([A-Za-z0-9_]+ \*testing\.F\)` (Scorecard's
   form, as POSIX ERE) in a tracked regular file (mode `100644` or `100755`)
   named `*_test.go` at the default-branch head. Every path segment matches
   `[A-Za-z0-9_.][A-Za-z0-9_.-]*`; none is `.`, `..`, `testdata` or `vendor`,
   or starts with `.` or `_`. The root holds a tracked `go.mod`, and no
   directory between the root and the file holds another. Function names are
   unique per directory, and the declaration text appears at the start of no
   other `_test.go` line. A target's identity is
   `<file>:<Function>` (`pkg/constraint/maven_test.go:FuzzMavenRange`); its
   package is the file's directory.
2. **Invocation.** The central job runs targets on Linux x86_64.
   `actions/setup-go` resolves the Go version from the root `go.mod`. It sets
   `GOTOOLCHAIN=local`, `GOWORK=off`, `GOFLAGS=-mod=readonly`,
   `CGO_ENABLED=0`, `GOENV=off` and `GOPROXY=off` after downloading modules.
   It sets no build tags and does not use `-trimpath`.
   From `<package dir>` (or the repository root for `.`), run:
   - Fuzz:

     ```sh
     go test -run='^$' -fuzz='^FuzzXxx$' -fuzztime=<n>s \
       -fuzzminimizetime=30s -parallel=1 -vet=off \
       -exec='prlimit --as=2147483648 --' .
     ```

   - Replay one input placed at
     `<package dir>/testdata/fuzz/FuzzXxx/<sha1>`:

     ```sh
     go test -run='^FuzzXxx$/^<sha1>$' -count=1 -v -vet=off \
       -timeout=10s -exec='prlimit --as=2147483648 --' .
     ```

3. **Seeds.** The `f.Add` values and the `go test fuzz v1` files in
   `<package dir>/testdata/fuzz/FuzzXxx/`. All pass under the repository's own
   `go test ./...`; a failing seed produces `fuzz/harness-error`.
4. **Verdict.** A contract-breaking input panics or calls `t.Error`/`t.Fatal`;
   `t.Skip` passes. The verdict depends on the input alone: no clock,
   randomness, network, credential, environment variable or file outside
   `t.TempDir()`, and no `os.Exit`.
5. **Limits.** 10 seconds per input, setup before `f.Fuzz` included, and 2 GiB.
   Go's fuzz worker aborts an input after 10 seconds itself; a replay uses
   `-timeout=10s`.
6. **Imports.** Use the standard library, the module's own packages and
   dependencies from `go.mod`/`go.sum`. Download them from
   `proxy.golang.org` and verify against `sum.golang.org`. Do not use cgo,
   `vendor/` or `go.work`.
7. **Nothing else.** No fuzz workflow, tool pin or Dependabot entry for one.

### SARIF alert fingerprints

The publishers upload through the code-scanning REST API, which, unlike
`github/codeql-action/upload-sarif`, computes no `partialFingerprints`.
Without one, code scanning matches an alert by file and line alone, so
an edit that moves a finding closes its alert, dismissal included, and
opens a new one.

Before the category stamp, each publish job runs
[`.github/scripts/sarif_fingerprint.py`](.github/scripts/sarif_fingerprint.py)
over the SARIF. It gives every result that lacks one a
`lfrelengContentHash/v1` fingerprint hashed from the rule ID, the file
path, the flagged line's text read from the checkout with whitespace
collapsed, the finding's subject, and an ordinal among identical
findings in that file. The subject keeps distinct findings of one rule
on one line apart whatever their order. aislop's
`security/vulnerable-dependency` takes the package name, as the
findings ratchet counts it; every other rule takes the message text
with each standalone numeral masked, so a count, limit or line number
quoted in a message does not re-key the finding, while digits inside a
name, such as the selector `.a1`, still tell findings apart. A result
with no readable line hashes its subject without the line text. Line
numbers never enter the hash, so an alert and its triage follow the
finding when lines above it change. Editing the flagged line itself,
or a scanner rewording a message beyond its numerals, yields a new
alert. Fingerprints a scanner emits stay untouched, as the fuzz
builder's do, and the upload fails if any result lacks the new key.

Alerts uploaded before fingerprinting carry none, so the first upload
with fingerprints may close them and open fresh ones once; redo those
dismissals once. Changing the hash inputs re-keys every alert the same
way, so treat that like a category change.

### Repository scope policy

The `zizmor-sarif-publish.yaml`, `aislop-sarif-publish.yaml` and
`fuzz-sarif-publish.yaml` workflows read their scope (through the shared
[`repo-discovery.yaml`](.github/workflows/repo-discovery.yaml)
reusable workflow) from
[`.github/scan-scope.json`](.github/scan-scope.json), keyed
by organisation. Each organisation provides four boolean scan toggles and
two **glob** pattern lists:

```json
{
  "organisations": {
    "example-org": {
      "scan_archived": false,
      "scan_forks": false,
      "scan_templates": true,
      "scan_private": false,
      "include": [],
      "exclude": ["*-sandbox"]
    }
  }
}
```

#### Scan toggles

The toggles opt extra repository categories into the scan. Each defaults to
`false`, so a bare configuration scans normal, active, public, first-party
repositories.

| Toggle           | When `true`                     |
| ---------------- | ------------------------------- |
| `scan_archived`  | also scan archived repositories |
| `scan_forks`     | also scan forks                 |
| `scan_templates` | also scan template repositories |
| `scan_private`   | also scan private repositories  |

The workflow skips a repository when one of its categories has the matching
toggle off. It also skips disabled repositories, because GitHub blocks
their checkout.

#### Name patterns

After the toggles, `include`/`exclude` globs filter by repository name:

- **Case-insensitive globs** — patterns support `*` (any run), `?` (one
  character), and `[..]` character classes; a pattern with no wildcards is
  an exact name. Separator-aware patterns such as `*[-_./]test[-_./]*`
  match a `test` path *segment* without catching names like `latest` or
  `attestation`.
- **`exclude`** — drops a repository whose name matches any exclude
  pattern.
- **`include`** — acts as an allow-list: a non-empty list keeps the
  repositories matching at least one include pattern (`exclude` still
  removes matches afterwards). An empty `include` list keeps every
  repository.

#### Run-time pattern variables

Two optional repository variables extend the policy without editing the
JSON, using the same glob syntax (values separated by commas, spaces, or
newlines):

- **`ZIZMOR_SCAN_INCLUDE`** — extra `include` (allow-list) patterns.
- **`ZIZMOR_SCAN_EXCLUDE`** — extra `exclude` patterns.

The `aislop-sarif-publish.yaml` workflow honours the analogous
**`AISLOP_SCAN_INCLUDE`** / **`AISLOP_SCAN_EXCLUDE`** variables, and
`fuzz-sarif-publish.yaml` the **`FUZZ_SCAN_INCLUDE`** /
**`FUZZ_SCAN_EXCLUDE`** variables, so the scanners can diverge at run
time without editing the shared JSON.

The workflow merges the variable patterns with the organisation's JSON
lists before matching.

A caller with a standing scope of its own passes it as
`default-include`: the same glob syntax, which discovery applies when
the run names no repository and drops when it names one, so a named
repository outside that scope is still swept. A blank
`default-include` adds no pattern, so the run keeps every repository
the scan toggles and exclude globs allow. The allow-list bump sweep
passes its `ALLOW_LIST_BUMP_INCLUDE` variable here, which is unset by
default. Discovery makes the decision after splitting the names, so
input consisting of separators counts as naming nothing and keeps the
default, rather than lifting it and widening the run.

### Allow-list bump sweep

Repositories across the organisation pin the `step-security/harden-runner`
egress allow-list with a custom `uses:`-style coordinate consumed by
[`harden-runner-block-action`][hrba]:

[hrba]: https://github.com/lfreleng-actions/harden-runner-block-action

<!-- markdownlint-disable MD013 -->

```yaml
config: '@18d9c4446bea555d0783e850f6d295f844fe8f67'  # v0.1.1
```

<!-- markdownlint-enable MD013 -->

Because these are values of `config:` and `default:` keys rather than
`uses:` references, Dependabot cannot see them and they drift. A stale
pin gives no warning: it omits newly allow-listed endpoints, so
block-mode jobs fail later with confusing `ECONNREFUSED` errors against hosts added
to the allow-list weeks earlier.

Every Monday, `allow-list-bump.yaml` enumerates the in-scope
repositories, clones them side by side, runs [`gha-workflow-linter`][linter]
once across the whole set with `--multi-repo --allow-list update`, and
opens a pull request wherever a pin moved. A Slack digest links every
pull request, spread across up to ten message sections to stay within
Slack's limits; when the list needs more, the digest gives the number
of repositories it leaves out. The run's job summary always lists
them all. A run outside `lfreleng-actions` never sends the digest (see
[Slack Setup](#slack-setup)).

One sweep rather than a job per repository: a single hardened runner,
one toolchain install and one linter process cover every repository,
and the job that produces the digest also sends it, rather than
passing it between jobs as artefacts. A multi-repository run also
shares one resolution cache, so the sweep costs one lookup of the
allow-list host rather than one per repository.

[linter]: https://github.com/lfreleng-actions/gha-workflow-linter

#### Scope

The scheduled sweep covers **every repository discovery returns** for
the organisation: the `.github/scan-scope.json` policy, less the
`ALLOW_LIST_BUMP_EXCLUDE` globs. A repository with no pins costs one
clone and nothing more. The sweep once covered the `*-workflows`
family and `central-publish-action` alone, on the view that a stale pin
elsewhere did little harm. That stopped holding when repositories
outside the family whose test jobs install packages with `apt` sat on
a release of the list that predates the package mirror endpoint, and a
build broke for want of it. Dependabot cannot see these pins, so
nothing but the sweep moves them.

The optional `ALLOW_LIST_BUMP_INCLUDE` variable holds the standing
scope as include globs, the pattern the SARIF publishers use. Unset,
it leaves the sweep covering everything above; set, it narrows the
sweep to the repositories its globs match, so a maintainer can stage
or restrict the scope without a pull request.

A manual run serves the other case: selective updates to repositories
an operator names. The `repo` input takes repository names (commas,
spaces or newlines; the
[list-splitter-action](https://github.com/lfreleng-actions/list-splitter-action)
in discovery validates and deduplicates them), and the sweep then
covers those repositories and no others, inside the standing scope or
not. Discovery reports every name it cannot read before it fails, so a
list with two typos needs one corrected re-run. To adjust the scope
for one run instead, leave `repo` blank and supply `extra-include`
globs. Any include pattern turns the include list into an allow-list:
with `ALLOW_LIST_BUMP_INCLUDE` set the globs add to it, and with it
unset they narrow the run to the repositories they match. A manual
run may also set `linter-version` to try a newer linter release on
that run alone (see Behaviour). The `ALLOW_LIST_BUMP_EXCLUDE`
variable removes repositories from every run, named or not, and
discovery warns about each named repository it removes.

#### Behaviour

- Runs with `--action-calls off`, so the action-call check does not
  run at all and each pull request carries a diff confined to
  allow-list pins. Action version bumps belong to Dependabot, and
  mixing them makes the change harder to review and harder to revert.
  The sweep reads the allow-list section of the linter's report alone;
  measured across 146 repositories with a cold cache, skipping the
  check cut the linter's wall time from 8 min 29 s to 1 min 12 s and
  left that section of every report unchanged.
- The pinned reference and its version comment change, and nothing
  else: quoting style, spacing and comment position all survive.
- Every pin moves to the newest release of its host, with no cooldown.
  Repositories in scope set a seven-day Dependabot cooldown for
  their action calls, and the linter would apply it to these pins
  too, so the sweep passes `--cooldown 0`. The allow-list grows far
  more often than it shrinks, an addition grants an endpoint and takes
  nothing away, and each change passes review and the block-mode
  probe in this repository before anyone tags it, so holding a release
  back for a week serves nothing and delays the fix for a broken
  build. The sweep rewrites allow-list pins and nothing else, so the
  override governs nothing else. Dropping the cooldown also lets the
  linter keep its resolution cache across the sweep, which a cooldown
  made it bypass.
- The sweep leaves alone any pin carrying an `allow-list-pin-ok`
  directive.
- Each repository carries at most one sweep pull request, on a fixed
  `chore/allow-list-bump` branch. A newer release supersedes the open
  proposal in place rather than opening a second one beside it. A
  re-run leaves the branch untouched when the open pull request already
  carries the identical change, so an unreviewed pull request does not
  reset its own review state every week; it rewrites the branch when
  the target version moves or a pin appears that the proposal does not
  yet cover. The comparison spans the files the pull request already
  changes and the files this run rewrites, matching the two sets and
  then their contents, so a commit merged into the default branch for
  unrelated reasons does not force a rewrite. It looks at file contents
  alone, so a hand-edited title or a description that has fallen out of
  step gets put right without a commit. Comparing the description folds
  out the link to the sweep run that last touched it, which would
  otherwise differ every week.
- Each rewrite builds its commit on a staging ref at the default branch
  and then moves the proposal branch onto it. The proposal branch must
  never point at the default branch, even for an instant, because
  GitHub closes a pull request the moment head and base coincide,
  taking its number, review threads and approvals with it. Building on
  the default branch also keeps a workflow added there since the
  proposal opened from landing as an add/add conflict, and keeps an
  unrelated edit to a proposed file out of the diff under review.
- The default branch can move while the sweep runs, between taking the
  checkouts and writing. Each proposal builds on where that branch now
  stands, not where the checkout found it. Where it moved under a file
  the sweep rewrites, the checkout no longer describes that file and
  any proposal from it would revert whatever landed, so the sweep
  leaves that repository for the next run — whose checkout includes the
  change — and names it in the run and the digest. Retiring a proposal
  waits on any movement at all, since it rests entirely on the checkout
  showing nothing to do and no later run can reopen what it closes.
- A proposal that no longer changes anything gets retired. When the
  default branch reaches the selected release by some other route, or
  its pins already sit ahead of it, the sweep closes the open pull
  request, deletes the branch and says so in the digest, rather than
  leaving a no-op sitting in the review queue. A repository that has
  removed its last workflow counts here too: the linter then reports a
  clean result with no findings, and its proposal has nothing left to
  propose. A repository whose allow-list host would not resolve gets
  nothing done to it: with the host unknown, "nothing to fix" and
  "could not look" are indistinguishable, and the run fails rather than
  acting on the difference.
- A stale pin the linter can see but cannot rewrite — one inside a
  multi-line scalar, for instance — leaves the repository neither
  current nor fixable. The sweep names it in the run and in the digest
  and leaves every proposal alone, rather than retiring a pull request
  in a repository that is still stale. Where such a repository already
  carries an open proposal, the digest links and counts it as open, and
  notes what still needs doing by hand.
- Nearly every repository pins one allow-list host, and the pull
  request title names the release it moves to. A repository pinning
  more than one resolves more than one release, so naming a single
  version would describe part of the change as though it were the
  whole. Those pull requests carry a title without a version, list
  every host and its release in the body and the commit message, and
  the run warns that it found more than one.
- Pull requests come from the sweep's own `lf-releng-allow-list-bot`
  GitHub App, not from a maintainer. Code review is mandatory across
  the organisation and nobody may approve their own work, so a sweep
  raising pull requests as a person would produce changes that person
  could not merge.
- Commits reach the branch through the GitHub API rather than a push, so
  GitHub signs them. The default branch of every repository in scope
  carries a `required_signatures` rule, which an unverified commit
  would fail.
- A `dry-run` dispatch input reports what would change without opening
  anything. It needs no bot credential: the credential check warns
  about a missing one instead of failing the run, the sweep mints no
  token, and the reads the step still makes go through the ephemeral
  token.
- The linter installs from `uv.lock`, through the `sweep` dependency
  group in this repository's `pyproject.toml`, matching the
  commit-pinned actions around it. The job checks out those two files
  and nothing else, without credentials, and installs with
  `uv sync --locked`, so a lock out of step with `pyproject.toml` fails
  the run rather than re-resolving. An unpinned install would let one
  bad release reach every repository in the sweep at once, and pinning
  the top-level package alone would leave its dependencies to resolve
  afresh on every run; the lock fixes the whole tree by hash.
  Dependabot proposes the bump when the linter releases. The other
  dependencies keep the seven-day cooldown; the linter sits outside it,
  since this organisation reviews its releases and the sweep exists to
  run a new release the week it ships.
- A `linter-version` dispatch input overrides the lock for one run, so
  an operator can try a new linter release against the repositories
  named in `repo` before anyone moves the lock. That run installs the
  release unlocked by design, with its dependencies resolved afresh,
  since the lock cannot hold a release nobody has adopted yet. It
  accepts a plain release version such as `1.9.0` and fails the job
  on anything else, since the value becomes part of the install
  specifier; blank uses the lock, and the log carries a notice
  whenever an override applies. The schedule always runs the lock.
  The override is an input rather than a repository variable because a
  variable would move the one tool pin in this workflow out of git,
  away from review, CI, diff and blame, and would keep overriding the
  lock until someone removed it.

#### Required configuration

<!-- markdownlint-disable MD013 -->

| Name                         | Kind                  | Purpose                                                                                                                  |
| ---------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `ALLOW_LIST_BOT_CLIENT_ID`   | `production` variable | Client ID of the `lf-releng-allow-list-bot` GitHub App, which serves this sweep alone                                    |
| `ALLOW_LIST_BOT_PRIVATE_KEY` | `production` secret   | Private key (PEM) for that App. The sweep mints a short-lived installation token scoped to the repositories in the sweep |
| `ALLOW_LIST_BUMP_EXCLUDE`    | Variable              | Optional extra exclude globs                                                                                             |
| `ALLOW_LIST_BUMP_INCLUDE`    | Variable              | Optional include globs that narrow the standing scope; unset sweeps every repository in scope                            |
| `SLACK_BOT_TOKEN`            | Secret                | Shared with the other scheduled workflows                                                                                |
| `SLACK_CHANNEL_ID`           | Variable              | Shared with the other scheduled workflows                                                                                |

<!-- markdownlint-enable MD013 -->

The App needs write access to `contents`, `pull requests` and
`workflows` on every repository the sweep covers, and nothing else.
`workflows` matters in its own right: every file the sweep rewrites
lives under `.github/workflows`. Minting the token fails outright when
a repository in scope is missing from the installation. The token
expires after an hour, less than the job's 90-minute timeout, so the
sweep mints it after the clone and the linter, before the writes.

The sweep has an App of its own because of that `workflows` grant. The
organisation's general bot, `lf-releng-general-bot`, holds no such
grant: four repositories hold its key, and any of them could otherwise
rewrite workflows across its installation. This App's key lives in one
place, the `production` environment of this repository, which deploys
from `main` alone, so a workflow on any other branch cannot read it.
The credentials take names of their own rather than the general bot's
`LF_RELENG_BOT_*`: an environment value under that name would override
the organisation variable without a word.

The bot's token writes and does nothing else. Repository discovery and
the linter's own lookups use the ephemeral `GITHUB_TOKEN`: listing an
organisation's public repositories needs no more, and
`.github/scan-scope.json` sets `scan_private` to false. With the
action-call check off, the lookups read public release data for the
hosts the allow-list pins name and nothing else, and a host need not
lie inside the App's repository selection. A cold-cache sweep of 146
repositories measured at most 83 REST calls and at most 5 GraphQL
points, against a limit of 1000 per hour for each. These are upper
bounds: other clients shared the token during the measurement.

All jobs run in the `production` environment, so environment protection
rules can guard the App key and the Slack token.

### Repository Audit Workflow

The `repo-audit.yaml` workflow:

1. Lists all repositories in the organisation via the GitHub API,
   splitting them into active and archived sets
2. Filters out active repositories named in `excluded-repos.json`
3. Parses the profile README for documented repository links
4. Identifies active repositories the README does not document
5. Identifies archived repositories the README still links, including
   any named in `excluded-repos.json`
6. Audits `llms.txt` with
   [`llms_audit.py`](.github/scripts/llms_audit.py): every link into
   this repository must name an existing file and, in a Markdown file,
   an existing heading; every catalogue category of the profile README
   must have a link; and no archived repository may appear by name
7. Posts a summary to the GitHub Actions job output
8. Sends a Slack notification to `#releng-scm` for each kind of
   update that needs attention, when it runs under `lfreleng-actions`.
   Slack rejecting one fails the run, and the others still go out

The `llms.txt` audit cannot judge prose: whether the phrase describing
a category still fits that category's entries is for a maintainer to
check. It reads headings written as plain text, emoji and inline code,
and reports a link to a heading that uses other markup as missing. Run
it from the repository root with
`python3 .github/scripts/llms_audit.py`. The archived-repository check
needs the names in `ARCHIVED_REPOS`, one per line; without that
variable the script skips the check and says so, which is how
`llms-audit.yaml` runs it on pull requests.

The workflow requires:

- **`SLACK_BOT_TOKEN`** — A repository secret containing a Slack bot
  token with `chat:write` permission for the
  `linuxfoundation.slack.com` workspace
- **`SLACK_CHANNEL_ID`** — A repository variable containing the channel
  ID for the `#releng-scm` channel

See the [Slack setup instructions](#slack-setup) below.

### Excluded Repositories

The `excluded-repos.json` file contains a JSON object with an
`excluded` array of repository names (not full paths) to skip
during the audit. Typical exclusions include:

- Forks of upstream actions
- Repositories still at the template/placeholder stage
- Backup or archive directories

To add a new exclusion, edit `excluded-repos.json` and add the
repository name to the `excluded` array.

## Slack Setup

The repository audit workflow, the allow-list DNS check and the
scheduled zizmor / AI slop SARIF publishers send notifications using
the official
[Slack GitHub Action](https://github.com/slackapi/slack-github-action).
They reuse the same `SLACK_BOT_TOKEN` secret and `SLACK_CHANNEL_ID`
variable, and post to `#releng-scm`: the publishers when a scheduled
run fails, and the scheduled DNS check when an allow-list record no
longer resolves or a check does not complete, listing every list it
checked (its pull request runs never post).

Every Slack step sets `errors: true`: a post that Slack rejects fails
its job, where the action's default would log a warning and leave the
job green.

The schedules and the Slack posts run under `lfreleng-actions` alone,
judged by `github.repository_owner`, the account the workflow runs
under, and never by a dispatch's `org` input. A fork of this
repository inherits every scheduled workflow (the Scorecard workflow
included) but none of the credentials, so each job skips a scheduled
run there. A fork can still dispatch any of these workflows to test a
change: the run does its work but skips every Slack step, and says so
in a notice and its step summary. A job that does nothing but post to
Slack, such as a failure alert, does not run at all.

Complete the following one-time setup steps:

### 1. Create a Slack App

1. Go to [api.slack.com/apps](https://api.slack.com/apps) and sign in
   to the `linuxfoundation.slack.com` workspace
2. Click **Create New App** → **From scratch**
3. Name it `LF RelEng GitHub Notifications` (or similar)
4. Select the `linuxfoundation` workspace

### 2. Configure Bot Permissions

1. Navigate to **OAuth & Permissions** in the app settings
2. Under **Bot Token Scopes**, add:
   - `chat:write` — to post messages
   - `chat:write.customize` — to customise the bot name/icon per message
3. Click **Install to Workspace** and authorise the app
4. Copy the **Bot User OAuth Token** (starts with `xoxb-`)

### 3. Invite the Bot to the Channel

In Slack, open the `#releng-scm` channel and run:

```text
/invite @LF RelEng GitHub Notifications
```

### 4. Get the Channel ID

1. In Slack, right-click the `#releng-scm` channel name
2. Select **View channel details**
3. The Channel ID is at the bottom of the details panel (e.g.
   `C0123456789`)

### 5. Configure GitHub Secrets and Variables

In the [`.github` repository settings](https://github.com/lfreleng-actions/.github/settings):

1. Go to **Secrets and variables** → **Actions**
2. Add a **Repository secret**:
   - Name: `SLACK_BOT_TOKEN`
   - Value: the `xoxb-` token from step 2
3. Add a **Repository variable**:
   - Name: `SLACK_CHANNEL_ID`
   - Value: the channel ID from step 4

## Tagging and Releasing Actions

For instructions on tagging and releasing actions in this organisation,
see the
[organisation profile README](profile/README.md#tagging-and-releasing-actions).

## Contributing

Changes to this repository affect all repositories in the organisation.
Please open a pull request and ensure all pre-commit hooks pass before
merging. The repository uses the standard `lfreleng-actions` pre-commit
configuration including yamllint, actionlint, markdownlint, REUSE/SPDX
verification, and GitHub workflow schema validation.
