#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

# Reference implementation of the AGENTS.md AI-slop gate.
#
# Contract
#   aislop-gate.sh <base-ref>   gate the working tree against the merge
#                               base of HEAD and <base-ref>
#   aislop-gate.sh --staged     gate exactly what is staged
#   aislop-gate.sh --changes    gate the working tree against HEAD
#
#   The base-ref and --changes scopes read the working tree and include
#   untracked files, so the file list below adds them: aislop scores a
#   new file before it is staged, and the language check has to see the
#   same files aislop did or it cannot speak for them.
#
#   Passes (exit 0) only when the aislop report carries a `diagnostics`
#   array and that array is empty. Any finding at any severity fails,
#   which is stricter than aislop's own exit code (thresholded on error
#   severity and score). A report without a diagnostics array is a scan
#   that did not run, and fails rather than passing vacuously. When the
#   gated files include Python or Go, the report must show the lint
#   engine ran: a skipped engine means the binary aislop delegates to
#   is absent and the scan under-reports, and an absent status settles
#   nothing. Both fail.
#
#   Where the installed aislop has the `--ruff` switch (0.24.0 and
#   later) the gate passes `--ruff project`, so the Ruff in the
#   project's virtual environment or on PATH scans Python, not aislop's
#   packaged engine: that engine covers a subset of Ruff's rules and
#   reports the rest as a notice, a finding here. With no Ruff to run,
#   such an aislop stops without a report, which fails as a scan that
#   did not run.
#
#   The gate runs aislop with AISLOP_NO_TELEMETRY=1, whatever the
#   caller's environment holds.
#
# Exit status
#   0   clean: diagnostics array present and empty
#   1   findings on the gated files
#   2   scan did not produce a usable report
#   3   lint engine missing for a language in scope
#   64  usage error
#
# The tests under scripts/agents/tests define the contract precisely.

set -euo pipefail

usage() {
  echo 'usage: aislop-gate.sh <base-ref> | --staged | --changes' >&2
  exit 64
}

[ "$#" -eq 1 ] || usage

# -z throughout. With core.quotePath at its default, git C-quotes any
# non-ASCII path, so a plain listing wraps the name in quotes and
# escapes its bytes, leaving the suffix the language check reads no
# longer at the end. NUL-delimited output is unquoted and unambiguous.
scope_files() {
  case "$1" in
    --staged) git diff --cached --name-only -z --diff-filter=ACMR ;;
    --changes)
      git diff --name-only -z --diff-filter=ACMR HEAD
      git ls-files --others --exclude-standard -z
      ;;
    *)
      git diff --name-only -z --diff-filter=ACMR "$1"
      git ls-files --others --exclude-standard -z
      ;;
  esac
}

case "$1" in
  --staged | --changes)
    mode="$1"
    set -- aislop ci "$1"
    ;;
  -*)
    usage
    ;;
  *)
    # aislop hands --base straight to a two-dot `git diff <base>`, so a
    # branch ref that has advanced past the fork point drags in files
    # changed only on the target. Resolve the merge base instead.
    if ! base_sha="$(git merge-base HEAD "$1" 2>/dev/null)"; then
      echo "aislop-gate: cannot resolve merge base of HEAD and '$1'" >&2
      exit 64
    fi
    mode="$base_sha"
    set -- aislop ci --changes --base "$base_sha"
    ;;
esac

report="$(mktemp)"
files="$(mktemp)"
trap 'rm -f "$report" "$files"' EXIT

scope_files "$mode" > "$files"

# aislop reports usage to a third-party analytics host by default, on
# a CI runner too. The gate has no use for that, and a job with
# restricted egress should not have to allow the host.
export AISLOP_NO_TELEMETRY=1

# aislop 0.23.0 began scanning Python with a packaged engine that
# implements a subset of Ruff's rules and reports the rest as a
# ruff/unsupported-rules notice: a finding, on every Python change.
# 0.24.0 added a switch that runs the project's Ruff instead. Earlier
# releases reject the switch, so ask the installed one whether it has
# it. A probe that fails leaves the scan as it was, whatever it printed
# before it failed: only a probe that succeeded is read.
if help="$(aislop ci --help 2>/dev/null)"; then
  case "$help" in
    *--ruff*) set -- "$@" --ruff project ;;
  esac
fi

# aislop's exit code is not the gate: it exits 0 on warning-only
# reports. Capture the report and judge it on its content. The status
# still matters in one direction, handled at the end: a clean report
# from a failed process is a scan that stopped early, not a pass.
status=0
"$@" > "$report" || status=$?

python3 - "$report" "$files" "$status" <<'PY'
import json
import os
import sys

report_path, files_path = sys.argv[1], sys.argv[2]
aislop_status = int(sys.argv[3])


def fail(code, message):
    sys.stderr.write(f"aislop-gate: {message}\n")
    sys.exit(code)


try:
    with open(report_path, encoding="utf-8") as fh:
        report = json.load(fh)
except (OSError, ValueError) as exc:
    fail(2, f"report is not JSON ({exc}); scan did not run")

if not isinstance(report, dict):
    fail(2, "report is not a JSON object; scan did not run")

diagnostics = report.get("diagnostics")
if not isinstance(diagnostics, list):
    error = report.get("error")
    if error:
        sys.stderr.write(f"aislop-gate: aislop reported: {error}\n")
    fail(2, "report carries no diagnostics array; treating this as a failed scan")

with open(files_path, "rb") as fh:
    scoped = [os.fsdecode(name) for name in fh.read().split(b"\0") if name]

needs_engine = [f for f in scoped if f.endswith((".py", ".pyi", ".go"))]
engines = report.get("engines")
lint = engines.get("lint") if isinstance(engines, dict) else None
if needs_engine and (not isinstance(lint, dict) or "skipped" not in lint):
    fail(
        2,
        "report carries no lint-engine status while Python or Go files are"
        " in scope; the gate cannot establish that lint ran",
    )
if needs_engine and lint["skipped"] is not False:
    fail(
        3,
        "lint engine skipped while Python or Go files are in scope;"
        " ruff or golangci-lint is not available to aislop, so the scan"
        " under-reports. Install the engine (see `aislop doctor`) and re-run.",
    )

if diagnostics:
    for d in diagnostics:
        sys.stderr.write(
            "{}:{}:{}: [{}] {} {}\n".format(
                d.get("filePath", "?"),
                d.get("line", "?"),
                d.get("column", "?"),
                d.get("severity", "?"),
                d.get("rule", "?"),
                d.get("message", ""),
            )
        )
    fail(1, f"{len(diagnostics)} finding(s) on gated files")

if aislop_status != 0:
    fail(
        2,
        f"aislop exited {aislop_status} but reported no findings;"
        " treating this as a scan that stopped early",
    )

print(f"aislop-gate: clean ({len(scoped)} file(s) gated)")
PY
