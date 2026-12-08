# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Contract tests for .github/scripts/llms_audit.py.

The checks run against a throwaway checkout holding a small llms.txt
and the files it links. The last tests run the script as the workflow
does and read back what it wrote. The suite imports nothing from
pytest, so the pre-commit type checkers resolve it without a test
environment.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import llms_audit as la

SCRIPT = Path(__file__).resolve().parent.parent / "llms_audit.py"
BLOB = "https://github.com/lfreleng-actions/.github/blob/main/"
TAG_ANCHOR = "%EF%B8%8F-tag--version-actions"
CATALOGUE = """\
<!--
SPDX-License-Identifier: Apache-2.0
-->

# Organisation

## Introduction

Prose that mentions [alpha-action] outside any table.

## \U0001f527 Build & Test Actions

| Action         | Description |
| -------------- | ----------- |
| [alpha-action] | Builds      |

## \U0001f3f7\ufe0f Tag & Version Actions

| Action        | Description |
| ------------- | ----------- |
| [beta-action] | Tags        |

## Elsewhere

| Repository | Description |
| ---------- | ----------- |
| [upstream] | Not ours    |

[alpha-action]: https://github.com/lfreleng-actions/alpha-action
[beta-action]: https://github.com/lfreleng-actions/beta-action
[upstream]: https://github.com/example/upstream
"""
INDEX = f"""\
# lfreleng-actions

- [Catalogue]({BLOB}profile/README.md): Everything
- [Build]({BLOB}profile/README.md#-build--test-actions): Builds
- [Tag]({BLOB}profile/README.md#{TAG_ANCHOR}): Tags
- [Pinning]({BLOB}AGENTS.md#44-github-actions-pinning): Via alpha-action.
- [Allow-list]({BLOB}.github/allow_list.txt): Hosts
"""
AGENTS = "# Agents\n\n### 4.4 GitHub Actions pinning\n\nPin by commit.\n"
# Each anchor below is the one GitHub rendered for this text.
HEADINGS = """\
<!--
# SPDX-License-Identifier: Apache-2.0
-->

# Guide
## \U0001f527 Build & Test Actions
## \u2601\ufe0f Cloud & Infrastructure
## 4.4 GitHub Actions pinning
## The `code_span` option
## \U0001f9d1\u200d\U0001f4bb Technologist
## \u24c2\ufe0f Metro
## Version 2 \u00b2 \u2163
## \u03a3\u03a3 \u0130stanbul
## Closed heading ##
##   Multiple   spaces
## \U0001f680
## \U0001f680
## Dup
### Dup
## Dup-1
## Dup

```yaml
## Fenced
```

~~~
## Tilde fenced
~~~

    ## Indented code
##NoSpace
##
####### Seven
"""
ANCHORS = [
    (5, 1, "guide"),
    (6, 2, "-build--test-actions"),
    (7, 2, "\ufe0f-cloud--infrastructure"),
    (8, 2, "44-github-actions-pinning"),
    (9, 2, "the-code_span-option"),
    (10, 2, "\u200d-technologist"),
    (11, 2, "\u24dc\ufe0f-metro"),
    (12, 2, "version-2--\u2173"),
    (13, 2, "\u03c3\u03c3-i\u0307stanbul"),
    (14, 2, "closed-heading"),
    (15, 2, "multiple---spaces"),
    (16, 2, ""),
    (17, 2, "-1"),
    (18, 2, "dup"),
    (19, 3, "dup-1"),
    (20, 2, "dup-1-1"),
    (21, 2, "dup-2"),
]


# Of these headings GitHub renders the five that BLOCK_ANCHORS names.
BLOCKS = """\
## Before

``` not`a`fence
## After a line that is no fence

````
## Inside four backticks
```
## Still inside: the close is shorter
````

~~~ info `tick`
## Inside a tilde fence
~~~

```
## Inside
``` trailing
## Still inside: the close has text
```

<!-- one line -->
## After a one-line comment
<!--
## Inside a comment
--> ## On the closing line
## After the comment
   <!--
## Inside an indented comment
   -->

## Last
```
## In a fence left open
"""
BLOCK_ANCHORS = [
    (1, 2, "before"),
    (4, 2, "after-a-line-that-is-no-fence"),
    (23, 2, "after-a-one-line-comment"),
    (27, 2, "after-the-comment"),
    (32, 2, "last"),
]


def checkout(tmp_path: Path, index: str = INDEX) -> Path:
    """Create a checkout holding llms.txt and the files it links."""
    root = tmp_path / "repo"
    files = {
        "llms.txt": index,
        "profile/README.md": CATALOGUE,
        "AGENTS.md": AGENTS,
        ".github/allow_list.txt": "github.com:443\n",
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        _ = path.write_text(text, encoding="utf-8")
    return root


def run_script(
    root: Path, archived: str | None = ""
) -> tuple[subprocess.CompletedProcess[str], str, str]:
    """Run the script as a workflow does; return it, its outputs and summary.

    repo-audit.yaml always sets ARCHIVED_REPOS, to an empty string when
    the organisation has archived nothing. llms-audit.yaml leaves it
    unset, which archived=None stands for.
    """
    output = root.parent / "output"
    summary = root.parent / "summary"
    for path in (output, summary):
        _ = path.write_text("", encoding="utf-8")
    env = os.environ | {
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    _ = env.pop("ARCHIVED_REPOS", None)
    if archived is not None:
        env["ARCHIVED_REPOS"] = archived
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), f"--root={root}"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    return (
        proc,
        output.read_text(encoding="utf-8"),
        summary.read_text(encoding="utf-8"),
    )


def test_anchors_follow_github() -> None:
    """Headings get the anchors GitHub gives them, duplicates included."""
    assert la.anchors(HEADINGS) == ANCHORS


def test_code_fences_and_comments_hide_headings() -> None:
    """A heading inside a code fence or an HTML comment has no anchor."""
    assert la.anchors(BLOCKS) == BLOCK_ANCHORS
    assert la.anchors(BLOCKS.replace("\n", "\r\n")) == BLOCK_ANCHORS


def test_consistent_checkout_has_no_findings(tmp_path: Path) -> None:
    """Links that resolve and categories that are linked leave nothing to report."""
    assert la.audit(checkout(tmp_path), []) == []


def test_byte_order_mark_is_ignored(tmp_path: Path) -> None:
    """A heading on the first line of a file that opens with a mark still counts."""
    root = checkout(tmp_path)
    marked = "\ufeff### 4.4 GitHub Actions pinning\n"
    _ = (root / "AGENTS.md").write_text(marked, encoding="utf-8")
    assert la.audit(root, []) == []


def test_missing_file_is_reported(tmp_path: Path) -> None:
    """A link to a file the checkout lacks is a finding."""
    index = INDEX + f"- [Gone]({BLOB}docs/gone.md#usage): Removed\n"
    assert la.audit(checkout(tmp_path, index), []) == [
        "llms.txt:8: no such file: docs/gone.md"
    ]


def test_path_outside_the_checkout_is_reported(tmp_path: Path) -> None:
    """A link cannot reach a file outside the checkout, even one that exists."""
    outside = tmp_path / "outside.md"
    _ = outside.write_text("# Outside\n", encoding="utf-8")
    index = INDEX + (
        f"- [Up]({BLOB}../outside.md): Parent\n"
        f"- [Root]({BLOB}%2F{str(outside).lstrip('/')}): Absolute\n"
    )
    findings = la.audit(checkout(tmp_path, index), [])
    assert findings == [
        "llms.txt:8: no such file: ../outside.md",
        f"llms.txt:9: no such file: {la.show(str(outside))}",
    ]


def test_symbolic_link_out_of_the_checkout_is_reported(tmp_path: Path) -> None:
    """A link whose file is a symbolic link out of the checkout is not followed."""
    outside = tmp_path / "outside.md"
    _ = outside.write_text("# Outside\n", encoding="utf-8")
    index = INDEX + (
        f"- [Out]({BLOB}linked.md#outside): Escapes\n"
        f"- [In]({BLOB}inside.md#44-github-actions-pinning): Stays inside\n"
    )
    root = checkout(tmp_path, index)
    (root / "linked.md").symlink_to(outside)
    (root / "inside.md").symlink_to("AGENTS.md")
    assert la.audit(root, []) == ["llms.txt:8: no such file: linked.md"]


def test_path_with_a_null_byte_is_reported(tmp_path: Path) -> None:
    """A path no filesystem can hold is a missing file, not a crash."""
    index = INDEX + f"- [Null]({BLOB}missing%00.md#usage): Invalid\n"
    assert la.audit(checkout(tmp_path, index), []) == [
        "llms.txt:8: no such file: missing%00.md"
    ]


def test_missing_heading_is_reported(tmp_path: Path) -> None:
    """A link to a heading the file lacks is a finding, shown as it is written."""
    index = INDEX.replace("#-build--test-actions", "#-build-and-test-actions")
    index = index.replace(TAG_ANCHOR, "%EF%B8%8F-tag--versions")
    unlinked = "category not linked from llms.txt"
    assert la.audit(checkout(tmp_path, index), []) == [
        "llms.txt:4: no such heading: profile/README.md#-build-and-test-actions",
        "llms.txt:5: no such heading: profile/README.md#%EF%B8%8F-tag--versions",
        f"profile/README.md:11: {unlinked}: #-build--test-actions",
        f"profile/README.md:17: {unlinked}: #{TAG_ANCHOR}",
    ]


def test_findings_are_plain_ascii(tmp_path: Path) -> None:
    """A finding percent-encodes what a link names: no quote, no line break."""
    index = INDEX + (
        f"- [Encoded]({BLOB}docs/a%22b%5Cc%0Ad%60e.md): Encoded\n"
        f'- [Raw]({BLOB}docs/"\u00e9".md): Raw\n'
        f"- [Anchor]({BLOB}AGENTS.md#x%22%5C%0A%60\u00e9): Anchor\n"
    )
    assert la.audit(checkout(tmp_path, index), []) == [
        "llms.txt:8: no such file: docs/a%22b%5Cc%0Ad%60e.md",
        "llms.txt:9: no such file: docs/%22%C3%A9%22.md",
        "llms.txt:10: no such heading: AGENTS.md#x%22%5C%0A%60%C3%A9",
    ]


def test_links_elsewhere_are_not_checked(tmp_path: Path) -> None:
    """Only blob links into this repository's main branch are followed."""
    other = "https://github.com/lfreleng-actions"
    index = INDEX + (
        "- [Site](https://example.com/page#nowhere): External\n"
        f"- [Other]({other}/other/blob/main/README.md#nowhere): Another\n"
        f"- [Tree]({other}/.github/tree/main/missing): A directory\n"
        f"- [Lines]({BLOB}.github/allow_list.txt#L1): Not Markdown\n"
        f"- [Source]({BLOB}AGENTS.md?plain=1#L3): A query\n"
    )
    assert la.audit(checkout(tmp_path, index), []) == []


def test_unlinked_category_is_reported(tmp_path: Path) -> None:
    """A section listing organisation repositories needs a link of its own."""
    index = INDEX.replace(f"- [Tag]({BLOB}profile/README.md#{TAG_ANCHOR}): Tags\n", "")
    assert la.audit(checkout(tmp_path, index), []) == [
        f"profile/README.md:17: category not linked from llms.txt: #{TAG_ANCHOR}"
    ]


def test_archived_repository_is_reported_once(tmp_path: Path) -> None:
    """A name counts as a whole token, wherever and however often it appears."""
    index = INDEX + "Prefer beta-action; alpha-action is older.\n"
    archived = ["alpha-action", "alpha", "action", "gamma-action", ""]
    assert la.audit(checkout(tmp_path, index), archived) == [
        "llms.txt:6: names archived repository: alpha-action"
    ]


def test_slack_list_is_one_escaped_line() -> None:
    """Entries join with a literal backslash-n; YAML metacharacters are escaped."""
    assert la.slack_list([]) == ""
    assert la.slack_list(["one", "two"]) == "one\\ntwo"
    assert la.slack_list(['a "b" \\ c']) == 'a \\"b\\" \\\\ c'


def test_slack_list_is_capped() -> None:
    """The list stops at 50 entries or 2500 characters and says what is left."""
    many = [f"finding {number}" for number in range(60)]
    shown = la.slack_list(many).split("\\n")
    assert shown[:50] == many[:50]
    assert shown[50:] == ["... and 10 more"]
    long = ["x" * 1000, "y" * 1000, "z" * 1000]
    assert la.slack_list(long) == "\\n".join([*long[:2], "... and 1 more"])


def test_script_writes_outputs_and_summary(tmp_path: Path) -> None:
    """With findings the script notifies, counts and lists them."""
    index = INDEX.replace("#44-github-actions-pinning", "#45-pinning")
    proc, output, summary = run_script(checkout(tmp_path, index), "x\nalpha-action\n")
    heading = "llms.txt:6: no such heading: AGENTS.md#45-pinning"
    archived = "llms.txt:6: names archived repository: alpha-action"
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == [
        "::warning::Found 2 llms.txt findings",
        f"  - {heading}",
        f"  - {archived}",
    ]
    assert output.splitlines() == [
        "notify=true",
        "count=2",
        f"slack_list={heading}\\n{archived}",
    ]
    assert summary.startswith("\n### \u26a0\ufe0f 2 llms.txt Findings\n")
    assert f"- `{heading}`\n- `{archived}`\n" in summary
    assert summary.endswith(la.REMINDER + "\n")


def test_script_reports_a_consistent_checkout(tmp_path: Path) -> None:
    """Without findings the script sends nothing and says so."""
    proc, output, summary = run_script(checkout(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == "llms.txt is consistent with the files it indexes\n"
    assert output.splitlines() == ["notify=false", "count=0", "slack_list="]
    assert summary.startswith("\n### \u2705 llms.txt Consistent\n")
    assert "names no archived repository." in summary
    assert la.UNCHECKED not in summary
    assert la.REMINDER not in summary


def test_script_says_when_archived_repositories_went_unchecked(
    tmp_path: Path,
) -> None:
    """Without ARCHIVED_REPOS a clean audit claims nothing about archives."""
    proc, output, summary = run_script(checkout(tmp_path), None)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == [
        "llms.txt is consistent with the files it indexes",
        la.UNCHECKED,
    ]
    assert output.splitlines() == ["notify=false", "count=0", "slack_list="]
    assert summary.startswith("\n### \u2705 llms.txt Consistent\n")
    assert "archived repository" not in summary
    assert summary.endswith(f"\n\n{la.UNCHECKED}.\n")


def test_findings_without_the_archived_list_say_so_too(tmp_path: Path) -> None:
    """Findings from the other checks still come with the notice."""
    index = INDEX.replace("#44-github-actions-pinning", "#45-pinning")
    proc, output, summary = run_script(checkout(tmp_path, index), None)
    heading = "llms.txt:6: no such heading: AGENTS.md#45-pinning"
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == [
        "::warning::Found 1 llms.txt finding",
        f"  - {heading}",
        la.UNCHECKED,
    ]
    assert output.splitlines() == [
        "notify=true",
        "count=1",
        f"slack_list={heading}",
    ]
    assert f"\n{la.UNCHECKED}.\n\n{la.REMINDER}\n" in summary
    assert summary.endswith(la.REMINDER + "\n")


def test_script_fails_when_llms_txt_is_missing(tmp_path: Path) -> None:
    """A checkout without llms.txt is an error, not a clean audit."""
    root = checkout(tmp_path)
    (root / "llms.txt").unlink()
    proc, output, summary = run_script(root)
    assert proc.returncode == 1
    assert proc.stdout.startswith("::error::llms.txt audit: cannot read ")
    assert (output, summary) == ("", "")
