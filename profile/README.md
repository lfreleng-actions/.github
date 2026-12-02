<!--
SPDX-License-Identifier: Apache-2.0
SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# Linux Foundation Release Engineering

[General information for projects and consumers](https://docs.releng.linuxfoundation.org/)

## GitHub Actions and Workflows

[Activity statistics for this GitHub Organisation](https://lfreleng-actions.github.io/github-statistics-action/)

The [Linux Foundation](https://www.linuxfoundation.org/) Release Engineering
team maintains this organisation. It provides a comprehensive collection of
GitHub Actions and CI/CD tooling used across Linux
Foundation hosted projects.

All actions follow Conventional Commits, use pinned dependencies, and ship
with signed tags and provenance attestations.

## 🔧 Build & Test Actions

<!-- markdownlint-disable MD013 -->

| Action                        | Description                                                      |
| ----------------------------- | ---------------------------------------------------------------- |
| [python-build-action]         | Build a Python project                                           |
| [python-test-action]          | Test a Python project and generate coverage reports              |
| [python-audit-action]         | Audit Python dependencies for known security vulnerabilities     |
| [python-twine-check-action]   | Verify Python build artefacts with Twine before publishing       |
| [python-notebook-test-action] | Check Jupyter Notebooks with pytest and nbmake                   |
| [tox-run-action]              | Run tox with specified Python version and environments           |
| [csit-build-action]           | Run CSIT Robot Framework suites on Docker or OpenStack test labs |
| [jjb-action]                  | Test and update Jenkins jobs with Jenkins Job Builder            |
| [gradle-build-action]         | Set up a specific JDK version and run a Gradle build             |
| [maven-build-action]          | Set up Maven and build a Java project                            |
| [maven-make-build-action]     | Set up Maven and run make                                        |
| [maven-xml-settings-action]   | Create Maven XML settings files for build and publish jobs       |
| [junit-test-report-action]    | Summarise JUnit XML test results in the workflow job summary     |
| [node-build-action]           | Set up Node.js and build a project with npm or yarn              |
| [node-audit-action]           | Audit Node.js dependencies for known security vulnerabilities    |
| [go-build-action]             | Build a Go project with optional cross-compilation support       |
| [go-test-action]              | Run Go tests with coverage and race detection support            |
| [go-audit-action]             | Audit a Go project with govulncheck, gosec, and staticcheck      |
| [rust-build-action]           | Build a Rust project with Cargo                                  |
| [rust-test-action]            | Test a Rust project and generate coverage reports                |
| [rust-audit-action]           | Audit Rust dependencies for known security vulnerabilities       |
| [docker-build-matrix-action]  | Resolve Docker images to build, with their names and build order |
| [docker-build-images-action]  | Build Docker images in order, then load or push them             |
| [sbom-action]                 | Generate CycloneDX SBOM reports for any language ecosystem       |
| [cbom-action]                 | Generate CycloneDX Cryptography Bill of Materials (CBOM) reports |
| [make-action]                 | Execute the steps described in a Makefile                        |
| [rtd-build-action]            | Build and publish Read the Docs documentation                    |
| [build-artifact-action]       | Safely pack and unpack build artefacts passed between jobs       |

<!-- markdownlint-enable MD013 -->

## 📦 Publishing & Release Actions

<!-- markdownlint-disable MD013 -->

| Action                           | Description                                                 |
| -------------------------------- | ----------------------------------------------------------- |
| [pypi-publish-action]            | Publish a Python project to PyPI                            |
| [pypi-version-check-action]      | Check PyPI for a given package and optional build/release   |
| [draft-release-promote-action]   | Promote a draft GitHub release to a full release            |
| [release-assets-action]          | Upload build artefacts and assets to a GitHub release       |
| [nexus-publish-action]           | Publish content to Sonatype Nexus Repository servers        |
| [log-publish-action]             | Publish build logs and test reports to an S3 log server     |
| [nexus-docker-login-action]      | Docker login for all registries in Nexus3 and DockerHub     |
| [docker-tags-action]             | Compute the tags for each Docker image a build publishes    |
| [docker-release-detect-action]   | Parse merged container release files into a promotion plan  |
| [docker-promote-action]          | Copy staged Docker images to release tags without a rebuild |
| [helm-chart-publish-action]      | Publish Helm Charts to an OCI container repository          |
| [chartmuseum-action]             | Start and run a ChartMuseum Helm Chart repository           |
| [central-publish-action]         | Publish Maven artefacts to the Maven Central Portal         |
| [artifactory-publish-action]     | Publish a Maven repository tree to JFrog Artifactory        |
| [maven-stage-prep-action]        | Prepare a Maven project for a staging release               |
| [maven-snapshot-metadata-action] | Seed and prune Maven SNAPSHOT metadata in Nexus             |
| [nexus-staging-action]           | Manage the Sonatype Nexus staging repository lifecycle      |
| [node-create-npmrc-action]       | Create an NPM configuration file containing credentials     |
| [node-publish-action]            | Stamp a version and publish a Node.js package to a registry |
| [rust-crate-publish-action]      | Package, verify, and publish a Rust crate to crates.io      |

<!-- markdownlint-enable MD013 -->

## ☁️ Cloud & Infrastructure Actions

<!-- markdownlint-disable MD013 -->

| Action                               | Description                                         |
| ------------------------------------ | --------------------------------------------------- |
| [packer-build-action]                | Run Packer validate or build via a bastion host     |
| [tailscale-openstack-bastion-action] | Manage an OpenStack bastion host with Tailscale VPN |
| [openstack-cron-action]              | Clean up orphaned OpenStack cloud resources         |

<!-- markdownlint-enable MD013 -->

## 🐍 Python Project Metadata Actions

<!-- markdownlint-disable MD013 -->

| Action                                | Description                                               |
| ------------------------------------- | --------------------------------------------------------- |
| [python-project-version-action]       | Return the version of a Python project                    |
| [python-project-version-patch-action] | Replace/update the Python project version string          |
| [python-dependencies-update-action]   | Update the dependencies of a Python project               |

<!-- markdownlint-enable MD013 -->

## 🏷️ Tag & Version Validation Actions

<!-- markdownlint-disable MD013 -->

| Action                                  | Description                                                           |
| --------------------------------------- | --------------------------------------------------------------------- |
| [tag-validate-action]                   | Unified tag validation for SemVer/CalVer and cryptographic signatures |
| [tag-validate-semantic-action]          | Check a string/tag for Semantic Versioning conformity                 |
| [tag-validate-calver-action]            | Check a string/tag for Calendar Versioning conformity                 |
| [python-project-tag-push-verify-action] | Check a pushed tag matches the declared Python project version        |
| [version-extract-action]                | Extract version strings from supported software project types         |
| [supported-versions-action]             | Resolve the supported release lines of languages and build tools      |
| [semantic-tag-increment]                | Generate an incremented tag from a tag and increment level            |

<!-- markdownlint-enable MD013 -->

## 🔄 Gerrit Integration Actions

<!-- markdownlint-disable MD013 -->

| Action                          | Description                                                              |
| ------------------------------- | ------------------------------------------------------------------------ |
| [github2gerrit-action]          | Create Gerrit changes from GitHub pull requests                          |
| [source-clone-action]           | Bulk clone repositories from Gerrit servers and GitHub organisations     |
| [checkout-gerrit-change-action] | Checkout a mirrored Gerrit change                                        |
| [gerrit-review-action]          | Set review votes on a Gerrit system                                      |
| [gerrit-change-info]            | Retrieve Gerrit change request information                               |
| [gerrit-change-visible-action]  | Check whether a Gerrit change is visible to the voting account           |
| [gerrit-docker-k8s]             | Gerrit Docker container and Helm Charts for project deployments          |

<!-- markdownlint-enable MD013 -->

## 🔐 Security & Credentials Actions

<!-- markdownlint-disable MD013 -->

| Action                           | Description                                                             |
| -------------------------------- | ----------------------------------------------------------------------- |
| [apt-https-enforce-action]       | Switch APT sources to HTTPS on runners and in containers                |
| [credential-load-action]         | Retrieve project/repository specific credentials from a 1Password vault |
| [grype-scan-action]              | Scan SBOMs, images, or directories for vulnerabilities with Grype       |
| [harden-runner-block-action]     | Load an egress allow-list for step-security/harden-runner block mode    |
| [sigul-docker-k8s]               | Sigul containers and Helm Charts to perform cryptographic signing       |
| [sigul-sign-action]              | Perform code signing operations against a remote Sigul server           |
| [sonarqube-cloud-scan-action]    | Perform a SonarQube Cloud scan and upload the results                   |
| [sonatype-lifecycle-scan-action] | Run a Sonatype Lifecycle (Nexus IQ) scan                                |
| [zizmor-scan-action]             | Audit GitHub Actions workflows for security defects with zizmor         |

<!-- markdownlint-enable MD013 -->

## 🔍 Repository & Code Quality Actions

<!-- markdownlint-disable MD013 -->

| Action                             | Description                                                         |
| ---------------------------------- | ------------------------------------------------------------------- |
| [repository-metadata-action]       | Gather repository metadata                                          |
| [repository-content-action]        | Scan a repository for different content types                       |
| [repository-tags-action]           | Fetch tags, count them, identify the latest tag, and determine type |
| [build-metadata-action]            | Capture and verify comprehensive build metadata across languages    |
| [openssf-scorecard-summary-action] | Generate OpenSSF Scorecard summary output with report URL           |
| [pinned-versions-action]           | Verify action/workflow calls use pinned SHA commit values           |
| [standalone-linting-action]        | Run linting tools that do not run under pre-commit.ci               |
| [gha-workflow-linter]              | Lint and verify GitHub workflow/action calls                        |
| [change-isolation-action]          | Verify a change isolates edits to gitignore-style path patterns     |
| [dependency-change-action]         | Detect whether a change touched dependency manifests                |
| [aislop-scan-action]               | Scan a repository with the aislop AI-slop/code-quality scanner      |
| [rtd-config-audit-action]          | Audit and verify Read the Docs configuration files                  |
| [info-yaml-validate-action]        | Validate INFO.yaml files and verify the repositories they declare   |

<!-- markdownlint-enable MD013 -->

## 🛠️ Utility Actions

<!-- markdownlint-disable MD013 -->

| Action                         | Description                                                        |
| ------------------------------ | ------------------------------------------------------------------ |
| [git-configure-action]         | Configure Git settings from inside a GitHub Action                 |
| [git-commit-message-action]    | Retrieve a Git commit message and check for Change-Id and DCO      |
| [inject-issue-id-action]       | Add issue tracker reference to a commit message body               |
| [path-check-action]            | Check if a given path exists in the repository and report its type |
| [file-grep-regex-action]       | Extract a string from a file using grep and a regular expression   |
| [file-sed-regex-action]        | Perform string substitutions in a file using sed                   |
| [json-key-value-lookup-action] | Look up a value in a JSON key/value table                          |
| [list-splitter-action]         | Split a delimited list into validated JSON and CSV outputs         |
| [vars-to-env-action]           | Export GitHub variables or secrets as job environment variables    |
| [url-download-action]          | Download content from a URL using wget                             |
| [url-validity-action]          | Check a URL for a valid server response                            |
| [verify-release-schema-action] | Verify release file contents against an approved schema            |
| [github-list-releases-action]  | Return a list of releases for a GitHub repository                  |
| [http-api-tool-docker]         | Test HTTP/HTTPS API endpoints for service availability             |
| [go-httpbin-action]            | Create a local go-httpbin service with HTTPS support               |
| [docker-save-images-action]    | Upload Docker images as artefacts to workflow runs                 |
| [hw-bom-javascript]            | Generate a hardware bill of materials                              |

<!-- markdownlint-enable MD013 -->

## 📊 Reporting Tools

<!-- markdownlint-disable MD013 -->

| Tool                            | Description                                                                |
| ------------------------------- | -------------------------------------------------------------------------- |
| [project-reporting-tool]        | Comprehensive multi-repository analysis tool for Linux Foundation projects |
| [project-reporting-artifacts]   | Generated reports and data artefacts from the Project Reporting Tool       |
| [github-network-audit]          | Build harden-runner egress allowlists from StepSecurity endpoint data      |
| [github-security-report-action] | Security and quality reporting across GitHub organisations                 |
| [github-statistics-action]      | Extract raw data and generate graphs from GitHub data                      |

<!-- markdownlint-enable MD013 -->

## 🔁 Workflow Repositories

These repositories provide reusable GitHub workflows and example
configurations that projects can call directly:

<!-- markdownlint-disable MD013 -->

| Repository             | Description                                                             |
| ---------------------- | ----------------------------------------------------------------------- |
| [python-workflows]     | Reusable build, test, and release workflows for Python projects         |
| [go-workflows]         | Reusable build, test, and release workflows for Go projects             |
| [node-workflows]       | Reusable build, test, audit, and release workflows for Node.js projects |
| [java-workflows]       | Reusable build, test, and release workflows for Java projects           |
| [rust-workflows]       | Reusable build, test, and release workflows for Rust projects           |
| [docker-workflows]     | Reusable build and publish workflows for Docker container images        |
| [generic-workflows]    | Language-agnostic reusable workflows, including tag-driven release      |
| [security-workflows]   | Security and code auditing focussed reusable workflows                  |
| [docs-workflows]       | Reusable documentation verify, build, and publish workflows             |

<!-- markdownlint-enable MD013 -->

## 🤖 Bots

These repositories run scheduled AI agents across the organisation.
Each is a reusable workflow built from [bots-template]: an untrusted
job runs a Copilot CLI agent session, and only a trusted job, acting
as a dedicated GitHub App, writes to GitHub.

<!-- markdownlint-disable MD013 -->

| Bot                        | Description                                                    |
| -------------------------- | -------------------------------------------------------------- |
| [github-issues-triage-bot] | Triage open GitHub issues, setting labels, priority, and type  |
| [github-code-monkey-bot]   | Raise pull requests addressing open issues with Copilot        |
| [github-code-review-bot]   | Review pull requests with Copilot and approve low-risk changes |

<!-- markdownlint-enable MD013 -->

## 🧪 Test Fixtures & Sample Projects

These repositories provide test fixtures and sample projects that
verify the actions and workflows in this organisation:

<!-- markdownlint-disable MD013 -->

| Repository                     | Purpose                                                |
| ------------------------------ | ------------------------------------------------------ |
| [test-python-project]          | Sample Python project (Typer CLI)                      |
| [test-python-submodules]       | Frozen Python fixture with nested git submodules       |
| [test-go-project]              | Sample Go project (calculator CLI)                     |
| [test-node-project]            | Sample Node.js project (Express HTTP server)           |
| [test-maven-project]           | Sample Maven project used for testing actions          |
| [test-gradle-project]          | Sample Gradle project used for testing actions         |
| [test-rust-project]            | Sample Rust project used for testing actions           |
| [test-docker-project]          | Sample project that builds a Docker image              |
| [test-docker-monorepo]         | Multi-image Docker monorepo with same-repo FROM chains |
| [test-makefile-helm-chart]     | Template Makefile for building a sample Helm Chart     |
| [test-http-api-tool]           | Workflow tests for the HTTP API testing tool           |
| [test-release-process]         | End-to-end release workflow testing                    |
| [test-tags-semantic]           | SemVer tag signature test fixtures                     |
| [test-tags-calver]             | CalVer tag signature test fixtures                     |
| [github-releases-test-fixture] | Frozen release fixture for github-list-releases-action |

<!-- markdownlint-enable MD013 -->

## 📋 Organisation Resources

<!-- markdownlint-disable MD013 -->

| Repository                   | Purpose                                                                                                |
| ---------------------------- | ------------------------------------------------------------------------------------------------------ |
| [actions-template]           | Template repository for creating new GitHub Actions                                                    |
| [workflows-template]         | Template repository for creating reusable workflow repositories                                        |
| [bots-template]              | Template repository for creating Copilot-driven GitHub bots                                            |
| [.github]                    | Organisation-wide configuration (default community health files, shared release-drafter configuration) |
| [publishing-action-standard] | Contract, conformance tests and alignment guidance for publishing actions                              |
| [prek-hook-bundles]          | Signed, prebuilt prek hook environments for linting across the organisation                            |
| [releng-reusable-workflows]  | Shared/common workflows leveraging these actions (hosted in the [lfit](https://github.com/lfit) org)   |

<!-- markdownlint-enable MD013 -->

## 🔨 Tools

<!-- markdownlint-disable MD013 -->

| Tool                   | Description                                                      |
| ---------------------- | ---------------------------------------------------------------- |
| [dependamerge]         | Bulk merge/close pull requests and Gerrit changes across an org  |
| [docs-conf]            | Sphinx build configuration for Release Engineering documentation |
| [gerrit-to-platform]   | Gerrit hooks to allow using GitHub and GitLab as CI platforms    |
| [lftools-uv]           | Release Engineering management tooling/utilities (Python)        |
| [markdown-table-fixer] | Fix markdown table formatting as a CLI tool or pre-commit hook   |
| [pull-request-fixer]   | Fix pull request titles, bodies, and files across a GitHub org   |
| [python-nss-ng]        | Python bindings for Network Security Services (NSS) and NSPR     |
| [shell-scripts]        | Bash and zsh tools for maintaining lfreleng-actions repositories |

<!-- markdownlint-enable MD013 -->

## Building GitHub Workflows

The actions published here are designed for projects using both
GitHub and Gerrit as the source of code/truth. They all work in
native GitHub environments, and can also be used in Gerrit
environments with some adaptation to the workflows.

Workflow adaptation for Gerrit is documented in the
[gerrit-to-platform documentation][gerrit-to-platform-docs].
Some [example workflows][gerrit-to-platform-examples] are also
available.

### Example Workflows

<!-- markdownlint-disable MD013 -->

| Workflow                                                 | Description                                                           |
| -------------------------------------------------------- | --------------------------------------------------------------------- |
| [`github-vanilla-verify.yaml`][wf-github-vanilla]        | A simple workflow that verifies PRs with no Gerrit integration        |
| [`gerrit-verify.yaml`][wf-gerrit-verify]                 | A workflow with Gerrit integration that verifies pull requests        |
| [`gerrit-verify-manual-dispatch.yaml`][wf-gerrit-manual] | A Gerrit integrated verify workflow that can also be manually invoked |
| [`gerrit-merge.yaml`][wf-gerrit-merge]                   | A GitHub workflow that handles merged changes in Gerrit               |

<!-- markdownlint-enable MD013 -->

## Tagging and Releasing Actions

### Prerequisites

1. Merge all open/pending pull requests
2. Sync your fork with upstream:

<!-- markdownlint-disable MD013 -->

``` shell
git fetch upstream
git checkout main
git merge --ff-only upstream/main
git push origin main
```

<!-- markdownlint-enable MD013 -->

### Creating a release

Create and push a signed, annotated tag:

``` shell
git tag -s -a v1.2.3 -m "v1.2.3"
git push upstream v1.2.3
```

The tag push triggers one of two release workflows:

<!-- markdownlint-disable MD013 -->

| Workflow                  | Use case                                |
| ------------------------- | --------------------------------------- |
| `release.yaml`            | Generic (non-language-specific) actions |
| `build-test-release.yaml` | Python actions that publish to PyPI     |

<!-- markdownlint-enable MD013 -->

> **Note:** These workflows live in each action repository,
> not in this `.github` repo.

#### Generic action/repository (`release.yaml`)

A thin caller that delegates to the release reusable in
[generic-workflows]. The reusable checks the pushed tag against the
organisation's release-gating policy, ensures a draft release exists for
the tag, and then publishes it.

Repositories carried this as `tag-push.yaml` until the logic moved into
the shared reusable; the name now describes the outcome rather than the
trigger, and sits beside the `release-drafter.yaml` that creates the
draft it publishes.

#### Python action/repository (`build-test-release.yaml`)

Runs the full Python release pipeline:

1. Tag format and signature validation
2. Python build with Sigstore signing and attestations
3. Pytest test suite
4. SBOM generation and Grype vulnerability scan
5. pip-audit for known security issues
6. Publish to test.pypi.org then pypi.org
7. Attach build artefacts to the GitHub release
8. Promote the draft release

> **Note:** Release workflows for other language types
> (Go, Maven, etc.) still need authoring.

## Contributing

Contributions are welcome. Please open an issue or pull request against
the relevant repository. All repositories follow the
[Conventional Commits](https://www.conventionalcommits.org/) specification
for commit messages and PR titles. The
[Apache-2.0](https://spdx.org/licenses/Apache-2.0.html) license applies
to all repositories unless otherwise stated.

<!-- Build & Test Actions -->
[python-build-action]: https://github.com/lfreleng-actions/python-build-action
[python-test-action]: https://github.com/lfreleng-actions/python-test-action
[python-audit-action]: https://github.com/lfreleng-actions/python-audit-action
[python-twine-check-action]: https://github.com/lfreleng-actions/python-twine-check-action
[python-notebook-test-action]: https://github.com/lfreleng-actions/python-notebook-test-action
[tox-run-action]: https://github.com/lfreleng-actions/tox-run-action
[csit-build-action]: https://github.com/lfreleng-actions/csit-build-action
[jjb-action]: https://github.com/lfreleng-actions/jjb-action
[gradle-build-action]: https://github.com/lfreleng-actions/gradle-build-action
[maven-build-action]: https://github.com/lfreleng-actions/maven-build-action
[maven-make-build-action]: https://github.com/lfreleng-actions/maven-make-build-action
[maven-xml-settings-action]: https://github.com/lfreleng-actions/maven-xml-settings-action
[junit-test-report-action]: https://github.com/lfreleng-actions/junit-test-report-action
[node-build-action]: https://github.com/lfreleng-actions/node-build-action
[node-audit-action]: https://github.com/lfreleng-actions/node-audit-action
[go-build-action]: https://github.com/lfreleng-actions/go-build-action
[go-test-action]: https://github.com/lfreleng-actions/go-test-action
[go-audit-action]: https://github.com/lfreleng-actions/go-audit-action
[rust-build-action]: https://github.com/lfreleng-actions/rust-build-action
[rust-test-action]: https://github.com/lfreleng-actions/rust-test-action
[rust-audit-action]: https://github.com/lfreleng-actions/rust-audit-action
[docker-build-matrix-action]: https://github.com/lfreleng-actions/docker-build-matrix-action
[docker-build-images-action]: https://github.com/lfreleng-actions/docker-build-images-action
[sbom-action]: https://github.com/lfreleng-actions/sbom-action
[cbom-action]: https://github.com/lfreleng-actions/cbom-action
[make-action]: https://github.com/lfreleng-actions/make-action
[rtd-build-action]: https://github.com/lfreleng-actions/rtd-build-action
[build-artifact-action]: https://github.com/lfreleng-actions/build-artifact-action

<!-- Publishing & Release Actions -->
[pypi-publish-action]: https://github.com/lfreleng-actions/pypi-publish-action
[pypi-version-check-action]: https://github.com/lfreleng-actions/pypi-version-check-action
[draft-release-promote-action]: https://github.com/lfreleng-actions/draft-release-promote-action
[release-assets-action]: https://github.com/lfreleng-actions/release-assets-action
[nexus-publish-action]: https://github.com/lfreleng-actions/nexus-publish-action
[log-publish-action]: https://github.com/lfreleng-actions/log-publish-action
[nexus-docker-login-action]: https://github.com/lfreleng-actions/nexus-docker-login-action
[docker-tags-action]: https://github.com/lfreleng-actions/docker-tags-action
[docker-release-detect-action]: https://github.com/lfreleng-actions/docker-release-detect-action
[docker-promote-action]: https://github.com/lfreleng-actions/docker-promote-action
[helm-chart-publish-action]: https://github.com/lfreleng-actions/helm-chart-publish-action
[chartmuseum-action]: https://github.com/lfreleng-actions/chartmuseum-action
[central-publish-action]: https://github.com/lfreleng-actions/central-publish-action
[artifactory-publish-action]: https://github.com/lfreleng-actions/artifactory-publish-action
[maven-stage-prep-action]: https://github.com/lfreleng-actions/maven-stage-prep-action
[maven-snapshot-metadata-action]: https://github.com/lfreleng-actions/maven-snapshot-metadata-action
[nexus-staging-action]: https://github.com/lfreleng-actions/nexus-staging-action
[node-create-npmrc-action]: https://github.com/lfreleng-actions/node-create-npmrc-action
[node-publish-action]: https://github.com/lfreleng-actions/node-publish-action
[rust-crate-publish-action]: https://github.com/lfreleng-actions/rust-crate-publish-action

<!-- Cloud & Infrastructure Actions -->
[packer-build-action]: https://github.com/lfreleng-actions/packer-build-action
[tailscale-openstack-bastion-action]: https://github.com/lfreleng-actions/tailscale-openstack-bastion-action
[openstack-cron-action]: https://github.com/lfreleng-actions/openstack-cron-action

<!-- Python Project Metadata Actions -->
[python-project-version-action]: https://github.com/lfreleng-actions/python-project-version-action
[python-project-version-patch-action]: https://github.com/lfreleng-actions/python-project-version-patch-action
[python-dependencies-update-action]: https://github.com/lfreleng-actions/python-dependencies-update-action

<!-- Tag & Version Validation Actions -->
[tag-validate-action]: https://github.com/lfreleng-actions/tag-validate-action
[tag-validate-semantic-action]: https://github.com/lfreleng-actions/tag-validate-semantic-action
[tag-validate-calver-action]: https://github.com/lfreleng-actions/tag-validate-calver-action
[python-project-tag-push-verify-action]: https://github.com/lfreleng-actions/python-project-tag-push-verify-action
[version-extract-action]: https://github.com/lfreleng-actions/version-extract-action
[supported-versions-action]: https://github.com/lfreleng-actions/supported-versions-action
[semantic-tag-increment]: https://github.com/lfreleng-actions/semantic-tag-increment

<!-- Gerrit Integration Actions -->
[github2gerrit-action]: https://github.com/lfreleng-actions/github2gerrit-action
[source-clone-action]: https://github.com/lfreleng-actions/source-clone-action
[checkout-gerrit-change-action]: https://github.com/lfreleng-actions/checkout-gerrit-change-action
[gerrit-review-action]: https://github.com/lfreleng-actions/gerrit-review-action
[gerrit-change-info]: https://github.com/lfreleng-actions/gerrit-change-info
[gerrit-change-visible-action]: https://github.com/lfreleng-actions/gerrit-change-visible-action
[gerrit-docker-k8s]: https://github.com/lfreleng-actions/gerrit-docker-k8s

<!-- Security & Credentials Actions -->
[apt-https-enforce-action]: https://github.com/lfreleng-actions/apt-https-enforce-action
[credential-load-action]: https://github.com/lfreleng-actions/credential-load-action
[grype-scan-action]: https://github.com/lfreleng-actions/grype-scan-action
[harden-runner-block-action]: https://github.com/lfreleng-actions/harden-runner-block-action
[sigul-docker-k8s]: https://github.com/lfreleng-actions/sigul-docker-k8s
[sigul-sign-action]: https://github.com/lfreleng-actions/sigul-sign-action
[sonarqube-cloud-scan-action]: https://github.com/lfreleng-actions/sonarqube-cloud-scan-action
[sonatype-lifecycle-scan-action]: https://github.com/lfreleng-actions/sonatype-lifecycle-scan-action
[zizmor-scan-action]: https://github.com/lfreleng-actions/zizmor-scan-action

<!-- Repository & Code Quality Actions -->
[repository-metadata-action]: https://github.com/lfreleng-actions/repository-metadata-action
[repository-content-action]: https://github.com/lfreleng-actions/repository-content-action
[repository-tags-action]: https://github.com/lfreleng-actions/repository-tags-action
[build-metadata-action]: https://github.com/lfreleng-actions/build-metadata-action
[openssf-scorecard-summary-action]: https://github.com/lfreleng-actions/openssf-scorecard-summary-action
[pinned-versions-action]: https://github.com/lfreleng-actions/pinned-versions-action
[standalone-linting-action]: https://github.com/lfreleng-actions/standalone-linting-action
[gha-workflow-linter]: https://github.com/lfreleng-actions/gha-workflow-linter
[change-isolation-action]: https://github.com/lfreleng-actions/change-isolation-action
[dependency-change-action]: https://github.com/lfreleng-actions/dependency-change-action
[aislop-scan-action]: https://github.com/lfreleng-actions/aislop-scan-action
[rtd-config-audit-action]: https://github.com/lfreleng-actions/rtd-config-audit-action
[info-yaml-validate-action]: https://github.com/lfreleng-actions/info-yaml-validate-action

<!-- Utility Actions -->
[git-configure-action]: https://github.com/lfreleng-actions/git-configure-action
[git-commit-message-action]: https://github.com/lfreleng-actions/git-commit-message-action
[inject-issue-id-action]: https://github.com/lfreleng-actions/inject-issue-id-action
[path-check-action]: https://github.com/lfreleng-actions/path-check-action
[file-grep-regex-action]: https://github.com/lfreleng-actions/file-grep-regex-action
[file-sed-regex-action]: https://github.com/lfreleng-actions/file-sed-regex-action
[json-key-value-lookup-action]: https://github.com/lfreleng-actions/json-key-value-lookup-action
[list-splitter-action]: https://github.com/lfreleng-actions/list-splitter-action
[vars-to-env-action]: https://github.com/lfreleng-actions/vars-to-env-action
[url-download-action]: https://github.com/lfreleng-actions/url-download-action
[url-validity-action]: https://github.com/lfreleng-actions/url-validity-action
[verify-release-schema-action]: https://github.com/lfreleng-actions/verify-release-schema-action
[github-list-releases-action]: https://github.com/lfreleng-actions/github-list-releases-action
[http-api-tool-docker]: https://github.com/lfreleng-actions/http-api-tool-docker
[go-httpbin-action]: https://github.com/lfreleng-actions/go-httpbin-action
[docker-save-images-action]: https://github.com/lfreleng-actions/docker-save-images-action
[hw-bom-javascript]: https://github.com/lfreleng-actions/hw-bom-javascript

<!-- Reporting Tools -->
[project-reporting-tool]: https://github.com/lfreleng-actions/project-reporting-tool
[project-reporting-artifacts]: https://github.com/lfreleng-actions/project-reporting-artifacts
[github-network-audit]: https://github.com/lfreleng-actions/github-network-audit
[github-security-report-action]: https://github.com/lfreleng-actions/github-security-report-action
[github-statistics-action]: https://github.com/lfreleng-actions/github-statistics-action

<!-- Workflow Repositories -->
[python-workflows]: https://github.com/lfreleng-actions/python-workflows
[go-workflows]: https://github.com/lfreleng-actions/go-workflows
[node-workflows]: https://github.com/lfreleng-actions/node-workflows
[java-workflows]: https://github.com/lfreleng-actions/java-workflows
[rust-workflows]: https://github.com/lfreleng-actions/rust-workflows
[docker-workflows]: https://github.com/lfreleng-actions/docker-workflows
[generic-workflows]: https://github.com/lfreleng-actions/generic-workflows
[security-workflows]: https://github.com/lfreleng-actions/security-workflows
[docs-workflows]: https://github.com/lfreleng-actions/docs-workflows

<!-- Bots -->
[github-issues-triage-bot]: https://github.com/lfreleng-actions/github-issues-triage-bot
[github-code-monkey-bot]: https://github.com/lfreleng-actions/github-code-monkey-bot
[github-code-review-bot]: https://github.com/lfreleng-actions/github-code-review-bot

<!-- Test Fixtures & Sample Projects -->
[test-python-project]: https://github.com/lfreleng-actions/test-python-project
[test-python-submodules]: https://github.com/lfreleng-actions/test-python-submodules
[test-go-project]: https://github.com/lfreleng-actions/test-go-project
[test-node-project]: https://github.com/lfreleng-actions/test-node-project
[test-maven-project]: https://github.com/lfreleng-actions/test-maven-project
[test-gradle-project]: https://github.com/lfreleng-actions/test-gradle-project
[test-rust-project]: https://github.com/lfreleng-actions/test-rust-project
[test-docker-project]: https://github.com/lfreleng-actions/test-docker-project
[test-docker-monorepo]: https://github.com/lfreleng-actions/test-docker-monorepo
[test-makefile-helm-chart]: https://github.com/lfreleng-actions/test-makefile-helm-chart
[test-http-api-tool]: https://github.com/lfreleng-actions/test-http-api-tool
[test-release-process]: https://github.com/lfreleng-actions/test-release-process
[test-tags-semantic]: https://github.com/lfreleng-actions/test-tags-semantic
[test-tags-calver]: https://github.com/lfreleng-actions/test-tags-calver
[github-releases-test-fixture]: https://github.com/lfreleng-actions/github-releases-test-fixture

<!-- Organisation Resources -->
[actions-template]: https://github.com/lfreleng-actions/actions-template
[workflows-template]: https://github.com/lfreleng-actions/workflows-template
[bots-template]: https://github.com/lfreleng-actions/bots-template
[.github]: https://github.com/lfreleng-actions/.github
[publishing-action-standard]: https://github.com/lfreleng-actions/publishing-action-standard
[prek-hook-bundles]: https://github.com/lfreleng-actions/prek-hook-bundles
[releng-reusable-workflows]: https://github.com/lfit/releng-reusable-workflows

<!-- Tools -->
[dependamerge]: https://github.com/lfreleng-actions/dependamerge
[docs-conf]: https://gerrit.linuxfoundation.org/infra/admin/repos/releng/docs-conf
[gerrit-to-platform]: https://gerrit.linuxfoundation.org/infra/admin/repos/releng/gerrit_to_platform
[lftools-uv]: https://github.com/lfreleng-actions/lftools-uv
[markdown-table-fixer]: https://github.com/lfreleng-actions/markdown-table-fixer
[pull-request-fixer]: https://github.com/lfreleng-actions/pull-request-fixer
[python-nss-ng]: https://github.com/lfreleng-actions/python-nss-ng
[shell-scripts]: https://github.com/lfreleng-actions/shell-scripts

<!-- Building GitHub Workflows -->
[gerrit-to-platform-docs]: https://github.com/lfit/releng-gerrit_to_platform
[gerrit-to-platform-examples]: https://github.com/lfit/releng-gerrit_to_platform/tree/main/examples/workflows
[wf-github-vanilla]: https://github.com/lfit/releng-gerrit_to_platform/blob/main/examples/workflows/github-vanilla-verify.yaml
[wf-gerrit-verify]: https://github.com/lfit/releng-gerrit_to_platform/blob/main/examples/workflows/gerrit-verify.yaml
[wf-gerrit-manual]: https://github.com/lfit/releng-gerrit_to_platform/blob/main/examples/workflows/gerrit-verify-manual-dispatch.yaml
[wf-gerrit-merge]: https://github.com/lfit/releng-gerrit_to_platform/blob/main/examples/workflows/gerrit-merge.yaml
