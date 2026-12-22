# CodeSentinel

**AI-powered QA, Security & Software Hardening Agent** — v0.6.0-beta.1 (public prerelease)

[Português (Brasil)](README.pt-BR.md) · [Changelog](CHANGELOG.md) · [Beta testing](BETA_TESTING.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

> Public beta: independent real-project and cross-agent validation is still in progress. Use only on software you own or are authorized to review; this release is not a security or legal certification.

CodeSentinel is a portable Agent Skill for evidence-based software QA, secure code review, risk prioritization, authorized secure-by-design implementation and remediation verification, and adaptive privacy/compliance review. It is designed for Claude Code, ChatGPT and Codex. It defaults to read-only auditing; active testing and edits require explicit authorization.

## Installation (manual)

Clone the beta tag or download the [release source archive](https://github.com/eduardoCereza/CodeSentinel/releases/tag/v0.6.0-beta.1):

```sh
git clone --branch v0.6.0-beta.1 --single-branch https://github.com/eduardoCereza/CodeSentinel.git
```

Copy the whole `codesentinel/` directory, not just SKILL.md.

| Agent | Personal installation | Project installation |
|---|---|---|
| Claude Code | `~/.claude/skills/codesentinel/` | `.claude/skills/codesentinel/` |
| Codex | `~/.agents/skills/codesentinel/` | `.agents/skills/codesentinel/` |

For ChatGPT, when Skills are available, open the skills directory and use the upload/create option. Upload the skill directory in the format the interface accepts. Availability differs by product/account.

Invoke `/codesentinel` in Claude Code; `$codesentinel` in Codex; select the skill with `@` in ChatGPT where supported.

## Example

> Audit my application's authentication and authorization. Report evidence, severity, suggested changes and proposed regression tests. Do not modify files.

## Included components

- `codesentinel/SKILL.md` — workflow, operations and authorization boundaries.
- `codesentinel/references/` — review domains, triage, report contract and source references.
- `codesentinel/scripts/inventory.mjs` — bounded local file metadata inventory.
- `codesentinel/scripts/audit.mjs` — bounded static security audit with twelve built-in heuristics.
- `codesentinel/scripts/audit-rules.mjs` and `audit-files.mjs` — rule catalog and constrained file traversal.
- `codesentinel/scripts/integrate.mjs` — consolidated report from built-in and specialist scanner findings.
- `codesentinel/scripts/scanner-adapters.mjs` and `scanner-runner.mjs` — Semgrep, Gitleaks, Trivy and OSV-Scanner normalization and opt-in execution.
- `codesentinel/scripts/qa.mjs`, `qa-analysis.mjs`, `qa-reports.mjs`, `qa-runner.mjs`, `qa-node-reporter.mjs` — static QA, test/coverage import, requirement traceability and explicit Node test execution.
- `codesentinel/scripts/validate-report.mjs` — JSON report structure checks.
- `codesentinel/references/hardening-catalog.json` and `security-hardening.md` - 32 original technical controls and an authorization-aware implementation workflow.
- `codesentinel/scripts/hardening-plan.mjs` - deterministic, read-only prioritization of assessor-supplied controls; no project edits or automatic release approvals.
- `codesentinel/references/project-features.json` and `scripts/project-profile.mjs` - evidence-backed, three-state project capability selection shared by both planning helpers.
- `codesentinel/references/compliance-catalog-br.json` and `privacy-compliance.md` - 30 original Brazilian privacy, consumer, licensing and governance review prompts with scope, evidence and reviewer roles.
- `codesentinel/scripts/compliance-plan.mjs` - read-only BR assessment-based plan; no legal determination or compliance certification.
- `codesentinel/agents/openai.yaml` — optional OpenAI UI metadata.

The optional helpers use built-in Node.js modules (Node.js 24 or 26 recommended); they require no package installation or network access. The static engine identifies potential security issues using local heuristics, not confirmed vulnerabilities. See [the rule catalog and coverage limits](codesentinel/references/static-audit.md).

## Local checks

From this repository root, using Node.js with the built-in test runner:

```sh
node --test tests/helpers.test.mjs tests/skill.test.mjs tests/audit.test.mjs tests/integration.test.mjs tests/qa.test.mjs tests/benchmark.test.mjs tests/hardening.test.mjs tests/compliance.test.mjs
node codesentinel/scripts/inventory.mjs .
node codesentinel/scripts/audit.mjs .
```

The skill is intended for authorized defensive review. It cannot guarantee security, replace a professional penetration test, or verify claims for inaccessible files or environments. Tool availability and permission constraints vary across agent platforms.

## Specialist scanners

Import private local JSON reports from any of the supported scanners into a unified report:

```sh
node codesentinel/scripts/integrate.mjs /path/to/project --semgrep-report semgrep.json --gitleaks-report gitleaks.json --trivy-report trivy.json --osv-report osv.json
```

Only with explicit authorization can the integration run trusted, preinstalled binaries in an isolated environment with offline flags. It does not install scanners or download/update data; results may be stale. See [scanner integration](codesentinel/references/scanner-integration.md) for flags, coverage, privacy bounds and report status semantics.

## QA automation

```sh
node codesentinel/scripts/qa.mjs /path/to/project
node codesentinel/scripts/integrate.mjs /path/to/project --qa --qa-test-report results.json --qa-coverage-report coverage-summary.json --qa-min-lines 80
```

The QA layer identifies static test and quality candidates, imports Jest/Vitest-compatible JSON and Istanbul/Coverage.py coverage, evaluates only explicit thresholds, and maps user-defined requirement IDs to tagged test cases. Optional reviewed Node test execution requires explicit consent and an isolated runtime; see [QA automation](codesentinel/references/qa-automation.md).

## Development status

The beta includes the workflow, bounded static audit engine, four specialist scanner adapters with conservative dependency correlation, QA/test evidence automation, a reproducible labeled validation corpus, technical hardening and Brazilian compliance catalogs, assessment-based planners and adaptive project feature selection. Rule behavior, JSON imports and external launcher logic are covered by synthetic or simulated tests; live third-party scanner execution requires actual installed tools. Independent real-project validation, live third-party scanners, cross-agent behavior and qualified legal validation remain pending. Local Windows testing on Node.js 26.15.1: 68 tests, 67 passed, 0 failed, 1 skipped (directory links unavailable). The synthetic benchmark classified 47/52 cases correctly (90.38% accuracy); it is not representative of real-world detection performance.

See [LICENSE](LICENSE) for the repository's license. Please report only sanitized beta feedback; use the [security policy](SECURITY.md) for vulnerabilities in CodeSentinel itself.

## Secure-by-design and hardening

Use the `plan`, `harden`, `remediation` or `release-review` mode. For example:

> Evaluate the applicable hardening controls for this API, propose a prioritized implementation plan with regression tests, and do not modify files until I approve the scope.

> Implement the approved authorization and input-validation changes, preserve existing behavior, and propose regression tests. Do not install dependencies or run tests without separate approval.

```sh
node codesentinel/scripts/hardening-plan.mjs --catalog
node codesentinel/scripts/hardening-plan.mjs --features
node codesentinel/scripts/hardening-plan.mjs --template
node codesentinel/scripts/hardening-plan.mjs assessment.json
```

The planner accepts a separately prepared, sanitized assessment and distinguishes unassessed controls from actual reported gaps. The built-in static scans are unchanged; the catalog is not 32 new automatic detection rules. The agent implements changes only within an explicitly authorized scope. See [the hardening workflow and assessment format](codesentinel/references/security-hardening.md) for applicability, evidence, change boundaries and release limitations.

## Adaptive scope and Brazilian compliance

Use the same optional `projectProfile` in both planning helpers. Record features as present, absent or unknown; known states require sanitized evidence. Unspecified features remain unknown. Example: a one-time consumer checkout can have applicable pricing and cancellation review without subscription renewal controls. An evidence-backed absent capability produces an exclusion candidate, not a legal determination or permission to remove existing controls. Conflicting declarations are routed to review.

```sh
node codesentinel/scripts/compliance-plan.mjs --features
node codesentinel/scripts/compliance-plan.mjs --catalog
node codesentinel/scripts/compliance-plan.mjs --template
node codesentinel/scripts/compliance-plan.mjs assessment.json
```

Select the explicit `compliance` mode for an authorized, scoped review. The catalog requires explicit BR jurisdiction, includes official reference links and conceptual applicability, and distinguishes technical, documentary and operational evidence. It does not apply Brazilian law to every project, automate legal or regulatory decisions, or certify compliance. See [the workflow and assessment examples](codesentinel/references/privacy-compliance.md).

## Benchmark

```sh
node benchmarks/run-benchmark.mjs --strict-core --project .
```

See [benchmark methodology and limitations](benchmarks/README.md). This is a small original regression corpus, not an independent security certification. Known missed challenge scenarios remain visible in the scorecard.

