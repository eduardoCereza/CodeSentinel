# QA and testing (v0.4.0)

CodeSentinel combines bounded static QA observations, imported results, optional explicitly authorized Node.js test execution, coverage thresholds and requirements-to-case traceability. It never invents business rules, case outcomes or coverage. It cannot guarantee correct software behavior.

## Static QA

```sh
node codesentinel/scripts/qa.mjs /path/to/project
```

The engine reuses the bounded read-only file traversal. It detects conventional JS/TS and Python test paths and known framework hints. Heuristics include focused, skipped and unfinished test declarations; Python skip/expected-failure decorators; trivial assertions; empty exception handlers; async callbacks in forEach; Python mutable default arguments and ignored exceptions. A malformed package manifest is reported rather than silently omitting its framework hints. These are candidates, not confirmed bugs. Absence of conventional test files establishes only an observation, not absence of testing. It excludes unsupported, linked, generated and sensitive-named files. Review relevant business rules manually.

## Import tests and coverage

```sh
node codesentinel/scripts/qa.mjs /path/to/project --test-report results.json --coverage-report coverage-summary.json --min-lines 80 --min-branches 70
```

Repeat `--test-report` for up to eight private Jest/Vitest-compatible JSON or CodeSentinel native Node summaries. Counts must be internally consistent. Only numeric outcomes and explicitly tagged case IDs are retained, not raw test titles, logs, messages or code. Reports are untrusted observations and may be stale or incomplete. Coverage supports Istanbul JSON summary and Coverage.py JSON totals, recomputing percentages from valid counts. Zero/missing metrics cannot satisfy an explicit threshold. A threshold is user-supplied (there is no default); the examples use illustrative values. Coverage alone does not establish behavioral correctness.

### Requirement traceability

Provide an explicit JSON contract authored by the project owner:

```json
{"requirements":[{"id":"REQ-LOGIN","cases":["CASE-LOGIN-OK","CASE-LOGIN-DENIED"]},{"id":"REQ-ORDER","cases":["CASE-ORDER-BOUNDARY"]}]}
```

IDs must use `REQ-` or `CASE-` followed by uppercase alphanumeric/hyphen characters. Mark case IDs in corresponding test titles, for example `[CASE-LOGIN-DENIED] rejects an unauthorized account`. Each explicit case must have accepted evidence. A failed case makes its requirement failed; skipped, mixed, missing and unexecuted cases remain not verified. Requirements without mapped cases are unmapped. No free-text acceptance criteria are inferred, and an ID match is not proof that a test asserts the correct behavior.

```sh
node codesentinel/scripts/qa.mjs /path/to/project --test-report results.json --requirements requirements.json
```

## Optional execution

Only execute reviewed test files when explicitly authorized; a test executes arbitrary project code and can have side effects. Run on an isolated, network-blocked environment with synthetic data, no production credentials, and reviewed dependencies/configuration. CodeSentinel does not create a sandbox or install dependencies. The launcher accepts explicit relative conventional JS test files (.js/.mjs/.cjs), rejects path traversal/links and uses the current Node runtime and a custom numeric-only reporter, without invoking package scripts or a shell. It limits execution to 120 seconds and captured output to 16 MiB.

```sh
node codesentinel/scripts/qa.mjs /path/to/project --run-node-tests --test-file tests/example.test.mjs
```

Repeat `--test-file` for additional explicitly authorized files (max 50). Use an installed Node version that supports the test:summary event and custom ESM reporters. Other frameworks should execute their reviewed test workflow independently and import a JSON report.

## Combined security and QA

```sh
node codesentinel/scripts/integrate.mjs /path/to/project --qa --qa-test-report results.json --qa-coverage-report coverage-summary.json --qa-min-lines 80 --qa-requirements requirements.json
```

The unified report retains scanner status, security/QA findings, per-test summaries and a QA gate. Prefix standalone QA flags with `--qa-` in the integrated command. `--qa` alone runs static observations only.

Gate: `not-configured` means no requested test/coverage/contract evidence; `observed-only` means imported coverage without explicit criteria; `passed` means requested criteria and accepted tests passed; `review-required` means requested evidence was missing, incomplete, failed, skipped/pending or unmet. This is not a release approval or a severity gate. Exit 0 indicates report generated without a requested evidence failure, 2 indicates review required (or partial specialist integration), and 1 indicates invalid CLI input/error.

## Official sources

- [Node test runner and reporters](https://nodejs.org/api/test.html)
- [Jest CLI](https://jestjs.io/docs/cli)
- [Vitest JSON reporter](https://vitest.dev/guide/reporters.html)
- [Istanbul JSON summary reporter](https://istanbul.js.org/docs/advanced/alternative-reporters/)
- [Coverage.py JSON reporting](https://coverage.readthedocs.io/en/latest/commands/cmd_json.html)

