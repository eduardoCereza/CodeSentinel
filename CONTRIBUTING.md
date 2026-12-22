# Contributing

Contributions in English or Portuguese are welcome. Please begin by checking open issues and explaining the problem, intended behavior and test strategy. See [beta testing](BETA_TESTING.md) for reproducible feedback.

## Development

1. Fork the repository and create a focused branch.
2. Use Node.js 24 or 26. There is no npm dependency installation step.
3. Preserve the read-only default, bounded processing, data minimization and explicit authorization boundaries.
4. Add positive, negative and regression tests for a changed rule, control or parser. Use invented data only.
5. Execute the regression suite and benchmark from the repository root:

```sh
node --test tests/helpers.test.mjs tests/skill.test.mjs tests/audit.test.mjs tests/integration.test.mjs tests/qa.test.mjs tests/benchmark.test.mjs tests/hardening.test.mjs tests/compliance.test.mjs
node benchmarks/run-benchmark.mjs --strict-core
```

6. Submit a pull request with changes, evidence, actual test results, known limitations and any compatibility or privacy impact. Never redefine benchmark labels to hide known misses.

Do not paste client code, secrets, personal data, raw scanner output or exploitable project-specific details into public issues or pull requests. Use minimized synthetic reproductions. For vulnerabilities in CodeSentinel, follow [SECURITY.md](SECURITY.md).

By submitting a contribution, you confirm that you are authorized to share it under the repository's [MIT license](LICENSE).
