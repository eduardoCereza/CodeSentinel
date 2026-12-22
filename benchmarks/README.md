# Validation and benchmark (v0.5.0 development preview)

Run the original labeled static corpus from the CodeSentinel repository root:

```sh
node benchmarks/run-benchmark.mjs --strict-core
node benchmarks/run-benchmark.mjs --strict-core --project /explicit/local/project
```

The benchmark creates a transient directory containing inert synthetic source/configuration fragments. It never executes the fragments, starts services, fetches dependencies, installs or runs third-party scanners. `--project` optionally adds a separate static audit of an explicitly provided real local project. That unlabelled project review is not scored as accuracy.

## Corpus and method

- 42 core cases: a positive and negative for each of 12 security and 9 QA single-file detectors.
- 10 challenge cases: multiline and indirect risk patterns, inert documentation strings, comments, and placeholders.
- Each labeled case scores the specified rule on a specified fixture path. On positive hits with a known expected line, line-location accuracy is measured separately. Project-level QA coverage observations and other rules are listed separately, not mislabeled as false positives.
- TP, TN, FP, FN and unscored cases are reported explicitly; precision = TP/(TP+FP), recall = TP/(TP+FN), specificity = TN/(TN+FP), and accuracy = (TP+TN)/all scored cases. Rates are percentages, rounded to two decimals; a zero denominator is null. The strict core gate is a regression gate, not a software release or security gate.

The method uses the general idea of labeled detector evaluation described by [OWASP Benchmark](https://owasp.org/projects/benchmark), but this is an original small-scale static corpus, **not the OWASP Benchmark project, score, or an independent exploitable-vulnerability benchmark**. Cases are deliberately adapted to documented rules, so results cannot be generalized to arbitrary applications. Challenge cases contain known weaknesses in the detection approach. Improvements made after observing benchmark results are regression evidence, not a held-out independent evaluation.

Use `baseline-v0.5.0.json` for the preserved pre-lexical-guard score and `results-v0.5.0.json` for the rerun and local self-review. Establish the same corpus and version when comparing changes. Real production software, external-scanner validation, cross-agent behavior and independent unlabeled projects require further review.

## What changed after self-review

- Malformed package manifests are recorded rather than silently ignoring JSON parsing failures.
- Structural regex matches anchored inside ordinary quoted strings are filtered using a lightweight per-line lexical guard. It does not replace a parser and does not resolve multiline constructs, aliases, taint flow, regex literals or template-expression semantics.
- Hard-coded credential matching still intentionally reviews literal values without emitting them; synthetically marked fixture values can still be reported for manual triage.

The remaining known missed cases are recorded in the scorecard; do not suppress or relabel them to improve the score. No benchmark score demonstrates absence of vulnerabilities.

