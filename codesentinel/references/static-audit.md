# Built-in static audit engine (v0.2.0)

Run only against an explicit, authorized local project root:

```sh
node <skill-dir>/scripts/audit.mjs <project-root>
```

The engine uses Node.js built-ins only and writes a JSON report to stdout. It does not connect to external services, execute project code, install packages, or change source files. A successful exit means a report was produced, not that the project passed a security assessment. Exit 1 indicates an execution error; the presence of findings alone does not change the exit code.

## Rule coverage

| Rule ID | Candidate | File scope |
|---|---|---|
| CS-TLS-001 | Global certificate verification override | JS/TS |
| CS-TLS-002 | TLS rejection option disabled | JS/TS |
| CS-TLS-003 | Python HTTP client verification disabled | Python |
| CS-AUTH-001 | JWT signature verification disabled | Python |
| CS-SECRET-001 | Hard-coded credential-like literal | JS/TS, Python, JSON, YAML, TOML |
| CS-SQL-001 | Interpolated SQL passed to a query method | JS/TS |
| CS-SQL-002 | Formatted SQL passed to a query method | Python |
| CS-DES-001 | Unsafe YAML deserialization method | Python |
| CS-CMD-001 | Subprocess shell enabled | Python |
| CS-CFG-001 | Application debug enabled | Python |
| CS-CI-001 | Broad workflow token permissions | GitHub Actions YAML |
| CS-CFG-002 | Privileged container setting | Compose YAML |

All automated findings are suspected candidates or informational hardening items. Severity reflects potential impact if the necessary context exists. Confirm reachability, input provenance, intended environment, library semantics and compensating controls through manual review before treating a candidate as a vulnerability. The CWE references identify weakness classes, not independently verified findings.

## Coverage and redaction

Defaults: at most 20,000 directory entries, 2,500 supported text files, 24 nested directory levels, 256 KiB per file, 32 MiB total read, 8,192 characters per reviewed line, and 500 reported findings. The report includes omission counts and a truncation indicator. Counts are for content actually visited; unsupported, unreadable, generated, lock, secret-named and linked files are excluded. UTF-8 source is expected.

The engine uses narrow single-line heuristics rather than an AST or taint analysis. It can miss aliases, multiline code, unsupported frameworks, indirect flows and secrets in excluded files. A per-line lexical guard rejects structural matches anchored inside ordinary quoted strings; it is not a parser and does not model regex literals, interpolation, multiline strings or every language construct. Comments, literal-credential heuristics, string literals and test or development fixtures may still match; review the actual context. Findings in recognizable test/example paths are tagged `context: test-or-example-path` without being suppressed, since real secrets and risks can occur there too. The engine never emits matched source text or literal credential values, but does include relative file paths and line numbers. Treat the resulting report as confidential.

For machine-readable reports, the optional `ruleId` is the stable detector identifier and `location` holds a relative `path` and 1-based `line`. Finding IDs are assigned per report and may change when the findings change. `summary` counts candidates by severity and status; `scan` records coverage. Keep the base report contract and use the existing validator when needed.

Use this tool to accelerate triage, not replace full manual QA, dependency scanning, code-flow analysis or authorized runtime security verification.

