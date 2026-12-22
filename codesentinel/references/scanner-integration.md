# Specialist scanner integration (v0.3.0)

The integration composes the built-in audit with four external scanners or imported JSON reports. It produces one schema-compatible JSON report. It does not install scanners, update databases, contact services itself, or claim that imported findings are independently confirmed.

## Import existing reports (default)

Run from the project containing the CodeSentinel skill, with an explicit authorized target and trusted local JSON files:

```sh
node codesentinel/scripts/integrate.mjs /path/to/project --semgrep-report semgrep.json --gitleaks-report gitleaks.json --trivy-report trivy.json --osv-report osv.json
```

Supply any subset of flags. An unrequested scanner is recorded as `not-requested`, not a passed scan. Inputs are capped at 16 MiB per report, with up to 2,000 normalized findings and 10,000 traversed rows per scanner. Oversized, invalid, malformed, unreadable or incomplete reports have explicit status. Relative paths are interpreted against the target root; external absolute paths, traversal and unsafe names are withheld. No original file contents, scanner messages, fixes, token values or arbitrary advisory URLs are included.

| Input | Expected JSON shape | Normalized scope |
|---|---|---|
| Semgrep CE | object with results, errors | SAST rule, severity, file and line |
| Gitleaks | array of findings | secret match metadata, file and line; never secret or match |
| Trivy | object with Results array | vulnerabilities, misconfigurations, secrets |
| OSV-Scanner v2 | object with results, packages and vulnerabilities | package/version/ecosystem and advisory aliases |

Report sources retain scanner, rule/advisory identifier, import/execution mode, and reported severity where available. Unknown severity is marked unspecified rather than inventing CVSS. Gitleaks has a high potential-impact triage estimate, not a vendor severity. Severity, applicability and remediation require manual review.

## Optional execution (explicit authorization required)

Only run trusted, already installed scanner executables against the authorized local project. Use absolute binary paths; Windows requires .exe rather than shell wrappers. Review external scanner configuration, target files, and applicable organizational policy. Configure a genuinely isolated, network-blocked environment; offline flags reduce network activity but cannot sandbox third-party software.

```sh
node codesentinel/scripts/integrate.mjs /path/to/project --run --semgrep-bin /absolute/semgrep --semgrep-config /absolute/reviewed-rules.yml --gitleaks-bin /absolute/gitleaks --trivy-bin /absolute/trivy --osv-bin /absolute/osv-scanner
```

On Windows, quote paths, e.g. `--gitleaks-bin "C:\\Tools\\gitleaks.exe"`. A report import and binary execution for the same scanner are mutually exclusive. Use `--run` with one or more binary flags. Semgrep requires reviewed local rules; no registry config is fetched. Trivy and OSV require pre-existing local databases where applicable; they will not download or update them in the integration. If version-specific flags are unsupported, use that installed version's documented offline command and import its JSON instead. Scanner execution is limited to 120 seconds and 16 MiB captured output per scanner; raw stderr is not emitted.

The launcher uses a restricted environment of OS/runtime and cache-location variables rather than passing API credentials or arbitrary scanner-option variables. This does not prevent a trusted tool from reading its own config/cache or launching internal processes; isolate the runtime. Never pass a binary from untrusted source code, a shell script supplied by a repository, or remote rules.

## Correlation and safety

Merge dependency findings only when the same source manifest, normalized ecosystem, name, installed version and overlapping recognized advisory IDs/aliases agree. Preserve the original scanners, all recognized aliases, and candidate fix versions; retain the highest reported severity. Do not merge separate secrets or code findings based only on filename or line number. Unknown locations/versions/ecosystems are not correlated.

The integration does not expose raw scanner matches or secret fields. Metadata such as paths and identifiers can still be sensitive: review the unified report before sharing. Imported raw scanner reports may include actual credentials even when logs are redacted; keep raw reports private and outside committed files. Do not paste them into chat unredacted.

`integrations` records each external scanner's status (`completed`, `partial`, `invalid`, `failed`, `unavailable`, `not-requested`) and normalized count; exit 0 means all requested report integrations completed, 2 means one or more failed/partial/invalid/unavailable, and 1 is a CLI error. No finding-based release gate is applied. A successful integration is not a passed security assessment. Reported results may be stale and coverage may be incomplete.

## Official documentation

- [Semgrep JSON and SARIF fields](https://semgrep.dev/docs/semgrep-appsec-platform/json-and-sarif)
- [Semgrep CLI](https://semgrep.dev/docs/cli-reference/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Trivy filesystem CLI](https://trivy.dev/docs/latest/references/configuration/cli/trivy_filesystem/)
- [OSV-Scanner output](https://google.github.io/osv-scanner/output/)
- [OSV-Scanner offline mode](https://google.github.io/osv-scanner/usage/offline-mode/)

