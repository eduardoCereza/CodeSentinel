# Triage and evidence

## Status and confidence

- **confirmed:** inspected evidence establishes the defect and relevant execution path, or a controlled test reproduced it. Record prerequisites and any mitigating control.
- **suspected:** a plausible weakness exists but reachability, configuration, authorization context, or reproduction remains unresolved. State the missing evidence.
- **informational:** improvement, maintenance matter, or hardening opportunity without established harmful behavior.

Use high confidence for direct and complete evidence, medium for incomplete but substantial evidence, low for preliminary indications. Do not label low-confidence speculation confirmed.

## Severity

Use `critical`, `high`, `medium`, `low`, or `info`. Assess practical impact and prerequisites in the actual authorized context. A code pattern alone does not determine severity.

| Level | Default interpretation |
|---|---|
| Critical | Credible severe compromise of essential trust boundaries, highly sensitive data, or system integrity with serious scope of impact |
| High | Significant unauthorized access, impactful data alteration/disclosure, or failure of an important security/business control |
| Medium | Material but more constrained impact, or meaningful defect with restrictive prerequisites |
| Low | Limited impact, localized quality defect, or modest risk |
| Info | No established direct risk; hardening or maintainability advice |

Use qualitative severity for QA and incomplete security assessments. Provide a CVSS v4.0 score and vector only when enough facts support all required metrics; use the official calculator/specification or an independently verified implementation. Do not invent a number. Document assumptions and keep environmental priority separate.

## Priorities

- P0: immediate containment or stop release if materially applicable.
- P1: fix before the next relevant release.
- P2: plan and track remediation.
- P3: optional hardening or improvement.

These are CodeSentinel workflow labels, not official standards. Consider exposure, users/data, exploitability, operational constraints, and confidence. Escalate uncertainty rather than presenting guesses as fact.

## Evidence and false positives

Use exact relative paths and line ranges; when reviewing a runtime-only finding, record the authorized test and sanitized observation. Identify root cause, what is affected, prerequisites, impact, and why known controls do not address the issue. Reference real CWE/OWASP identifiers only if verified. For dependency findings, record the resolved version, advisory ID, affected range, fix availability, date/source and applicability. Do not infer that an outdated dependency is necessarily vulnerable.

Do not display raw secrets; recommend rotation/revocation and owner-led incident assessment when evidence warrants. A verified fix needs a retest or explicit code evidence with limits.

