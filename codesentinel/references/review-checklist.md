# Review checklist

Select only relevant domains. For each, inspect actual controls and the related negative paths. A missing visible control is not automatically a vulnerability if another verified layer provides it.

| Domain | Inspect | Expected verification |
|---|---|---|
| Authentication and sessions | Login flows, credential storage, session expiry, revocation, reset, MFA where required | Invalid/expired credentials fail safely; session changes do not bypass intended controls |
| Authorization and tenancy | Route guards, object ownership, role checks, service and database enforcement, tenant filters | Unauthorized users cannot read or mutate another user's or tenant's records |
| Input and output boundaries | Server-side validation, parameterized queries, encoding, serialization, file handling, redirect and outbound URL policies | Invalid input is rejected; untrusted input remains data; safe output handling |
| API behavior | Resource-level checks, allowed properties, request limits, error responses, idempotency, versioning | Negative cases, oversized input limits, duplicate requests and field restrictions work as designed |
| Business logic | State transitions, financial/quantity bounds, consistency, invariants, concurrency, rollback | Invalid transitions and duplicate/racing operations cannot violate invariants |
| Data and privacy | Data classification, collection, access, encryption configuration, retention, logs, backups | Sensitive data is restricted and not unintentionally exposed |
| Configuration and secrets | Environment separation, secret references, debug settings, default permissions, security headers, CORS | Production-like config is least-privileged and fails safely when misconfigured |
| Dependencies and supply chain | Manifests, lockfiles, pinned versions, integrity, build definitions, advisory results | Verify resolved versions and applicability; separate known vulnerabilities from upgrade suggestions |
| Infrastructure and CI/CD | Container runtime user, exposed services, network boundaries, pipeline permissions and untrusted contributions | Minimal privileges, isolated environments and reviewed deployment changes |
| Frontend and accessibility | Input states, loading/error/empty paths, focus, keyboard interaction, responsive behavior | Expected behavior across sizes and accessible interactions; do not substitute automated checks for all manual tests |
| Quality and reliability | Error handling, null/edge cases, numerical limits, time zones, state, race conditions, resources | Unit, integration and edge-case tests exercise critical paths |
| Observability and resilience | Safe errors, structured logs, useful metrics, rollback/recovery, retry behavior | Failures are visible without leaking data; retries are bounded and non-duplicating |
| AI-enabled software, if present | Untrusted prompt content, tool authority boundaries, sensitive data in context, output validation, evaluation coverage | Model output cannot independently authorize privileged actions; inspect action approvals and tenant isolation |

## Review strategy

- Start with architecture and boundaries, then examine risk-relevant call chains. Follow authorization and validation into data-access layers.
- For diffs, examine changed lines plus surrounding context and shared controls. Keep unrelated legacy findings separate.
- Review tests for meaningful assertions and negative cases, not merely the presence of test files.
- When packages cannot be installed or a database/environment is unavailable, record blocked verification. Do not use unapproved live services as substitutes.
- For a small project, inspect the complete relevant surface; for a large project, state sampled areas and prioritization. Avoid claims of exhaustive review.

