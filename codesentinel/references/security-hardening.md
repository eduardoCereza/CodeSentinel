# Secure-by-design and hardening workflow

Use this workflow for new features, architectural changes, remediation, preventive hardening, or release reviews. The [original technical control catalog](hardening-catalog.json) defines 32 reusable controls, with applicability, implementation guidance, verification criteria, planning priority and change boundaries. It draws on secure-development concepts from OWASP ASVS 5.0, OWASP API Security, the OWASP Cheat Sheet Series and NIST SSDF (see standards.md). It is not a reproduction of those frameworks, a complete coverage mapping, or a certification.

Use the optional capability profile from project-features.json, as described in privacy-compliance.md: present or absent features require sanitized evidence, omissions are unknown. Catalog applicability hints suggest relevant controls or exclusion candidates, and contradictory declarations go to scope review, not implementation. Even an explicit feature absence does not automatically remove existing security controls. Use actual architecture rather than a universal SaaS checklist.

## 1. Select and assess controls

- Establish the authorized root, feature, environment, stack and data classes. Identify security-sensitive assets, actors, trust boundaries, dependencies and business invariants. Ask for missing context when it changes the security design; otherwise document assumptions.
- For existing software, inspect architecture, relevant routes, services, data access, identity provider configuration, deployment definitions and tests. Follow enforcement through server/database layers. For new software, classify planned controls separately from implemented ones.
- Select controls based on their `appliesWhen` conditions, risk and project requirements. Do not impose web controls on a CLI or password storage on an application that delegates authentication. Absence from repository code may reflect a verified external control, or simply unknown deployment evidence.
- Assign each control a status: `verified` (relevant control and its claimed verification supported by actual evidence), `partial` (control exists but scope, enforcement or required verification is incomplete), `missing` (applicable and absent based on inspected evidence, including compensating layers), `unknown` (insufficient evidence or not reviewed), or `not-applicable` (documented scope rationale). Treat planned work as not implemented. Never upgrade status based only on configuration presence, scanner silence or proposed tests.
- Record sanitized file/line, trusted configuration metadata, actual test output or a scope rationale; omit secrets, private data and raw production logs. Separate control gaps from confirmed vulnerabilities in the ordinary finding report.

## 2. Plan and prioritize

When Node.js is available, use the read-only planning helper to obtain the catalog, a blank assessment or a deterministic plan:

```sh
node <skill-dir>/scripts/hardening-plan.mjs --catalog
node <skill-dir>/scripts/hardening-plan.mjs --features
node <skill-dir>/scripts/hardening-plan.mjs --template
node <skill-dir>/scripts/hardening-plan.mjs assessment.json
```

The assessment is a separate user-approved local JSON input, not a generated vulnerability scan. In read-only mode, present it in the response or use an explicitly approved scratch location; do not create files in the target project. Example (hypothetical, not a real finding):

```json
{
  "schemaVersion": "1.0",
  "controls": [
    {"id":"HARD-06","status":"partial","evidence":"Synthetic example: one mutation lacks the service-layer permission check."},
    {"id":"HARD-03","status":"not-applicable","evidence":"Synthetic example: the identity provider alone stores passwords."},
    {"id":"HARD-14","status":"unknown"}
  ]
}
```

Omitted controls remain unknown. For assessed non-unknown controls, provide a sanitized evidence/rationale string (1–2000 characters). Override a default priority only for partial/missing controls, using `priority` (P0–P3) and a nonempty `priorityReason`. Default priorities are design/implementation planning hints, not CVSS or confirmed vulnerability severity. P0 requires urgent project-specific justification; do not mark every control P0. The helper does not echo free-text evidence, independently verify declarations, examine source files, apply patches or run tests. It reports ordered actions, unknowns to investigate, assessor-declared verification/exclusions, scope exclusion candidates/conflicts and limitations. A green score or automatic release approval is intentionally absent.

For each selected action, create a scoped implementation item with control ID, evidence, affected files/layers, proposed design, priority and dependencies, compatibility risks, acceptance tests, rollback approach, and approval/owner requirements. Sequence prerequisites before dependent changes even if a simple priority sort suggests otherwise. Prefer the smallest coherent increment that preserves intended behavior. Treat security controls as design requirements, not generic snippets to paste into every stack.

## 3. Implement only within explicit authorization

In remediation or harden mode, edit the approved code and tests using the project's existing framework, conventions and supported primitives. A request to plan, audit, evaluate, or suggest changes is not permission to edit. A request to implement scoped code fixes is not permission to perform operational side effects. Before coding, check the current diff without discarding existing work, inspect relevant implementation and versions, and identify migration risks and test prerequisites.

- Prefer centralized trusted enforcement to scattered frontend checks. Treat user/model inputs as untrusted, enforce schema and authorization, use parameterized queries and supported framework APIs. Avoid custom cryptography, bespoke authentication, or weakening verified controls to make a test pass.
- Keep policy values (password work factors, token lifetimes, origins, quotas, MFA scope, retention and CSP directives) tied to risk, framework behavior and user requirements. Do not invent universal settings or claim that a copied snippet guarantees protection.
- Preserve contracts and existing access where safe. If a correction needs a breaking API, identity, database or deployment change, explain affected users, compatibility strategy, phased rollout and recovery before crossing that boundary; obtain explicit approval for consequential scope changes.
- Add or update focused synthetic positive, negative and edge-case tests with meaningful assertions. If a test reveals another issue outside scope, report it and request expanded authorization rather than silently refactoring unrelated modules.

The catalog boundary labels flag impact areas, not permissions. For every code change require scoped edit authorization; for operational changes require separate approval:

| Boundary | Additional considerations |
|---|---|
| design-review / code-review | Review affected call chains and acceptance criteria; keep unapproved modules unchanged. |
| configuration-review / identity-change | Review proxy, cookie, identity-provider, tenancy and policy compatibility; do not lock out real users or change live settings. |
| data-change | Propose reviewed migrations and compatible recovery; never apply to a real database or delete user records without separate authorization. |
| key-management-change | Never print, export or rotate real secrets/keys automatically. Coordinate migration and rotation with the owner. |
| dependency-change | Propose compatible version changes and review locks; obtain permission before downloading/installing/updating dependencies or consulting external services with project data. |
| infrastructure-change | Plan deployment, backups, restoration and monitoring; do not deploy, provision, modify live services, operate on production data or incur costs without separate authorization. |
| owner-review | Escalate policies, responsibilities, incidents and legal decisions; do not act as the organization or send notifications. |

## 4. Verify, re-assess and report

Review the resulting diff and related call paths; rerun bounded read-only helpers when available. Run project tests only when expressly authorized, in an isolated environment with synthetic data, with commands and side effects reviewed. Record exact commands, attempted scope and observed results (passed, failed, blocked or not run). A proposed test or a changed line is not proof of a fixed issue. If tests are blocked or operational evidence is missing, retain partial/unknown status and report what needs independent confirmation.

For each item link its control ID, changed files or no-change reason, risk/compatibility, verification evidence, status after review, remaining work and an applicable backout plan. Keep the ordinary QA/security findings report separate from control assessments; report changes and coverage honestly.

## 5. Release review

Review applicable controls, findings, unresolved P0/P1 actions, test results, deployment assumptions, backups/recovery (when relevant), and residual risks. Report blockers and evidence gaps. Never declare an application safe, compliant or approved for release from catalog counts, passing unit tests, or a static scan. An authorized project owner makes release and risk-acceptance decisions. Use the separate privacy-compliance workflow when requested; qualified human validation remains necessary.
