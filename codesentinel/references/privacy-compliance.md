# Adaptive privacy and compliance review

Use for privacy-by-design, LGPD, consumer or licensing review. The original [Brazilian catalog](compliance-catalog-br.json) has 30 selective review prompts, legal-source identifiers, applicability conditions, evidence categories and responsible reviewer roles. The supplied jurisdiction is Brazil only. Do not use this catalog as a legal opinion, exhaustive crosswalk, general list of mandatory app features or certification. Check current official sources and qualified human review for legal applicability, including sector-specific and cross-border rules. Use the relevant current laws and regulations; catalog citations are starting points.

## 1. Establish actual capabilities

Load [project-features.json](project-features.json). In the authorized project, identify data flows, user groups, product model, intended audience, jurisdiction, integrations, payment methods, deployment and security features. Inspect relevant files and trusted owner information; distinguish runtime evidence from repository configuration. Do not assume all applications are SaaS, all SaaS have subscriptions, all web apps use tracking, all apps store passwords, or all AI apps process personal data.

Use the same optional `projectProfile` object for both planning helpers. Feature values are `present`, `absent`, or `unknown`. Each known state requires a short, sanitized evidence statement. A missing directory, a scan with no candidates, a project label, an undocumented config or lack of access is not proof of absence. Ask owners when a missing fact changes applicability. Omitted features remain unknown.

Catalog `appliesIf` is an OR of AND groups of feature IDs: each group requires all features; any true group is a candidate for applicability. For an empty group list, always review scope. If all groups are ruled out by declared absent capabilities, the helper returns an exclusion candidate; if insufficient facts remain, it returns undetermined. The human assessor still checks `appliesWhen`, legal scope and exceptions. A profile cannot independently assert facts or resolve legal applicability. An assessment status inconsistent with the capability hint goes to `scopeConflicts` for review rather than automatic remediation. Exclusion candidates are not confirmed non-applicability; no existing control is automatically removed.

## 2. Select relevant Brazilian control prompts

Explicitly establish BR scope. If another jurisdiction applies or is unclear, do not apply the Brazilian catalog silently; ask or produce a general technical privacy plan and recommend local source review. Check whether personal data, an internet application, consumer relationships, online contracting, paid offerings, subscriptions, marketing, third-party components, AI or minors are actually relevant. Examples:

- Local offline CLI with no consumer relationship, browser or tracking: subscription, cookie and checkout prompts should not be remediation tasks. Sensitive data and licensing still need independent scope determination.
- Paid one-time consumer web service without subscriptions: review the applicable price, contracting, support and refund prompts; do not impose subscription renewals.
- Application using delegated identity: do not require its own password hashing or MFA implementation unless actual obligations/architecture justify the control.
- AI feature with no consequential personal-data decisions: assess honest AI claims and technical hardening, not automatically LGPD art. 20. If the audience includes children or likely access by them, escalate current ECA Digital scope and safeguards.

The Brazilian catalog distinguishes `legal-context` (a topic anchored in legislation requiring applicability review), `guidance` (interpretive or design guidance), and `best-practice` (recommendation, not a universal legal duty). Consent is one possible basis; do not silently decide the basis, contractual terms, applicability, retention, refunds, notification deadlines or any legal exception. For cookies, inspect actual tracker behavior and approved bases; no universal banner requirement for an app with no trackers. For access logs, verify the provider category and the distinction between regulated access records and arbitrary application logs. For incident communication, determine the trigger, controller, current regulation, knowledge and special rules with accountable people. Never automatically compute a legal deadline, send notifications or declare no obligation.

## 3. Evidence and planning

Use non-sensitive source references and synthetic tests: 
- technical: relevant code/configuration, verified synthetic behavior or actual authorized test results;
- documentary: approved policy, agreement, data-map or review record metadata;
- operational: actual approved process/owner evidence, e.g. request handling or a tabletop/restore exercise.

Use `supported` only when the assessor has evidence in every category required for that prompt; `partial` for incomplete support; `gap` for an observed applicable gap, not a legal conclusion; `unknown` when evidence or scope is insufficient; `not-applicable` only with a scoped rationale. Do not equate a drafted policy, screenshot, source file, scanner silence or test pass with compliant operations. Keep legal determinations and residual uncertainty separate. Mark draft documentation as draft and verify it accurately describes actual behavior.

The optional local helper accepts a separately prepared sanitized assessment; do not create files in the target repository without permission:

```sh
node <skill-dir>/scripts/compliance-plan.mjs --features
node <skill-dir>/scripts/compliance-plan.mjs --catalog
node <skill-dir>/scripts/compliance-plan.mjs --template
node <skill-dir>/scripts/compliance-plan.mjs assessment.json
```

Hypothetical single-purchase web app (not a real legal finding):

```json
{
  "schemaVersion": "1.0",
  "jurisdiction": "BR",
  "projectProfile": {
    "consumer_relationship": {"state":"present","evidence":"Synthetic owner-supplied B2C scope."},
    "paid_offering": {"state":"present","evidence":"Synthetic purchase workflow."},
    "online_contracting": {"state":"present","evidence":"Synthetic checkout."},
    "subscriptions": {"state":"absent","evidence":"Synthetic single-purchase contract and payment flow."}
  },
  "controls": [
    {"id":"BR-23","status":"partial","evidence":{"technical":"Synthetic checkout displays subtotal only."}},
    {"id":"BR-25","status":"not-applicable","rationale":"Synthetic one-time purchase model without renewal."}
  ]
}
```

Evidence/rationale strings are bounded and never echoed by the helper. Allowed evidence categories are `technical`, `documentary`, and `operational`; supply actual sanitized references in the assessment, not payloads. For partial/gap controls only, an optional `priority` (P0–P3) override requires `priorityReason`. Default priorities are planning hints, not legal severity ratings. An unsupported known state is invalid. The helper returns ordered actions, unknown review candidates, scope exclusions, conflicting declarations and reported support/exclusions with evidence-category gaps and human review roles. It never inspects an actual application, automatically edits code, calculates legal deadlines, or verifies those declarations. Legal determination and release review always remain not-determined.

## 4. Implement and verify in approved scope

In compliance mode default to read-only review/drafts. If the user explicitly authorizes scoped changes, use the security-hardening workflow to implement technical features based on approved requirements and documented policies; add synthetic regression tests. Separate editorial drafts (privacy notices, terms, processor agreements, data inventory, incident runbook) from approved policies. Never invent names, identifiers, contact details, legal bases, periods or contractual obligations. Flag placeholders and owner review. Do not silently add subscriptions, tracking, identity systems or other product features solely because a checklist mentions them.

Treat data request, deletion, retention, consent, billing and incident features as sensitive. Never act on actual data subjects, delete real records, change live billing/renewal, process real payments/refunds, rotate credentials, publish policies, accept/execute contracts, provision services or contact regulators/vendors/customers without separate explicit authorization. Qualified humans approve legal applicability, terms and operational decisions; an agent may prepare drafts and non-destructive technical changes only within scope.

In reports separate recommended technical changes, documented/open owner decisions, applicable legal context, source versions and dates, actual evidence, test outcomes, unavailable areas, and exclusions/rationales. Avoid 'LGPD approved', 'legally compliant', 'no risk of lawsuit' or equivalent claims. Do not send any personal or confidential project information to external research services; public law research must avoid private data.
