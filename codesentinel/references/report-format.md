# Report format

Render a concise Markdown report by default. Use IDs such as CS-001. Include the scope, actual actions, assumptions and limitations; give a summary of confirmed vs. suspected vs. informational findings. Sort actionable findings by severity and confidence. Each finding should include:

- ID, title, domain, severity, status, confidence and priority.
- Evidence (sanitized source location and observation, or an authorized test result).
- Impact and prerequisites; distinguish observed from potential effect.
- Recommended fix and regression verification (proposed or executed).
- Relevant references, if verified; otherwise state none.
- Any decisive limitations or evidence still needed.

Close with prioritized next steps, test execution summary and unreviewed areas. If no issues were identified, say "No findings were identified in the reviewed scope," then note coverage limits.

## Machine-readable contract (optional)

Use UTF-8 JSON with the following keys. Additional fields are allowed but keep sensitive values out. Run the bundled validator if Node.js is available. Structural validation does not validate a vulnerability or certify the reviewed software.

```json
{
  "schemaVersion": "1.0",
  "scope": "Local project, authentication service",
  "mode": "audit",
  "findings": [
    {
      "id": "CS-001",
      "title": "Missing ownership verification",
      "domain": "authorization",
      "severity": "high",
      "status": "suspected",
      "confidence": "medium",
      "priority": "P1",
      "evidence": "Hypothetical: handler passes record ID; ownership guard has not been inspected.",
      "impact": "Potential cross-account access if no downstream control exists.",
      "recommendation": "Verify ownership at the service or data-access boundary.",
      "verification": "Proposed: test that a second synthetic account cannot access the first account's record.",
      "references": []
    }
  ],
  "tests": [
    {"name": "Cross-account authorization regression", "status": "not-run", "details": "Awaiting isolated fixtures"}
  ],
  "limitations": ["Downstream service was unavailable for inspection."],
  "nextSteps": ["Inspect downstream authorization and run isolated tests."]
}
```

Enums: mode = audit, focused, plan, remediation, harden, compliance, verification, release-review; severity = critical, high, medium, low, info; status = confirmed, suspected, informational; confidence = high, medium, low; priority = P0, P1, P2, P3; test status = passed, failed, not-run, blocked. Empty findings and tests arrays are valid. Prefer relative file paths and real line ranges within evidence strings. Do not include hypothetical examples as real findings.

For planning, hardening or release review, also summarize the separately assessed technical control IDs, status, evidence, implementation/verification steps, changes made (if authorized), compatibility/rollback considerations, and residual risks. Use the separate contract in security-hardening.md and hardening-plan.mjs for machine-readable control assessments/plans; it is not the findings schema above. A missing or unknown control is not automatically a confirmed vulnerability. Never treat a planner output, a passing test suite or an empty finding list as release approval.

For adaptive control review, identify confirmed capability evidence, unknowns, exclusion candidates and contradictory declarations. For BR compliance, use the separate contract in privacy-compliance.md and compliance-plan.mjs: report jurisdiction/assumptions, selected control IDs, technical/documentary/operational evidence gaps, legal source context, recommended technical changes, draft versus approved policies, responsible reviewer roles and unresolved questions. Do not label a control gap as a confirmed legal violation or an application as compliant. The helpers cannot determine legal applicability, truth of declarations, or release approval.

