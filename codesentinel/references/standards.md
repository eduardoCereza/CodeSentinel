# Standards and authoritative references

Use the most relevant reference, not every framework on every review. Consult current official documentation/advisories when possible; when unavailable, label version-specific mappings as unverified. These are source references, not a claim of compliance or certification.

- OWASP Top 10: https://owasp.org/projects/Top-ten/ — web application risk awareness.
- OWASP API Security: https://owasp.org/www-project-api-security/ — API-focused security risks.
- OWASP ASVS: https://asvs.owasp.org/ - verification requirements and security control criteria; stable version 5.0.0 at the time of this catalog's creation.
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/ - implementation patterns and security design guidance.
- MITRE CWE: https://cwe.mitre.org/ — categorize underlying weakness types; verify the specific entry.
- FIRST CVSS v4.0: https://www.first.org/cvss/v4.0/ — formal vulnerability severity assessment when metrics are supported.
- NIST SSDF: https://csrc.nist.gov/projects/ssdf — secure-development lifecycle practices.
- Vendor advisory databases and package ecosystem advisories — use for affected versions and mitigation; confirm the project's resolved version.

For quality assurance, assess functionality, reliability, usability/accessibility, performance, maintainability and security against the user's requirements. Do not imply ISO conformity from a limited audit. Reserve deeper threat modeling and formal framework mapping for scopes that justify them.

The CodeSentinel hardening catalog is an original, selective technical checklist inspired by these references, not an ASVS control-by-control crosswalk. Verify official version-specific requirements before making a formal mapping. Technical privacy safeguards are not a determination of legal compliance.

For Brazilian privacy and consumer/commercial scope, use the official source registry in compliance-catalog-br.json (LGPD, CDC, electronic commerce decree, Marco Civil, software licensing, ECA Digital, and relevant ANPD materials). It was checked on 2026-12-21. Recheck current legislation, regulations, applicability, exceptions and sector requirements when reviewing real projects. Distinguish laws/regulations, administrative guidance and original best-practice prompts. Legal decisions require qualified review.

