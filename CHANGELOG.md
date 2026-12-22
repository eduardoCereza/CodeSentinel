# Changelog

## 0.6.0-beta.1 — 2026-12-22

First public beta package, based on the v0.5.2 development preview.

### Added
- English and Brazilian Portuguese installation and usage documentation.
- MIT license, contribution guidelines, security disclosure policy, and beta testing protocol.
- Issue templates for ordinary bugs, feature suggestions, and sanitized beta feedback.
- GitHub Actions regression suite for Windows and Linux, targeting Node.js 24 and 26.
- Version marker and release notes.

### Validation before packaging
- Windows / Node.js 26.15.1: 67 passed, 0 failed, 1 skipped (directory links unavailable).
- Original synthetic corpus: 42/42 core cases correct, 47/52 total; 5 false negatives remain.
- No new detection rules or changed security heuristics in this packaging release.

### Known limitations
- Independent real-project validation, cross-agent behavior, live third-party scanner execution, and qualified legal review are pending.
- Static heuristics have known blind spots: multiline and indirect patterns; no generalizable detection rate.

## 0.5.2 — Development preview
- Evidence-backed project capability assessment; conditional hardening and Brazil-specific compliance catalogs.
- 32 technical controls, 30 Brazilian privacy/consumer/governance controls, and 43 project capabilities.

## 0.5.1 — Development preview
- Secure-by-design and technical hardening catalog; deterministic assessment-based planning.

## 0.5.0 — Development preview
- Original 52-case benchmark, preserved baseline, lexical filtering, and malformed-manifest handling.

## Earlier development
- Portable skill structure; 12 native security heuristics; four scanner adapters; QA, coverage, traceability, and authorization-aware workflows.
