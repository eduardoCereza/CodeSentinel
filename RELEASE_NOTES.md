# CodeSentinel v0.6.0-beta.1

First public beta of CodeSentinel, a portable defensive QA and application security Agent Skill. The beta invites independent testing in Claude Code and Codex on authorized projects.

## Highlights
- 12 native static security candidate detectors, plus QA heuristics.
- Optional integrations with Semgrep, Gitleaks, Trivy and OSV-Scanner.
- 32 technical hardening controls, 30 Brazil-specific privacy/compliance controls and 43 adaptive project capabilities.
- Read-only audit by default; authorized implementation and verification modes.
- Bilingual documentation, MIT license, contribution guidelines, feedback templates and cross-platform CI configuration.

## Pre-publication validation
On Windows with Node.js 26.15.1: 67 of 68 tests passed, none failed, and one was skipped because directory links were unavailable. The synthetic benchmark passed the 42-case core gate; 47 of 52 total classifications were correct (90.38%) and 5 false negatives remain. These numbers are synthetic regression evidence, not proof of application security.

## Install and participate
See [README.md](README.md), [README.pt-BR.md](README.pt-BR.md), and [BETA_TESTING.md](BETA_TESTING.md). Copy the entire `codesentinel/` folder to your agent's skills directory. Share sanitized feedback with the beta template.

**Prerelease:** real-project independent validation, live third-party scanners, cross-agent behavior and qualified legal review remain pending. No certification or autonomous authorization is implied.
