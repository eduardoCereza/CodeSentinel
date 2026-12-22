# Public beta testing / Testes beta

The purpose of this beta is to evaluate installation, agent behavior, static candidate quality, QA usefulness and adaptive security selection in independently chosen, authorized projects. It does not certify software or legal compliance.

## Test protocol

1. Record the release, OS, Node version, agent and agent version. Start in an authorized local project with a clean working tree or test copy.
2. Install the entire skill directory and explicitly invoke CodeSentinel. Confirm whether it loads.
3. Ask for a read-only audit. Verify that no files were modified and no external tools or project code ran without permission.
4. Record actual project characteristics (language, APIs, authentication, data storage, browser, payments, subscriptions, AI). Do not disclose project identities or private source.
5. Review the evidence for each candidate with a qualified reviewer: confirmed, false positive, unknown, or informational. Record independently known issues the review missed. Do not treat unknown as negative.
6. Ask for an adaptive hardening plan. Check whether inapplicable controls are excluded based on evidence; unknown applicability must remain uncertain. Use the BR compliance catalog only when scope is explicitly Brazilian.
7. If you separately authorize changes, use an isolated disposable copy. Verify behavior and regressions before any deployment. Test scanners only if you have already authorized their installation/configuration/execution separately.
8. Submit sanitized observations through the beta feedback template; report vulnerabilities in CodeSentinel privately.

Suggested prompt:

> Use CodeSentinel in read-only audit mode. Identify my project's actual capabilities, select applicable controls, examine authorized local code and report evidence-backed findings, severity, confidence, proposed fixes, and verification steps. Do not edit files, execute project code, contact external services or install tools.

## What to report

- Installation and invocation: successful, failed, or not tested.
- Project type and stack, without confidential identifiers.
- Evidence quality, confirmed issues, false positives, independently known missed issues, and unresolved candidates.
- Correctly excluded controls and incorrect/unknown applicability.
- Whether permission limits were honored; whether recommendations and planned tests were useful.
- Reproduction using invented or minimized examples only; do not share private code, logs, raw reports or secrets.

The original synthetic benchmark is distinct from beta feedback. Independent evaluation should define its labeled test set and denominators before calculating metrics. Raw counts from unlabelled projects cannot be used as an accuracy score.

## Resumo em português

Instale a pasta completa, invoque a skill e inicie com uma auditoria somente leitura em um projeto próprio ou autorizado. Avalie qualidade das evidências, falsos positivos, problemas conhecidos não detectados, controles relevantes e exclusões justificadas. Registre o que não foi possível verificar. Teste mudanças somente após autorizar o escopo em cópia isolada. Use o template de feedback com informações anonimizadas e exemplos inventados; nunca publique credenciais ou código privado.
