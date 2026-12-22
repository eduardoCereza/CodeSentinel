# CodeSentinel

**Agent Skill de Quality Assurance, segurança de aplicações e hardening — v0.6.0-beta.1**

[English](README.md) · [Changelog](CHANGELOG.md) · [Testes beta](BETA_TESTING.md) · [Contribuição](CONTRIBUTING.md) · [Segurança](SECURITY.md)

O CodeSentinel auxilia agentes de IA a revisar qualidade e segurança de software, produzir evidências, priorizar correções, planejar controles de segurança e implementar melhorias autorizadas, com verificação de regressão. Por padrão, a auditoria é somente leitura. Não executa código auditado, scanners externos ou alterações sem autorização específica.

## Instalação

Baixe o código-fonte da [pré-versão](https://github.com/eduardoCereza/CodeSentinel/releases/tag/v0.6.0-beta.1) ou clone a tag:

```sh
git clone --branch v0.6.0-beta.1 --single-branch https://github.com/eduardoCereza/CodeSentinel.git
```

Copie a pasta inteira `codesentinel/`, incluindo SKILL.md, referências e scripts, para um dos locais:

| Agente | Instalação pessoal | Instalação por projeto |
|---|---|---|
| Claude Code | `~/.claude/skills/codesentinel/` | `.claude/skills/codesentinel/` |
| Codex | `~/.agents/skills/codesentinel/` | `.agents/skills/codesentinel/` |

No Windows, `~` corresponde à pasta do usuário. No Claude Code, invoque `/codesentinel`; no Codex, `$codesentinel`. No ChatGPT, quando o recurso Skills estiver disponível, importe a pasta no formato aceito pela interface e selecione a skill. A compatibilidade depende da plataforma e ainda está sendo validada.

Os scripts opcionais utilizam Node.js (24 ou 26 recomendado) e módulos nativos, sem instalação de dependências npm.

## Exemplos de uso

> Use o CodeSentinel no modo audit. Identifique a arquitetura e os riscos aplicáveis, revise o código, apresente evidências e recomende correções e testes. Não modifique arquivos nem execute código.

> Use o modo plan para avaliar controles de segurança aplicáveis a esta API. Priorize os controles efetivamente necessários, registre o desconhecido e proponha verificações.

> Após minha aprovação do escopo, implemente as correções de autorização identificadas, preserve o comportamento existente e proponha testes de regressão. Peça autorização separada para executá-los.

## Componentes

| Componente | Finalidade |
|---|---|
| 12 heurísticas nativas de segurança | Identificar candidatos em código e configuração, sujeitos a triagem contextual |
| Integrações | Importação de relatórios Semgrep, Gitleaks, Trivy e OSV-Scanner; execução opcional autorizada |
| Quality Assurance | Revisão estática, importação de testes e cobertura, rastreabilidade de requisitos |
| 32 controles de hardening | Segurança preventiva, priorização e verificação de controles |
| 30 controles brasileiros | Privacidade, relações de consumo, licenças e governança, conforme jurisdição explícita |
| 43 características adaptativas | Seleção de controles por capacidades presentes, ausentes ou desconhecidas |
| 8 modos | Audit, focused, plan, remediation, harden, compliance, verification e release-review |

Um sistema sem assinaturas não precisa receber controles de renovação de assinatura quando essa ausência é demonstrada. Uma API sem navegador, uma ferramenta offline e um SaaS têm perfis distintos. Ausência de evidência não prova ausência de uma capacidade.

## Utilitários

Na raiz deste repositório:

```sh
node codesentinel/scripts/inventory.mjs /caminho/do/projeto
node codesentinel/scripts/audit.mjs /caminho/do/projeto
node codesentinel/scripts/qa.mjs /caminho/do/projeto
node codesentinel/scripts/integrate.mjs /caminho/do/projeto --qa
node codesentinel/scripts/hardening-plan.mjs --catalog
node codesentinel/scripts/compliance-plan.mjs --features
node codesentinel/scripts/compliance-plan.mjs --catalog
```

Consulte as referências em [codesentinel/references/](codesentinel/references/) e a documentação de [relatórios](codesentinel/references/report-format.md), [hardening](codesentinel/references/security-hardening.md), [compliance](codesentinel/references/privacy-compliance.md) e [integração](codesentinel/references/scanner-integration.md).

## Validação e limitações

Na validação local de pré-publicação (Windows, Node.js 26.15.1), foram obtidos 67 testes aprovados, 0 falhas e 1 ignorado por indisponibilidade de links de diretório. No corpus sintético de 52 casos, 47 classificações foram corretas (90,38%), com 5 falsos negativos e nenhum falso positivo nesse corpus. Os 42 casos centrais passaram no critério de regressão.

Esses números não demonstram a segurança de projetos reais. A execução com scanners externos reais, o comportamento em outros agentes e a validação independente ainda precisam ser avaliados. O catálogo de compliance não determina conformidade jurídica. O CodeSentinel não substitui revisão humana especializada.

```sh
node --test tests/helpers.test.mjs tests/skill.test.mjs tests/audit.test.mjs tests/integration.test.mjs tests/qa.test.mjs tests/benchmark.test.mjs tests/hardening.test.mjs tests/compliance.test.mjs
node benchmarks/run-benchmark.mjs --strict-core
```

Consulte a [metodologia do benchmark](benchmarks/README.md) e participe da [validação beta](BETA_TESTING.md).

Licença: [MIT](LICENSE).
