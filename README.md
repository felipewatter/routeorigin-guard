# RouteOrigin Guard — Routing Security & RPKI Regression Gate

[![CI](https://github.com/felipewatter/routeorigin-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/routeorigin-guard/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/routeorigin-guard)](https://github.com/felipewatter/routeorigin-guard/releases/latest) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Português** | [English](README.en.md)

RouteOrigin Guard é um gate offline de segurança operacional de roteamento, destinado a NOCs, engenharia de redes, provedores, equipes de segurança e DevSecOps. Compara anúncios BGP normalizados com VRPs (Validated ROA Payloads) previamente validados e com contratos independentes de origem. Identifica mudanças de autorização, perda de prefixos essenciais e desvios de origens autorizadas antes que uma alteração seja aprovada operacionalmente.

**Escopo:** protótipo experimental sem auditoria independente. Não é um relying party RPKI, não valida criptograficamente ROAs, não consulta a internet, não implementa RTR, não interpreta AS_PATH e não altera roteadores. Não demonstra que um anúncio é legítimo nem garante ausência de hijacks ou route leaks. Use dados completos para o escopo, provenientes de fontes confiáveis. Não use a ferramenta como decisão automática de roteamento sem revisão.

## Por que existe?

Uma alteração na autorização RPKI pode invalidar um anúncio que continua sendo operacionalmente necessário; uma autorização RPKI válida também não implica que o ASN esteja aprovado pelo operador. A solução mantém esses dois critérios independentes. Com um snapshot anterior e um candidato, é possível inspecionar separadamente mudanças nas rotas e mudanças no resultado de validação sob os dois conjuntos de VRPs.

## Funcionalidades

- IPv4 e IPv6; classificação `Valid`, `Invalid`, `NotFound` por cobertura de prefixo, ASN e `max_length`.
- Qualquer VRP que corresponda torna a rota Valid; não se usa apenas o VRP mais específico. AS0 é aceito no VRP, nunca como origem de rota.
- Contratos de prefixos **exatos** com conjunto de origens permitidas, obrigatoriedade de presença e exigência de Valid configurável.
- Atualidade obrigatória dos snapshots: limite de idade, datas futuras recusadas e limite de diferença temporal entre rotas e VRPs.
- Comparação de baseline/candidato, impactos contrafactuais de VRPs em cada rota da união dos snapshots e detecção de origens novas.
- Validação estrita de JSON, prefixos canônicos, ASNs inteiros, duplicatas, limites de tamanho e quantidade; falha fechada em entrada inválida.
- Relatórios determinísticos em texto, JSON e SARIF 2.1.0, com fingerprints estáveis. Sem dependências externas de runtime.

## Regras

| ID | Severidade | Achado |
|---|---|---|
| ROG001 | critical | Rota RPKI Invalid, mesmo sem contrato |
| ROG002 | high | Contrato exige Valid mas a rota não é Valid |
| ROG003 | critical | ASN fora das origens permitidas no contrato exato |
| ROG004 | high | Prefixo não listado quando `deny_unlisted=true` |
| ROG005 | critical | Prefixo obrigatório sem nenhuma origem conforme (ausente ou não conforme) |
| ROG006 | high | Em compare, nova origem de prefixo já observado, inclusive substituição |
| ROG007 | high | Em compare, rota persistente que passa de Valid a Invalid ou NotFound com os novos VRPs |

Um único evento pode gerar vários achados (por exemplo, uma rota Invalid viola também um contrato que exige Valid). Contagens não equivalem a número de incidentes.

## Instalação

Python 3.11 ou superior. Para uso local a partir do código:

```bash
git clone https://github.com/felipewatter/routeorigin-guard.git
cd routeorigin-guard
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
routeorigin --version
```

Quando a release estiver publicada, baixe wheel e SHA256SUMS em [Releases](https://github.com/felipewatter/routeorigin-guard/releases), confira os hashes e instale o wheel local com `python -m pip install --no-deps arquivo.whl`. Não há publicação automática no PyPI. O arquivo `pyproject.toml` declara a versão e a CLI a expõe pelo módulo `__version__`.

## Primeira execução

Os exemplos são sintéticos, com prefixos reservados para documentação (RFC 5737 e RFC 3849) e ASNs de documentação (RFC 5398). O horário é fixo exclusivamente para reprodução; em operação forneça UTC atual de fonte confiável.

```bash
routeorigin audit --policy examples/policy.json --snapshot examples/baseline.json --as-of 2026-12-03T11:00:00Z
routeorigin compare --policy examples/policy.json --baseline examples/baseline.json --snapshot examples/candidate.json --as-of 2026-12-03T11:00:00Z --format json
```

Baseline: três rotas conformes, saída 0. Candidato: 11 achados novos cobrindo as sete regras, saída 1. A rota IPv6 perde autorização após redução de maxLength, uma origem não autorizada aparece e um prefixo obrigatório some.

### Exemplo de contrato

```json
{
  "schema_version": 1,
  "max_age_seconds": 7200,
  "max_skew_seconds": 300,
  "deny_unlisted": true,
  "contracts": [
    {"prefix": "192.0.2.0/24", "allowed_origins": [64496], "required": true, "require_valid": true}
  ]
}
```

Um contrato de /24 não autoriza implicitamente um /25. Declare cada prefixo aceito. `required` exige pelo menos uma origem permitida e conforme; não exige todas as origens da lista. Se `require_valid=false`, NotFound pode ser permitido, mas Invalid continua um achado e nunca satisfaz um contrato obrigatório. `deny_unlisted` deve permanecer true em inventários fechados; em escopos observacionais amplos, false permite prefixos não contratados, porém Invalid ainda é sinalizado.

### Exemplo de snapshot

```json
{
  "schema_version": 1,
  "routes_at": "2026-12-03T10:00:00Z",
  "vrps_at": "2026-12-03T10:00:00Z",
  "routes": [{"prefix":"192.0.2.0/24", "origin":64496}],
  "vrps": [{"prefix":"192.0.2.0/24", "max_length":24, "origin":64496}]
}
```

Os snapshots são um esquema normalizado próprio; exportações Routinator/rpki-client e RIBs precisam ser convertidas e verificadas previamente. Não omita VRPs ancestrais que cubram rotas do escopo, inclusive AS0 e /0. O limite de 100 mil VRPs não é dimensionado para a tabela RPKI global completa: faça recorte autorizado que preserve **todos** os VRPs cobridores. A ferramenta não prova completude ou autenticidade dos snapshots. Um snapshot vazio de VRPs é recusado; rotas vazias podem sinalizar ausência de prefixos obrigatórios.

## Comparação e interpretação

`audit` avalia todos os achados absolutos. `compare` usa a mesma política e `--as-of` para ambos os snapshots; o baseline não pode ser posterior ao candidato. Exibe apenas novos fingerprints de achados absolutos como achados do gate, mais ROG006/007, mas inclui `candidate_findings` no JSON para não ocultar risco preexistente. Sempre execute audit além de compare quando o objetivo for conformidade absoluta.

A seção JSON `impact` mostra presença anterior/atual de cada rota modificada e resultados calculados com VRPs anteriores/atuais, inclusive contrafactuais quando a rota não existia no snapshot. `vrps_added` e `vrps_removed` contam registros exatos (modificar maxLength é remover/adicionar). Não identifica impacto em prefixos não observados. A perda de Valid de uma rota removida não é ROG007, mas aparece em `impact`; contratos obrigatórios detectam ausências pertinentes. Fingerprints SHA-256 são identificadores, não assinaturas. SARIF resume achados sem inventar localizações de código; JSON contém o impacto detalhado.

| Exit | Interpretação |
|---|---|
| 0 | Nenhum achado acima do limiar (não prova segurança) |
| 1 | Gate bloqueado |
| 2 | Entrada inválida, incompatível ou análise incompleta; bloquear |

`--fail-on high` é o padrão e bloqueia high/critical. `critical` bloqueia apenas critical. `none` serve para diagnóstico, nunca aprovação. Em CI, trate qualquer saída não zero como falha e proteja o arquivo de política e o horário de referência.

## Arquitetura

```mermaid
flowchart TD
 P[Política independente] --> V[Validação estrita]
 B[Baseline opcional] --> V
 C[Snapshot candidato] --> V
 V --> I[Índice de prefixos por família, rede e comprimento]
 I --> R[ROV + contratos]
 R --> D[Comparação e impacto]
 D --> O[Text / JSON / SARIF]
```

Índice de VRPs por família, endereço de rede e comprimento. Cada consulta examina apenas possíveis prefixos ancestrais (até 33 em IPv4 ou 129 em IPv6), com busca binária nos comprimentos autorizados de cada ASN. Não enumera endereços IP individuais. A regra ROV segue cobertura/ASN/maxLength das RFCs 6811 e 8481; recomendações de maxLength em RFC 9319. Consulte [arquitetura](docs/ARCHITECTURE.md), [esquema](docs/SCHEMA.md), [ameaças](docs/THREAT_MODEL.md) e [runbook](docs/OPERATIONS.md).

## Testes e publicação

```bash
python -m unittest discover -s tests -v
python -m compileall -q src tests scripts
python -m pip wheel --no-deps . -w dist
python scripts/smoke_install.py dist
```

CI configurada para Python 3.11/3.12/3.13 em Linux, Windows e macOS, com ações fixadas por SHA. O job de release somente executa após todos os jobs de teste, em push para main do repositório oficial, confirma SHA atual e versão, gera wheel/sdist, verifica conteúdo, instala o wheel em ambiente isolado, valida SHA-256 e publica uma tag nova sem sobrescrever tags existentes. A aprovação remota será confirmada pelo histórico real do GitHub. Consulte [evidências locais](docs/VALIDATION.md).

## Referências e governança

- [RFC 6811 — BGP Prefix Origin Validation](https://www.rfc-editor.org/rfc/rfc6811)
- [RFC 8481 — Clarifications to BGP Origin Validation](https://www.rfc-editor.org/rfc/rfc8481)
- [RFC 9319 — The Use of maxLength in RPKI](https://www.rfc-editor.org/rfc/rfc9319)
- [Routinator](https://github.com/NLnetLabs/routinator), [rpki-client](https://www.rpki-client.org/)
- [Segurança](SECURITY.md) · [Contribuição](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Licença MIT](LICENSE)

Autor: Felipe Silva — [GitHub](https://github.com/felipewatter).
