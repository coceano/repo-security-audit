# repo-security-audit

**Agent skill** for auditing any GitHub repository across 10 security layers before installing it. Packaged for Claude Code, and works the same way with Codex, OpenCode, or any coding agent with bash and file-read access — it's plain markdown instructions plus shell commands (`gh`, `grep`, `git log`, Gitleaks, Semgrep), nothing Claude-specific.

Built by [Coceano](https://github.com/coceano) — open source, MIT license.

---

> 🇪🇸 [Versión en español más abajo](#español)

---

## The problem

Stars on GitHub can be purchased. Forks can be inflated. Your favorite influencer doesn't audit code before recommending it. Take `ruvnet/ruflo` (63K+ stars, actively maintained): independent security reviews in its own issue tracker (#1375, #1482) found hidden prompt-injection instructions in its MCP tool descriptions and a "security scan" feature that returns fabricated results — findings the maintainer didn't dispute. A repo can look legitimate at 63K stars and still ship code you'd never approve if you actually read it.

Real attacks in 2025–2026 — Axios, Chalk, Debug, Shai-Hulud worm — came from hijacked maintainer accounts and phantom dependencies added after months of legitimate use. Static grep of the main repo showed nothing.

This skill runs a structured 10-layer security audit and returns a clear verdict: **✅ APPROVED**, **⚠️ CONDITIONAL**, or **❌ REJECTED** — with specific findings, file references, and the reasoning behind each decision.

---

## Installation

**Claude Code:**
```bash
mkdir -p ~/.claude/skills/repo-security-audit
curl -o ~/.claude/skills/repo-security-audit/SKILL.md \
  https://raw.githubusercontent.com/coceano/repo-security-audit/main/SKILL.md
```

**Codex / OpenCode / other agents:** copy `SKILL.md` into that tool's skills or prompts directory the same way (e.g. `~/.codex/skills/repo-security-audit/SKILL.md`). The file is self-contained — no Claude-specific APIs, just instructions and bash commands any agent with shell access can run.

**Requirements:** `gh` CLI authenticated (`gh auth login`).

---

## Usage

```
/repo-security-audit https://github.com/owner/repo
/repo-security-audit owner/repo
```

---

## The 10 layers

| # | Layer | What it catches |
|---|---|---|
| 1 | Metadata & Reputation | Bot-driven star inflation (not virality), abandoned repos, OpenSSF Scorecard, org MFA enforcement |
| 2 | License | Missing LICENSE file, GPL viral clauses, transitive dep license conflicts via deps.dev API |
| 3 | CI/CD + SLSA Provenance | Unpinned actions, `pull_request_target`, auto-publish without gates, artifact attestation verification |
| 4 | Dependencies & CVEs | Full transitive tree via OSV-Scanner + deps.dev API, dependency confusion risk |
| 5 | Secrets & History | Hardcoded credentials in current code AND entire git history (deleted secrets remain) |
| 6 | SAST Patterns | Shell injection, path traversal, unsafe deserialization, eval on dynamic input, obfuscated payloads |
| 7 | Network Endpoints | Undocumented external URLs, dynamic URL construction, embedded credentials in requests |
| 8 | Auto-execution Hooks | npm postinstall/preinstall, Python setup.py, Claude Code hooks, VSCode extensions |
| 9 | Provenance & SBOM | cosign/Sigstore artifact verification, SBOM generation and vulnerability scan via Syft + OSV |
| 10 | Behavioral Analysis | Socket.dev behavioral scan — detects obfuscated payloads, phantom deps, runtime exfiltration |

---

## Verdict format

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
REPO SECURITY AUDIT — github.com/owner/repo
Audited: 2026-06-19 | Skill version: 2.0.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

VEREDICTO: ⚠️ CONDITIONAL

Layer 1  — Metadata & Reputation       ✅  Stars proporcionales a issues y PRs, org con MFA
Layer 2  — License                     ✅  MIT en LICENSE file, deps.dev: sin conflictos transitivos
Layer 3  — CI/CD + SLSA Provenance     ⚠️  workflow publica a npm sin pinned action version
Layer 4  — Dependencies & CVEs (OSV)   ✅  osv-scanner: 0 vulnerabilidades en árbol transitivo
Layer 5  — Secrets & History           ✅  Gitleaks clean, historial de git revisado
Layer 6  — SAST Patterns               ✅  Semgrep auto: no ERROR/WARNING findings
Layer 7  — Network Endpoints           ⚠️  Llama a api.externa.com — no documentado en README
Layer 8  — Auto-execution Hooks        ✅  No postinstall scripts, hooks stdlib puro sin red
Layer 9  — Provenance & SBOM           ⚠️  Sin SLSA attestations en releases — no verificable
Layer 10 — Behavioral Analysis         ✅  Socket.dev: sin comportamiento malicioso detectado
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
RIESGO RESIDUAL ACEPTADO:
- CI/CD action sin pinned version — monitorear actualizaciones del workflow
- Endpoint externo sin documentar — confirmar propósito con mantenedor
- Sin SLSA attestations — artifact no verificable criptográficamente

RECOMENDACIÓN:
Instalar con condiciones. Pinar la versión del action en CI/CD antes del merge,
confirmar el endpoint externo, y activar Dependabot para monitoreo post-instalación.

NOTA: "APPROVED" ≠ "100% safe". Este audit cubre amenazas conocidas y
patrones detectables. Zero-days, time-bomb logic, y cuentas comprometidas
post-instalación quedan fuera del alcance de cualquier análisis previo.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

## Optional tools (each enhances specific layers)

| Tool | Install | Enhances |
|---|---|---|
| [OSV-Scanner](https://github.com/google/osv-scanner) | `brew install osv-scanner` / `go install` | Layer 4 — transitive CVEs across all ecosystems |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | `brew install gitleaks` / `choco install gitleaks` | Layer 5 — 150+ secret patterns |
| [Semgrep](https://semgrep.dev) | `pip install semgrep` | Layer 6 — SAST + supply-chain ruleset |
| [Syft](https://github.com/anchore/syft) | `brew install syft` | Layer 9 — SBOM generation |
| [cosign](https://github.com/sigstore/cosign) | `brew install cosign` | Layer 9 — artifact signature verification |
| [Socket CLI](https://docs.socket.dev/docs/socket-cli) | `npm install -g @socketsecurity/cli` | Layer 10 — behavioral analysis |
| [pip-audit](https://github.com/pypa/pip-audit) | `pip install pip-audit` | Layer 4 — Python CVEs (fallback) |

The skill runs all 10 layers regardless — unavailable tools are noted in the verdict with their coverage gap documented.

---

## What no audit can guarantee

Even with all 10 layers:

- **Zero-day vulnerabilities** — unknown CVEs not yet catalogued
- **Time-bomb logic** — dormant code that activates on a future date (xz-utils pattern: 2 years dormant)
- **Post-install maintainer compromise** — a future update from a hijacked account after you've installed
- **Malicious transitive dependency update** — a dep-of-a-dep gets compromised after install

For ongoing protection: enable Dependabot alerts, pin lockfile versions, and monitor Socket.dev or Snyk for real-time package compromise alerts.

---

## Contributing

Issues and PRs welcome. See [CONTRIBUTING.md](docs/CONTRIBUTING.md).

The skill is intentionally a single `SKILL.md` file — no runtime dependencies, no install scripts, no network calls from the skill itself. New detection patterns, additional ecosystem coverage, and false-positive reductions are the most valuable contributions.

---

## License

MIT — free for personal and commercial use. See [LICENSE](LICENSE).

Built by [Coceano](https://www.skool.com/coceano-growth-hub-9048) · [@coceanohub](https://instagram.com/coceanohub)

---
---

<a name="español"></a>

# repo-security-audit

**Skill para agentes de código** que audita cualquier repositorio de GitHub en 10 capas de seguridad antes de instalarlo. Empaquetada para Claude Code, y funciona igual con Codex, OpenCode o cualquier agente de código con acceso a bash y lectura de archivos — son puras instrucciones en markdown más comandos de shell (`gh`, `grep`, `git log`, Gitleaks, Semgrep), nada exclusivo de Claude.

Creado por [Coceano](https://github.com/coceano) — código abierto, licencia MIT.

---

## El problema

Las estrellas en GitHub se pueden comprar. Los forks se pueden inflar. Tu influencer favorito no audita el código antes de recomendarlo. Toma `ruvnet/ruflo` (63K+ estrellas, activamente mantenido): revisiones de seguridad independientes en su propio issue tracker (#1375, #1482) encontraron instrucciones ocultas de inyección de prompts en las descripciones de sus herramientas MCP y una función de "security scan" que devuelve resultados fabricados, hallazgos que el mantenedor no disputó. Un repo puede parecer legítimo con 63K estrellas y aun así traer código que jamás aprobarías si de verdad lo revisas.

Ataques reales en 2025–2026 — Axios, Chalk, Debug, el gusano Shai-Hulud — vinieron de cuentas de mantenedores comprometidas y dependencias fantasma añadidas después de meses de uso legítimo. Un grep estático del repo principal no mostraba nada.

Esta skill ejecuta una auditoría estructurada en 10 capas y devuelve un veredicto claro: **✅ APPROVED**, **⚠️ CONDITIONAL** o **❌ REJECTED** — con hallazgos específicos, referencias de archivos y el razonamiento detrás de cada decisión.

---

## Instalación

**Claude Code:**
```bash
mkdir -p ~/.claude/skills/repo-security-audit
curl -o ~/.claude/skills/repo-security-audit/SKILL.md \
  https://raw.githubusercontent.com/coceano/repo-security-audit/main/SKILL.md
```

**Codex / OpenCode / otros agentes:** copia `SKILL.md` a la carpeta de skills o prompts de esa herramienta, de la misma forma (ej. `~/.codex/skills/repo-security-audit/SKILL.md`). El archivo es autocontenido, sin APIs exclusivas de Claude, solo instrucciones y comandos de bash que cualquier agente con acceso a terminal puede ejecutar.

**Requisito:** `gh` CLI autenticado (`gh auth login`).

---

## Uso

```
/repo-security-audit https://github.com/owner/repo
/repo-security-audit owner/repo
```

---

## Las 10 capas

| # | Capa | Qué detecta |
|---|---|---|
| 1 | Metadata y Reputación | Inflación de estrellas por bots (no viralidad legítima), repos abandonados, OpenSSF Scorecard, MFA de la organización |
| 2 | Licencia | Archivo LICENSE ausente, cláusulas virales GPL, conflictos de licencia en dependencias transitivas vía API de deps.dev |
| 3 | CI/CD + Provenance SLSA | Actions sin pinar, `pull_request_target`, publicación automática sin gates, verificación de attestations de artefactos |
| 4 | Dependencias y CVEs | Árbol transitivo completo vía OSV-Scanner + API de deps.dev, riesgo de dependency confusion |
| 5 | Secretos e Historial | Credenciales hardcodeadas en el código actual Y en todo el historial de git (los secretos borrados siguen ahí) |
| 6 | Patrones SAST | Shell injection, path traversal, deserialización insegura, eval sobre input dinámico, payloads ofuscados |
| 7 | Endpoints de Red | URLs externas no documentadas, construcción dinámica de URLs, credenciales embebidas en requests |
| 8 | Hooks de Auto-ejecución | npm postinstall/preinstall, Python setup.py, hooks de Claude Code, extensiones de VSCode |
| 9 | Provenance y SBOM | Verificación de artefactos con cosign/Sigstore, generación de SBOM y escaneo de vulnerabilidades con Syft + OSV |
| 10 | Análisis Behavioral | Escaneo behavioral con Socket.dev — detecta payloads ofuscados, phantom deps, exfiltración en runtime |

---

## Herramientas opcionales (cada una mejora capas específicas)

| Herramienta | Instalación | Mejora |
|---|---|---|
| [OSV-Scanner](https://github.com/google/osv-scanner) | `brew install osv-scanner` / `go install` | Capa 4 — CVEs transitivos en todos los ecosistemas |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | `brew install gitleaks` / `choco install gitleaks` | Capa 5 — 150+ patrones de secretos |
| [Semgrep](https://semgrep.dev) | `pip install semgrep` | Capa 6 — SAST + ruleset supply-chain |
| [Syft](https://github.com/anchore/syft) | `brew install syft` | Capa 9 — generación de SBOM |
| [cosign](https://github.com/sigstore/cosign) | `brew install cosign` | Capa 9 — verificación de firma de artefactos |
| [Socket CLI](https://docs.socket.dev/docs/socket-cli) | `npm install -g @socketsecurity/cli` | Capa 10 — análisis behavioral |
| [pip-audit](https://github.com/pypa/pip-audit) | `pip install pip-audit` | Capa 4 — CVEs Python (fallback) |

La skill ejecuta las 10 capas siempre — las herramientas no disponibles se documentan en el veredicto con el gap de cobertura correspondiente.

---

## Lo que ninguna auditoría puede garantizar

Incluso con las 10 capas:

- **Vulnerabilidades zero-day** — CVEs desconocidos aún no catalogados
- **Lógica time-bomb** — código dormido que se activa en una fecha futura (patrón xz-utils: 2 años dormido)
- **Compromiso del mantenedor post-instalación** — una actualización futura desde una cuenta comprometida después de que ya instalaste
- **Actualización maliciosa de dependencia transitiva** — una dep-de-una-dep se compromete después de la instalación

Para protección continua: activa alertas de Dependabot, pina versiones en lockfiles, y monitorea Socket.dev o Snyk para alertas en tiempo real de paquetes comprometidos.

---

## Contribuciones

Issues y PRs bienvenidos. Ver [CONTRIBUTING.md](docs/CONTRIBUTING.md).

La skill es intencionalmente un solo archivo `SKILL.md` — sin dependencias en runtime, sin scripts de instalación, sin llamadas de red desde la skill misma. Los aportes más valiosos son nuevos patrones de detección, cobertura de ecosistemas adicionales y reducción de falsos positivos.

---

## Licencia

MIT — libre para uso personal y comercial. Ver [LICENSE](LICENSE).

Creado por [Coceano](https://www.skool.com/coceano-growth-hub-9048) · [@coceanohub](https://instagram.com/coceanohub)
