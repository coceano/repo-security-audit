# repo-security-audit

**Claude Code skill** for auditing any GitHub repository across 10 security layers before installing it.

Built by [Coceano](https://github.com/coceanohub) — open source, MIT license.

---

## The problem

Stars on GitHub can be purchased. Forks can be inflated. Your favorite influencer doesn't audit code before recommending it. And malware like `ruvnet/ruflo` (`Trojan:JS/CryoStealz.AE!MTB`) looks legitimate until you check.

Real attacks in 2025–2026 — Axios, Chalk, Debug, Shai-Hulud worm — came from hijacked maintainer accounts and phantom dependencies added after months of legitimate use. Static grep of the main repo showed nothing.

This skill runs a structured 10-layer security audit and returns a clear verdict: **SIN HALLAZGOS**, **CONDICIONAL**, or **RECHAZADO** — with specific findings, file references, and the reasoning behind each decision.

---

## Installation

```bash
mkdir -p ~/.claude/skills/repo-security-audit
curl -o ~/.claude/skills/repo-security-audit/SKILL.md \
  https://raw.githubusercontent.com/coceanohub/repo-security-audit/main/SKILL.md
```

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

VEREDICTO: ⚠️ CONDICIONAL

Layer 1  — Metadata & Reputation       ✅  Stars proporcionales a issues y PRs, org con MFA
Layer 2  — License                     ✅  MIT en LICENSE file, deps.dev: sin conflictos transitivos
Layer 3  — CI/CD + SLSA Provenance     ⚠️  workflow publica a npm sin pinned action version
Layer 4  — Dependencies & CVEs (OSV)   ✅  osv-scanner: 0 vulnerabilidades en árbol transitivo
Layer 5  — Secrets & History           ✅  Gitleaks clean, historial de git revisado
Layer 6  — SAST Patterns               ✅  Semgrep auto: sin hallazgos ERROR/WARNING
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

NOTA: "Sin hallazgos" ≠ "100% seguro". Este audit cubre amenazas conocidas y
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
