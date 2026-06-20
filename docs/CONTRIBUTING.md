# Contributing to repo-security-audit

## Scope

This is intentionally a single-file skill (`SKILL.md`). Contributions that add runtime dependencies, install scripts, or network calls from the skill itself will not be merged — that defeats the security purpose.

## What we welcome

- **New detection patterns** for Layer 6 (SAST) — new shell injection variants, dangerous APIs, ecosystem-specific patterns (Rust, Go, etc.)
- **New auto-execution vectors** for Layer 8 — editor hooks, package manager lifecycle scripts we haven't covered
- **False positive reductions** — if a pattern flags too aggressively, open an issue with a real-world example
- **Language coverage** — current focus is Python/JS/TS. PRs adding Go, Rust, Java patterns welcome
- **Translations** — the skill works in any language; if you want a localized version of the README, open a PR

## What we don't want

- New dependencies (npm packages, Python packages)
- Scripts that run automatically
- Anything that phones home

## Process

1. Open an issue describing the change
2. Fork → branch → PR
3. PRs are reviewed against the same 8-layer audit before merging (dogfooding)
