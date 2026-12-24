# Changelog

## 0.1.0 — 2026-12-24

- First release: 21 static rules (critical/high/medium) with file-and-line
  evidence, safety score, and verdict.
- Text, JSON, and Markdown reports; `--fail-on` exit codes for CI;
  `--ignore-rule` for reviewed findings.
- Safe and synthetic risky example skills with sample reports.
- Companion agent skill in `skills/skill-safety-checker/` that teaches an
  agent to vet third-party skills before installing them.
