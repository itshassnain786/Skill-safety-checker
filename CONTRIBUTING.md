# Contributing

Thanks for helping make agent skills safer to install.

## Add a rule

1. Add the pattern to `RULES` in `src/skill_safety_checker/scanner.py`:
   `(rule_id, severity, regex, title, why_it_matters)`.
2. Add a row to `docs/rules.md`.
3. Add a test in `tests/test_scanner.py` with a synthetic example
   (use `example.invalid` — never commit a real payload, real referral
   link, or anyone's personal data).
4. Run the tests: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
5. Check the safe example still scores 100/100 — new rules must not
   false-positive on ordinary skills.

## Report a pattern from the wild

Open an issue describing the pattern and where you saw it. Redact real
payload URLs, tokens, and personal data. A minimal synthetic `SKILL.md`
that triggers the pattern is the most useful thing you can share.

## Ground rules

- Standard library only; no network calls, ever. The scanner must be safe
  to run on a malicious skill.
- The scanner reads text. It must never execute, import, or follow
  anything inside a scanned skill.
- Every finding needs file, line, evidence, and a plain-English reason.
