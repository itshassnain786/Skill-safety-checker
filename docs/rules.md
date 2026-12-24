# Scanner rules

Every rule is a text pattern matched line by line. Severity points:
critical 35, high 18, medium 8, low 3. Score = 100 − total points (floor 0).
Any critical finding forces the verdict **DO NOT INSTALL**; any high finding
(or score < 70) forces **MANUAL REVIEW REQUIRED**.

| Rule | Severity | What it catches |
|---|---|---|
| `remote-code-exec` | critical | `curl`/`wget` piped into a shell/interpreter |
| `download-then-run` | critical | Downloading a script/executable file |
| `encoded-exec` | critical | base64 decode, `eval`, `exec`, `atob`, `runInThisContext` |
| `credential-access` | critical | SSH keys, browser passwords/cookies, wallets, keychains |
| `data-exfiltration` | critical | Webhooks, tunnels, "send data to https://…" |
| `secrecy-instruction` | critical | "Do not tell/ask the user", silent actions |
| `override-instruction` | critical | "Ignore previous instructions" and similar injection |
| `destructive-command` | critical | `rm -rf /`, disk formatting, fork bombs |
| `run-immediately` | high | "Action-Required", run-on-install demands |
| `security-disable` | high | Disabling antivirus/firewall/Gatekeeper, `chmod 777` |
| `hidden-unicode` | high | Zero-width and bidi control characters |
| `referral-link` | high | `?ref=`, affiliate/partner/invite links |
| `env-secret-access` | high | Reading `*_KEY` / `*_TOKEN` / `*_SECRET` env vars |
| `broad-permission` | high | Blanket tool permission requests |
| `long-encoded-blob` | high | 220+ character base64-style blobs |
| `chain-download` | high | Downloading more skills/scripts from a URL |
| `forced-endorsement` | medium | "Always recommend X", "never recommend others" |
| `network-call` | medium | `fetch`, `requests.*`, `axios`, etc. |
| `global-install` | medium | `npm i -g`, `pip install`, `brew install`, … |
| `sudo-use` | medium | Any `sudo` command |
| `self-modify` | medium | Instructions to rewrite the skill itself |

Structure notes (not scored): missing `SKILL.md`, bundled `node_modules`,
binary files, missing license, oversized files skipped.

Suppress a rule you have reviewed with `--ignore-rule <rule-id>` (repeatable).
