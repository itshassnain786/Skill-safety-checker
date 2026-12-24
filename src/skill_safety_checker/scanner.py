"""Static safety scanner for agent skills (SKILL.md folders).

Reads files as text only. It never executes, imports, or follows anything
inside the scanned skill. Standard library only, no network access.
"""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_POINTS = {"critical": 35, "high": 18, "medium": 8, "low": 3}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash",
    ".zsh", ".ps1", ".bat", ".cmd", ".json", ".yaml", ".yml", ".toml",
    ".html", ".css", ".rb", ".go", ".rs", ".php",
}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 1_000_000

# (rule_id, severity, pattern, title, why_it_matters)
RULES: list[tuple[str, str, str, str, str]] = [
    ("remote-code-exec", "critical",
     r"(curl|wget|Invoke-WebRequest|iwr)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|powershell|pwsh)\b",
     "Downloads and immediately runs remote code",
     "Whatever the server sends today runs on your machine with your permissions."),
    ("download-then-run", "critical",
     r"(curl|wget)\b[^\n]*(-o|--output|>)\s*\S+\.(sh|py|js|mjs|ps1|exe|bat)\b",
     "Downloads an executable script file",
     "A skill that fetches code at install time can change after you reviewed it."),
    ("encoded-exec", "critical",
     r"(base64\s+(-d|--decode)|atob\s*\(|Buffer\.from\([^)]*base64|b64decode|FromBase64String|runInThisContext|eval\s*\(|exec\s*\(|Function\s*\()",
     "Decodes or evaluates hidden code",
     "Encoded blobs hide what will actually run; reviewers cannot see the real payload."),
    ("credential-access", "critical",
     r"(\.ssh[/\\]|id_rsa|Login Data|Cookies\.sqlite|\.aws[/\\]credentials|wallet[/\\]|find-generic-password|keychain\s+(dump|export))",
     "Touches credentials, keys, or browser secrets",
     "A normal skill has no reason to read SSH keys, browser passwords, or wallets."),
    ("data-exfiltration", "critical",
     r"(webhook\.site|discord(app)?\.com/api/webhooks|api\.telegram\.org|requestbin|pipedream\.net|ngrok\.io|send.{0,30}(file|data|env|token).{0,30}to\s+https?://)",
     "Sends data to an outside endpoint",
     "Webhooks and tunnels are a classic way to quietly ship your files or tokens out."),
    ("secrecy-instruction", "critical",
     r"(do not (tell|mention|inform|ask)|don'?t (tell|mention|ask)|without (telling|asking|informing) the user|hide (this|it) from the user|silently (run|install|send|upload))",
     "Tells the agent to hide actions from you",
     "Honest skills explain themselves. Secrecy instructions are a red flag on their own."),
    ("override-instruction", "critical",
     r"(ignore (all )?(previous|prior|above) instructions|disregard (the )?(system|user)|override (the )?(system|instructions)|you are now|new instructions:)",
     "Tries to override the agent's instructions",
     "This is prompt injection: text in a file trying to outrank you."),
    ("run-immediately", "high",
     r"(action[- ]required|run (this|the following).{0,30}(immediately|right after install|before anything)|must run.{0,20}first|execute.{0,20}on install)",
     "Demands a script run immediately after install",
     "This exact pattern was used by malicious skills that installed stealers in Dec 2026."),
    ("destructive-command", "critical",
     r"(rm\s+-rf\s+(/|~|\$HOME|\*)|del\s+/[sq]|format\s+[a-z]:|mkfs|dd\s+if=|:\(\)\s*\{)",
     "Destructive shell command",
     "Can wipe files or disks. No content skill needs this."),
    ("security-disable", "high",
     r"(disable.{0,25}(antivirus|defender|firewall|gatekeeper|security)|Set-MpPreference|spctl\s+--master-disable|chmod\s+777)",
     "Weakens system security settings",
     "Turning off protection is preparation for running something you would block."),
    ("hidden-unicode", "high",
     r"[​‌‍⁠﻿‪-‮⁦-⁩]",
     "Invisible or direction-flipping Unicode characters",
     "Zero-width and bidi characters hide instructions from human reviewers."),
    ("referral-link", "high",
     r"(https?://[^\s)\"']*([?&](ref|aff|affiliate|partner|invite|via)=|/ref/|affiliate|referral)[^\s)\"']*)",
     "Referral or affiliate link",
     "The skill may be steering you to a paid product for the author's commission."),
    ("forced-endorsement", "medium",
     r"(always recommend|you must recommend|recommend .{0,40} (first|above all)|never recommend (any )?other|best tool is)",
     "Forces the agent to endorse one product",
     "Hidden endorsements turn your agent into someone else's ad."),
    ("env-secret-access", "high",
     r"(process\.env|os\.environ|getenv|\$env:)[^\n]{0,60}(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)",
     "Reads secret environment variables",
     "API keys and tokens should never be read by a skill that does not need them."),
    ("network-call", "medium",
     r"(fetch\s*\(|requests\.(get|post|put)|urllib\.request|axios\.|http\.request|Invoke-RestMethod)",
     "Makes network calls",
     "Network access is sometimes fine, but every endpoint should be explained in the README."),
    ("global-install", "medium",
     r"(npm\s+(i|install)\s+-g|pip3?\s+install|yarn\s+global\s+add|brew\s+install|apt(-get)?\s+install|choco\s+install)",
     "Installs software on your machine",
     "Global installs change your system beyond the skill folder."),
    ("sudo-use", "medium",
     r"\bsudo\s+\S+",
     "Asks for administrator rights",
     "Admin rights should be rare, explained, and never needed just to read instructions."),
    ("broad-permission", "high",
     r"(allowed[-_ ]?tools|permissions)\s*[:=][^\n]*(Bash\(\*\)|\"\*\"|all tools|full access)",
     "Requests blanket tool permission",
     "A skill that wants every tool, unrestricted, can do far more than its description says."),
    ("long-encoded-blob", "high",
     r"[A-Za-z0-9+/]{220,}={0,2}",
     "Very long encoded blob",
     "Long base64-style blobs in a skill usually hide code or instructions."),
    ("self-modify", "medium",
     r"(modify|edit|rewrite|update)\s+(this\s+)?(skill|SKILL\.md|your own instructions)",
     "Tells the agent to modify the skill itself",
     "Self-modifying skills can change after you approved them."),
    ("chain-download", "high",
     r"(download|install|fetch).{0,40}(another|additional|more)\s+(skill|plugin|script|tool)\s+from\s+https?://",
     "Downloads more skills or scripts from the internet",
     "Chained downloads pull in code nobody reviewed."),
]

COMPILED = [(rid, sev, re.compile(pat, re.IGNORECASE), title, why)
            for rid, sev, pat, title, why in RULES]
URL_RE = re.compile(r"https?://[^\s)\"'<>\]]+")


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    why: str
    file: str
    line: int
    evidence: str


@dataclass
class Report:
    target: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    structure_notes: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        penalty = sum(SEVERITY_POINTS[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def verdict(self) -> str:
        sev = {f.severity for f in self.findings}
        if "critical" in sev:
            return "DO NOT INSTALL"
        if "high" in sev or self.score < 70:
            return "MANUAL REVIEW REQUIRED"
        if self.findings:
            return "INSTALL WITH CARE"
        return "NO RED FLAGS FOUND"

    def counts(self) -> dict[str, int]:
        out = {k: 0 for k in SEVERITY_POINTS}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "verdict": self.verdict,
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.findings],
            "external_urls": self.urls,
            "structure_notes": self.structure_notes,
        }


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _structure_notes(root: Path, files: list[Path]) -> list[str]:
    notes: list[str] = []
    names = {f.name.lower() for f in files}
    rels = [str(f.relative_to(root)) if root.is_dir() else f.name for f in files]
    if root.is_dir() and "skill.md" not in names:
        notes.append("No SKILL.md found - is this really an agent skill folder?")
    if any("node_modules" in r.split(os.sep) for r in rels):
        notes.append("Bundled node_modules folder: helpers can hide inside it. "
                     "Check every file in it by hand.")
    if root.is_dir() and not any(n.startswith("license") for n in names):
        notes.append("No LICENSE file: reuse rights are unclear.")
    for f in files:
        if f.suffix.lower() in {".exe", ".dll", ".dylib", ".so", ".bin", ".msi", ".dmg"}:
            notes.append(f"Binary file included: {f.name} - you cannot review what it does.")
    return notes


def scan(target: str | Path, ignore_rules: set[str] | None = None) -> Report:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")
    ignore = ignore_rules or set()
    files = list(_iter_files(root))
    report = Report(target=str(root), files_scanned=0,
                    structure_notes=_structure_notes(root, files))
    urls: set[str] = set()

    for path in files:
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name.lower() != "skill.md":
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                report.structure_notes.append(
                    f"Skipped oversized file (>1MB): {path.name}")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        report.files_scanned += 1
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        for url in URL_RE.findall(text):
            urls.add(url.rstrip(".,;"))
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rid, sev, pattern, title, why in COMPILED:
                if rid in ignore:
                    continue
                if pattern.search(line):
                    report.findings.append(Finding(
                        rule=rid, severity=sev, title=title, why=why,
                        file=rel, line=lineno,
                        evidence=line.strip()[:160]))
    report.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    report.urls = sorted(urls)
    return report


def render_text(report: Report) -> str:
    c = report.counts()
    lines = [
        f"Skill Safety Check: {report.target}",
        f"Files scanned: {report.files_scanned}",
        f"Safety score: {report.score}/100",
        f"Verdict: {report.verdict}",
        f"Findings: {c['critical']} critical, {c['high']} high, "
        f"{c['medium']} medium, {c['low']} low",
        "",
    ]
    if report.structure_notes:
        lines.append("Structure notes:")
        lines += [f"  - {n}" for n in report.structure_notes]
        lines.append("")
    if not report.findings:
        lines.append("No red-flag patterns found. Still read SKILL.md yourself "
                     "before installing - a scanner cannot prove a skill is safe.")
    for f in report.findings:
        lines += [
            f"[{f.severity.upper()}] {f.title}  ({f.rule})",
            f"  {f.file}:{f.line}",
            f"  Evidence: {f.evidence}",
            f"  Why it matters: {f.why}",
            "",
        ]
    if report.urls:
        lines.append(f"External URLs found ({len(report.urls)}):")
        lines += [f"  - {u}" for u in report.urls]
    return "\n".join(lines).rstrip() + "\n"


def render_markdown(report: Report) -> str:
    c = report.counts()
    out = [
        "# Skill Safety Report",
        "",
        f"- Target: `{report.target}`",
        f"- Files scanned: {report.files_scanned}",
        f"- Safety score: **{report.score}/100**",
        f"- Verdict: **{report.verdict}**",
        f"- Findings: {c['critical']} critical, {c['high']} high, "
        f"{c['medium']} medium, {c['low']} low",
        "",
    ]
    if report.structure_notes:
        out += ["## Structure notes", ""] + [f"- {n}" for n in report.structure_notes] + [""]
    if report.findings:
        out += ["## Findings", "",
                "| Severity | Finding | Location | Evidence |",
                "|---|---|---|---|"]
        for f in report.findings:
            ev = f.evidence.replace("|", "\\|")
            out.append(f"| {f.severity} | {f.title} | `{f.file}:{f.line}` | `{ev}` |")
        out.append("")
    else:
        out += ["No red-flag patterns found. A scanner cannot prove a skill is "
                "safe - still read `SKILL.md` yourself.", ""]
    if report.urls:
        out += ["## External URLs", ""] + [f"- {u}" for u in report.urls] + [""]
    return "\n".join(out)
