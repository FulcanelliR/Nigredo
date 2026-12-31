#!/usr/bin/env python3
"""Run semgrep over harvested PHP source and parse the findings."""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CONFIGS = ["p/php", "p/security-audit"]

def semgrep_available() -> bool:
    return shutil.which("semgrep") is not None

@dataclass
class SemgrepFinding:
    rule_id: str = ""
    severity: str = ""
    path: str = ""
    line: int = 0
    message: str = ""

    def as_row(self) -> list:
        """CSV row for the FunnelWeb summary."""
        where = f"{Path(self.path).name}:{self.line}"
        note = f"[{self.severity}] {self.rule_id}, {self.message[:160]}"
        return ["PHP Semgrep Finding", where, self.path, self.path, note]

def run(source_dir: Path, out_json: Path, configs: list[str] | None = None,
        timeout: int = 900) -> list[SemgrepFinding]:
    """Run semgrep over source_dir and return parsed findings."""
    source_dir = Path(source_dir)
    if not semgrep_available():
        print("[semgrep] not installed, skipping PHP source scan "
              "(pip install semgrep)")
        return []
    php_files = list(source_dir.rglob("*.php")) if source_dir.is_dir() else []
    if not php_files:
        print("[semgrep] no confirmed PHP source to scan (php/source/ empty)")
        return []

    configs = configs or DEFAULT_CONFIGS
    cmd = ["semgrep", "--metrics", "off", "--json", "--quiet", "--timeout", "0"]
    for c in configs:
        cmd += ["--config", c]
    cmd.append(str(source_dir))

    print(f"[semgrep] scanning {len(php_files)} PHP source file(s) with "
          f"{', '.join(configs)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print("[semgrep] timed out")
        return []
    except OSError as e:
        print(f"[semgrep] failed to run: {e}")
        return []

    raw = proc.stdout or ""
    try:
        Path(out_json).write_text(raw)
    except OSError:
        pass

    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        print("[semgrep] could not parse JSON output (raw saved)")
        return []

    findings = []
    for r in data.get("results", []) or []:
        extra = r.get("extra", {}) or {}
        start = r.get("start", {}) or {}
        findings.append(SemgrepFinding(
            rule_id=r.get("check_id", ""),
            severity=(extra.get("severity", "") or "").upper(),
            path=r.get("path", ""),
            line=start.get("line", 0) or 0,
            message=extra.get("message", "") or "",
        ))
    sev_rank = {"ERROR": 0, "WARNING": 1, "INFO": 2}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 3), f.path, f.line))
    print(f"[semgrep] {len(findings)} finding(s)")
    return findings

def summary_rows(findings: list[SemgrepFinding]) -> list[list]:
    return [f.as_row() for f in findings]

def high_severity_count(findings: list[SemgrepFinding]) -> int:
    return sum(1 for f in findings if f.severity == "ERROR")
