#!/usr/bin/env python3
"""Privacy guard for ai-teaching-lab.

Scans text files for student-identifiable or sensitive information before commit.
Usage: python scripts/privacy_scan.py [--scan-dir DIR] [--config FILE] [--json]
Exit codes: 0 = clean, 1 = findings (block), 2 = config/parameter error.

Local-only blocklist: .privacy_local.txt at the repo root (one term per line,
'#' comments allowed). It is gitignored and must never be committed.
"""

import argparse
import json
import re
import sys
from pathlib import Path

TEXT_EXTS = {
    ".md", ".txt", ".py", ".yml", ".yaml", ".json", ".csv", ".tsv",
    ".html", ".htm", ".js", ".css", ".toml", ".ini", ".xml",
}
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", "dist", "build"}
MAX_BYTES = 2 * 1024 * 1024

BUILTIN_RULES = [
    ("id_card", re.compile(r"(?<![0-9])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9])")),
    ("phone", re.compile(r"(?<![0-9])1[3-9]\d{9}(?![0-9])")),
    ("class_tag", re.compile(r"[一二三四五六]\s*(?:年级)?\s*[（(]?\s*(?:\d{1,2}|[一二三四五六七八九十])\s*[)）]?\s*班")),
    ("student_data", re.compile(r"花名册|成绩单|分数明细|学生名单|姓名对照表|座位表|家长电话")),
]


def load_local_blocklist(path: Path):
    if not path.exists():
        return []
    terms = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        term = line.strip()
        if term and not term.startswith("#"):
            terms.append(term)
    return terms


def iter_files(root: Path):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.name == ".privacy_local.txt":
            continue
        if rel.as_posix() == "scripts/privacy_scan.py":
            continue  # rule definitions live here; avoid self-matching literal keywords
        if path.suffix.lower() not in TEXT_EXTS:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            yield path, rel.as_posix()
        except OSError:
            continue


def scan(root: Path, config: Path):
    blocklist = load_local_blocklist(config)
    extra_rules = [("local_blocklist", re.compile(re.escape(t))) for t in blocklist if len(t) >= 2]
    rules = BUILTIN_RULES + extra_rules
    findings = []

    for path, rel in iter_files(root):
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            for category, pattern in rules:
                for match in pattern.finditer(line):
                    findings.append({
                        "file": rel,
                        "line": lineno,
                        "category": category,
                        "masked": "[REDACTED:%d]" % len(match.group(0)),
                    })
    return findings


def main():
    parser = argparse.ArgumentParser(description="Privacy guard for teaching assets")
    parser.add_argument("--scan-dir", default=".", help="Directory to scan (default: current dir)")
    parser.add_argument("--config", default=None, help="Local blocklist path (default: <scan-dir>/.privacy_local.txt)")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    root = Path(args.scan_dir).resolve()
    if not root.is_dir():
        print("Scan directory not found: %s" % root, file=sys.stderr)
        return 2
    config = Path(args.config).resolve() if args.config else root / ".privacy_local.txt"
    findings = scan(root, config)

    if args.json:
        print(json.dumps({"clean": not findings, "count": len(findings), "findings": findings}, ensure_ascii=False, indent=2))
    elif findings:
        print("PRIVACY GUARD FAILED: %d finding(s)" % len(findings))
        for item in findings:
            print("  %s:%d [%s] %s" % (item["file"], item["line"], item["category"], item["masked"]))
        print("Fix or remove the flagged content before committing.")
    else:
        print("PRIVACY GUARD PASSED: no flagged content in %s" % root)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
