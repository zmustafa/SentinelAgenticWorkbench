#!/usr/bin/env python3
"""Fail if any tracked/shippable file outside /plan/ contains legacy project identifiers."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS = {
    ".git",
    "plan",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    ".data",
}

FORBIDDEN_PATTERNS = [
    re.compile(r"azure[\s_-]*support[\s_-]*agent", re.IGNORECASE),
    re.compile(r"azsup", re.IGNORECASE),  # catches azsup, azsupadmin, azsupagent, AzSupAgent
    re.compile(r"zmustafa\.github\.io/AzureSupportAgent", re.IGNORECASE),
    re.compile(r"sentinel[\s_-]*agent[\s_-]+workbench", re.IGNORECASE),  # enforce 'Agentic'
    re.compile(r"SentinelAgentWorkbench", re.IGNORECASE),
    re.compile(r"\bambaCatalog\b"),
    re.compile(r"\bbackup_manager\b"),
    re.compile(r"\bperf_profile_fleet\b"),
]

TEXT_EXTS = {
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".mjs",
    ".json",
    ".md",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".bicep",
    ".bicepparam",
    ".html",
    ".css",
    ".svg",
    ".sh",
    ".ps1",
}


def main() -> int:
    hits: list[str] = []
    for path in ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts) or not path.is_file():
            continue
        if path.name == "verify_clean_branding.py":
            continue
        if path.suffix.lower() not in TEXT_EXTS and path.name not in {
            "Dockerfile",
            ".env.example",
            ".gitignore",
            ".gitleaks.toml",
            "NOTICE",
        }:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for idx, line in enumerate(text.splitlines(), start=1):
            for pat in FORBIDDEN_PATTERNS:
                if pat.search(line):
                    rel = path.relative_to(ROOT)
                    hits.append(f"{rel}:{idx}: matched {pat.pattern!r} -> {line.strip()[:120]}")
    if hits:
        print(f"BRANDING GATE FAILED ({len(hits)} hit(s)):", file=sys.stderr)
        for h in hits[:100]:
            print(f"  {h}", file=sys.stderr)
        if len(hits) > 100:
            print(f"  ... and {len(hits) - 100} more", file=sys.stderr)
        return 1
    print("Branding gate passed: 0 forbidden identifiers outside /plan/.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
