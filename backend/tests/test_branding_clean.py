"""Verify clean SAW branding, cookie naming, and zero legacy project strings."""
from __future__ import annotations

import importlib.util
from pathlib import Path

from app.core.security import SESSION_COOKIE
from app.main import app


def test_saw_app_identity_and_session_cookie():
    assert app.title == "Sentinel Agentic Workbench"
    assert SESSION_COOKIE == "saw_session"


def test_verify_clean_branding_script_passes():
    repo_root = Path(__file__).resolve().parents[2]
    script = repo_root / "scripts" / "verify_clean_branding.py"
    spec = importlib.util.spec_from_file_location("verify_clean_branding", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main() == 0
