"""Telemetry-Grounded MITRE ATT&CK Coverage & AI KQL Rule Studio."""
from app.coverage.service import (
    MITRE_TACTICS,
    MITRE_TECHNIQUE_CATALOG,
    TABLE_TO_TECHNIQUES,
    backtest_rule,
    export_rule,
    generate_rule,
    get_latest_coverage,
    scan_mitre_coverage,
    stage_rule_deploy,
)

__all__ = [
    "MITRE_TACTICS",
    "MITRE_TECHNIQUE_CATALOG",
    "TABLE_TO_TECHNIQUES",
    "backtest_rule",
    "export_rule",
    "generate_rule",
    "get_latest_coverage",
    "scan_mitre_coverage",
    "stage_rule_deploy",
]
