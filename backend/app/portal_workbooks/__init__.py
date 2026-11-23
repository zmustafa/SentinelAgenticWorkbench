"""Native Azure Portal Sentinel Workbook (`Microsoft.Insights/workbooks`) Studio package."""
from __future__ import annotations

from app.portal_workbooks.linter import (
    build_arm_template,
    compile_notebook,
    lint_notebook,
)
from app.portal_workbooks.service import (
    compile_and_lint_workbook,
    generate_kql_variants,
    get_seeded_demo_portal_workbook,
    list_live_portal_workbooks,
    patch_workbook_entities,
    stage_workbook_deploy,
)

__all__ = [
    "build_arm_template",
    "compile_and_lint_workbook",
    "compile_notebook",
    "generate_kql_variants",
    "get_seeded_demo_portal_workbook",
    "lint_notebook",
    "list_live_portal_workbooks",
    "patch_workbook_entities",
    "stage_workbook_deploy",
]
