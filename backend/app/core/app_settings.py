"""Runtime application settings (admin-configurable, persisted to JSON).

Mirrors the pattern of llm_config: a small JSON file under backend/.data so admins can
tune behavior from the dashboard WITHOUT a restart. Read on each request.

Covers the "advanced settings" found in ChatGPT/Claude-style apps:
- custom_instructions: a global persona/system prompt prepended to every chat.
- max_tokens: response length cap applied to providers that support it.
- auto_title: auto-name new chats from the first user message.
- scope_clarification: ask the user to pick a subscription for ambiguous questions.
- mgmt_group_clarification: ask the user to pick a management group for governance-scoped
  questions (policy/compliance/org-wide) before the agent runs.
- suggestions: show follow-up suggestion chips.
- response_style: a preset that nudges verbosity/tone.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

_PATH = Path(__file__).resolve().parents[2] / ".data" / "app_settings.json"

RESPONSE_STYLES = {
    "default": "",
    "concise": "Prefer concise, direct answers. Lead with the result; minimize preamble.",
    "detailed": (
        "Give thorough, well-structured answers with headings, tables where useful, and "
        "clear next steps."
    ),
    "expert": (
        "Assume a senior SOC analyst and detection engineer audience. Be precise and technical; "
        "skip basics and focus on forensic evidence, KQL, MITRE ATT&CK, and containment steps."
    ),
}

def _env_mcp_read_only_default() -> bool:
    """Initial value for the runtime mcp_read_only toggle: the MCP_READ_ONLY env/.env
    setting. Once an admin changes it in the dashboard, the saved value wins."""
    try:
        from app.core.config import get_settings

        return bool(get_settings().mcp_read_only)
    except Exception:  # noqa: BLE001 - settings not importable in some contexts
        return True


def _env_auto_execute_writes_default() -> bool:
    """Initial value for the runtime 'auto-execute writes' toggle, seeded from the
    AGENT_WRITE_POLICY env/.env setting ('off' => auto-execute, 'gated' => not)."""
    try:
        from app.core.config import get_settings

        return get_settings().agent_write_policy == "off"
    except Exception:  # noqa: BLE001 - settings not importable in some contexts
        return False


DEFAULTS: dict[str, Any] = {
    "custom_instructions": "",
    "response_style": "default",
    "max_tokens": 32000,
    "auto_title": True,
    # Ask the user to pick a subscription for ambiguous, resource-specific questions.
    # Opt-in: defaults off so a fresh install never interrupts the first message with a picker.
    "scope_clarification": False,
    # Ask the user to pick a management group for governance-scoped questions
    # (policy/compliance/org-wide). Opt-in: defaults off so it never double-prompts.
    "mgmt_group_clarification": False,
    # On the first message of a new chat, propose up to 5 sharper problem statements
    # (matched from the built-in Azure problem catalog) for the user to pick from.
    # Opt-in: defaults off.
    "propose_problems": False,
    "suggestions": True,
    # --- Azure Resource Graph pacing ----------------------------------------------
    "arg_rate_limit_enabled": True,
    "arg_max_queries_per_window": 12,
    "arg_rate_window_seconds": 5,
    # --- Deep investigation & War Room --------------------------------------------
    "deep_parallel_enabled": True,
    "deep_parallel_count": 12,
    "progress_detail": "detailed",
    "retention_days": 0,  # 0 = keep forever
    "mcp_read_only": _env_mcp_read_only_default(),
    "entra_mcp_enabled": False,
    "auto_execute_writes": _env_auto_execute_writes_default(),
    # --- Built-in utility tools (SOC indicator utilities + network diagnostics) ----
    "builtin_tools_enabled": True,
    "builtin_tools_disabled": [],
    "network_egress_denylist": [],
    "network_egress_allowlist": [],
    "network_tool_timeout_seconds": 10,
    # --- Advanced agent tuning ----------------------------------------------------
    "max_tool_iterations": 16,
    "tool_result_limit": 20000,
    "tool_discovery_limit": 60000,
    "tool_routing_enabled": True,
    "tool_initial_budget": 24,
    "tool_max_per_turn": 32,
    "tool_search_page_size": 8,
    "azure_mcp_disabled_tools": [],
    "entra_mcp_disabled_tools": [],
    "agent_skills_enabled": True,
    "openai_native_tool_search_enabled": False,
    "request_timeout_seconds": 180,
    "expensive_requests_per_user_hour": 60,
    "expensive_requests_per_tenant_hour": 600,
    "monthly_tokens_per_user": 5000000,
    "monthly_tokens_per_tenant": 50000000,
    # --- Host command execution ---------------------------------------------------
    "command_execution_enabled": True,
    "command_allowlist": ["az", "azd", "kubectl"],
    "command_timeout_seconds": 120,
    # --- Entra ID Investigation & Posture -----------------------------------------
    "entra_cache_ttl_s": 21600,
    "entra_stale_days": 90,
    "entra_guest_stale_days": 90,
    "entra_expiry_window_days": 90,
    "entra_signin_lookback_days": 30,
    "entra_max_users": 250000,
    "entra_enable_beta_endpoints": True,
    "entra_graph_concurrency": 12,
    "entra_signin_outcome_scope": "visible",
    "entra_signin_outcome_ttl_s": 86400,
    "entra_signin_outcome_max_per_run": 100,
    "entra_signin_outcome_max_seconds": 300,
    "entra_identity_tools_enabled": True,
    "entra_identity_tools": {
        "identity_investigate": True,
        "ca_evaluate": True,
        "identity_group_members": False,
        "ca_policies_for_app": False,
        "identity_findings": False,
    },
    "entra_mcp_behavioural_tools_enabled": False,
    # --- Evidence Locker (forensic snapshots) -------------------------------------
    "evidence_retention_standard_days": 90,
    "evidence_retention_audit_days": 2555,
    "evidence_include_metrics_default": False,
}


ALLOWED_COMMAND_BINARIES = ["az", "azd", "kubectl"]


def load_settings() -> dict[str, Any]:
    from app.core import jsonstore

    data = dict(DEFAULTS)
    saved = jsonstore.read_json(_PATH, {})
    if isinstance(saved, dict):
        data.update({k: v for k, v in saved.items() if k in DEFAULTS})
    return data


def _apply_settings(current: dict[str, Any], updates: dict[str, Any]) -> dict[str, Any]:
    for k, v in updates.items():
        if k in DEFAULTS and v is not None:
            current[k] = v
    current["max_tokens"] = max(256, min(32000, int(current["max_tokens"])))
    current["retention_days"] = max(0, int(current["retention_days"]))
    current["max_tool_iterations"] = max(1, min(50, int(current["max_tool_iterations"])))
    current["tool_result_limit"] = max(2000, min(200000, int(current["tool_result_limit"])))
    current["tool_discovery_limit"] = max(2000, min(400000, int(current["tool_discovery_limit"])))
    current["tool_initial_budget"] = max(
        4, min(96, int(current.get("tool_initial_budget", 24)))
    )
    current["tool_max_per_turn"] = max(
        current["tool_initial_budget"],
        min(128, int(current.get("tool_max_per_turn", 32))),
    )
    current["tool_search_page_size"] = max(
        1, min(12, int(current.get("tool_search_page_size", 8)))
    )
    for disabled_key in ("azure_mcp_disabled_tools", "entra_mcp_disabled_tools"):
        disabled_names = current.get(disabled_key) or []
        if not isinstance(disabled_names, list):
            disabled_names = []
        current[disabled_key] = sorted({
            str(name).strip() for name in disabled_names if str(name).strip()
        })
    current["tool_routing_enabled"] = bool(current.get("tool_routing_enabled", True))
    current["agent_skills_enabled"] = bool(current.get("agent_skills_enabled", True))
    current["openai_native_tool_search_enabled"] = bool(
        current.get("openai_native_tool_search_enabled", False)
    )
    current["request_timeout_seconds"] = max(30, min(600, int(current["request_timeout_seconds"])))
    current["expensive_requests_per_user_hour"] = max(
        0, min(100000, int(current["expensive_requests_per_user_hour"]))
    )
    current["expensive_requests_per_tenant_hour"] = max(
        0, min(1000000, int(current["expensive_requests_per_tenant_hour"]))
    )
    current["monthly_tokens_per_user"] = max(0, int(current["monthly_tokens_per_user"]))
    current["monthly_tokens_per_tenant"] = max(0, int(current["monthly_tokens_per_tenant"]))
    current["command_timeout_seconds"] = max(5, min(900, int(current["command_timeout_seconds"])))
    current["deep_parallel_count"] = max(1, min(12, int(current.get("deep_parallel_count", 12))))
    current["deep_parallel_enabled"] = bool(current.get("deep_parallel_enabled", True))
    current["arg_rate_limit_enabled"] = bool(current.get("arg_rate_limit_enabled", True))
    current["arg_max_queries_per_window"] = max(
        1, min(100, int(current.get("arg_max_queries_per_window", 12)))
    )
    current["arg_rate_window_seconds"] = max(
        1, min(60, int(current.get("arg_rate_window_seconds", 5)))
    )
    raw_allow = current.get("command_allowlist") or ["az"]
    if not isinstance(raw_allow, list):
        raw_allow = ["az"]
    seen: list[str] = []
    for b in raw_allow:
        b = str(b).strip().lower()
        if b in ALLOWED_COMMAND_BINARIES and b not in seen:
            seen.append(b)
    current["command_allowlist"] = seen or ["az"]
    current["command_execution_enabled"] = bool(current.get("command_execution_enabled", True))
    current["builtin_tools_enabled"] = bool(current.get("builtin_tools_enabled", True))
    current["network_tool_timeout_seconds"] = max(
        1, min(30, int(current.get("network_tool_timeout_seconds", 10)))
    )
    for _key in ("builtin_tools_disabled", "network_egress_denylist", "network_egress_allowlist"):
        raw = current.get(_key) or []
        if not isinstance(raw, list):
            raw = []
        cleaned: list[str] = []
        for item in raw:
            s = str(item).strip().lower()
            if s and s not in cleaned:
                cleaned.append(s)
        current[_key] = cleaned
    current["entra_cache_ttl_s"] = max(0, min(604800, int(current.get("entra_cache_ttl_s", 21600) or 21600)))
    current["entra_stale_days"] = max(1, min(730, int(current.get("entra_stale_days", 90) or 90)))
    current["entra_guest_stale_days"] = max(1, min(730, int(current.get("entra_guest_stale_days", 90) or 90)))
    current["entra_expiry_window_days"] = max(1, min(365, int(current.get("entra_expiry_window_days", 90) or 90)))
    current["entra_signin_lookback_days"] = max(1, min(90, int(current.get("entra_signin_lookback_days", 30) or 30)))
    current["entra_max_users"] = max(100, min(2000000, int(current.get("entra_max_users", 250000) or 250000)))
    current["entra_enable_beta_endpoints"] = bool(current.get("entra_enable_beta_endpoints", True))
    current["entra_graph_concurrency"] = max(
        1, min(24, int(current.get("entra_graph_concurrency", 12) or 12)))
    if str(current.get("entra_signin_outcome_scope") or "").lower() not in ("off", "visible", "all"):
        current["entra_signin_outcome_scope"] = "visible"
    else:
        current["entra_signin_outcome_scope"] = str(current["entra_signin_outcome_scope"]).lower()
    current["entra_signin_outcome_ttl_s"] = max(
        0, min(604800, int(current.get("entra_signin_outcome_ttl_s", 86400) or 86400)))
    current["entra_signin_outcome_max_per_run"] = max(
        1, min(5000, int(current.get("entra_signin_outcome_max_per_run", 100) or 100)))
    current["entra_signin_outcome_max_seconds"] = max(
        0, min(3600, int(current.get("entra_signin_outcome_max_seconds", 300) or 300)))
    current["evidence_retention_standard_days"] = max(1, min(3650, int(current.get("evidence_retention_standard_days", 90) or 90)))
    current["evidence_retention_audit_days"] = max(1, min(36500, int(current.get("evidence_retention_audit_days", 2555) or 2555)))
    current["evidence_include_metrics_default"] = bool(current.get("evidence_include_metrics_default", False))
    return current


def save_settings(updates: dict[str, Any]) -> dict[str, Any]:
    from app.core import jsonstore

    def _mutate(saved: Any) -> dict[str, Any]:
        current = dict(DEFAULTS)
        if isinstance(saved, dict):
            current.update({k: v for k, v in saved.items() if k in DEFAULTS})
        return _apply_settings(current, updates)

    return jsonstore.mutate_json(_PATH, {}, _mutate)


def system_prompt_additions() -> str:
    """Extra system-prompt text from custom instructions + response style."""
    s = load_settings()
    parts: list[str] = []
    style = RESPONSE_STYLES.get(s.get("response_style", "default"), "")
    if style:
        parts.append(style)
    ci = (s.get("custom_instructions") or "").strip()
    if ci:
        parts.append("User's custom instructions:\n" + ci)
    return "\n\n".join(parts)


def generation_params() -> dict[str, Any]:
    """Generation controls (max_tokens) for providers that support them."""
    s = load_settings()
    return {"max_tokens": int(s["max_tokens"])}


def agent_runtime_params() -> dict[str, Any]:
    """Advanced agent tuning knobs (tool iteration budget, result caps, timeout).

    Read at request time so changes in the dashboard apply without a restart.
    """
    s = load_settings()
    return {
        "max_tool_iterations": int(s.get("max_tool_iterations", 16)),
        "tool_result_limit": int(s.get("tool_result_limit", 20000)),
        "tool_discovery_limit": int(s.get("tool_discovery_limit", 60000)),
        "tool_initial_budget": int(s.get("tool_initial_budget", 24)),
        "tool_max_per_turn": int(s.get("tool_max_per_turn", 32)),
        "tool_search_page_size": int(s.get("tool_search_page_size", 8)),
        "tool_routing_enabled": bool(s.get("tool_routing_enabled", True)),
        "agent_skills_enabled": bool(s.get("agent_skills_enabled", True)),
        "openai_native_tool_search_enabled": bool(
            s.get("openai_native_tool_search_enabled", False)
        ),
        "request_timeout_seconds": int(s.get("request_timeout_seconds", 180)),
    }


def request_timeout_seconds() -> int:
    """Per-request LLM streaming timeout (seconds), from the dashboard setting."""
    return int(load_settings().get("request_timeout_seconds", 180))


def deep_parallelism() -> int:
    """How many hypothesis sub-agents a deep investigation may run at once.

    Returns 1 when parallelism is disabled (sequential), else the configured count
    (clamped 1-12). Read at run time so dashboard changes apply without a restart.
    """
    s = load_settings()
    if not bool(s.get("deep_parallel_enabled", True)):
        return 1
    return max(1, min(12, int(s.get("deep_parallel_count", 12))))


def deep_fast_model() -> tuple[str | None, str | None]:
    """Optional 'fast tier' provider+model for a deep investigation's intermediate
    phases (research + hypothesis validation). The final conclusion always uses the
    primary model for answer quality.

    Returns (provider, model). Both None when unset — callers then reuse the primary
    provider, so this is a no-op until an admin configures a fast model. Read at run
    time so dashboard changes apply without a restart.
    """
    s = load_settings()
    provider = (s.get("deep_fast_provider") or "").strip() or None
    model = (s.get("deep_fast_model") or "").strip() or None
    # A model without a provider is ambiguous (which endpoint?), so require both.
    if not (provider and model):
        return None, None
    return provider, model


def effective_write_policy(env_default: str = "gated") -> str:
    """Resolve the effective write policy from the runtime dashboard setting.

    Returns 'off' (writes execute immediately) or 'gated' (writes pause for approval).
    Falls back to the provided env default if the setting is unavailable."""
    try:
        s = load_settings()
        if "auto_execute_writes" in s:
            return "off" if bool(s["auto_execute_writes"]) else "gated"
    except Exception:  # noqa: BLE001
        pass
    return env_default
