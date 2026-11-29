"""Microsoft Sentinel + Log Analytics ingestion pricing & Commitment Tier optimizer.

Evaluates daily billable ingestion volume (GB/day) against Pay-As-You-Go (default
``$4.30/GB`` combined simplified Microsoft Sentinel + Log Analytics Analytics-tier rate)
versus Microsoft's 8 standard Commitment Tiers:
``100, 200, 300, 400, 500, 1000, 2000, 5000 GB/day``.

Includes realistic Microsoft published Commitment Tier discount percentages (15% at
100 GB/day scaling up to 38% at 5000 GB/day), daily overage GB math above the tier
commitment floor, percentile statistics (``p50``, ``p90``, ``mean``), and Basic /
Auxiliary log tier rates for Zombie Table plan-migration savings estimates.
"""
from __future__ import annotations

import math
import re
from typing import Any

# Combined simplified Microsoft Sentinel (~$2.00/GB) + Log Analytics (~$2.30/GB) PAYG rate
DEFAULT_PAYG_USD_PER_GB: float = 4.30
BASIC_LOGS_USD_PER_GB: float = 0.65
AUXILIARY_LOGS_USD_PER_GB: float = 0.15
BILLING_DAYS_PER_MONTH: int = 30

# Standard Microsoft Sentinel + Log Analytics Commitment Tiers:
# (tier_gb_per_day, discount_fraction_vs_payg)
COMMITMENT_TIER_SCHEDULE: tuple[tuple[int, float], ...] = (
    (100, 0.15),
    (200, 0.20),
    (300, 0.23),
    (400, 0.25),
    (500, 0.27),
    (1000, 0.34),
    (2000, 0.36),
    (5000, 0.38),
)

COMMITMENT_TIERS_GB: tuple[int, ...] = tuple(gb for gb, _ in COMMITMENT_TIER_SCHEDULE)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(sorted_vals[lo])
    weight = rank - lo
    return float(sorted_vals[lo]) * (1.0 - weight) + float(sorted_vals[hi]) * weight


def plan_rate_usd_per_gb(plan: str, *, payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB) -> float:
    """Return effective per-GB ingestion rate for ``Analytics``, ``Basic``, or ``Auxiliary``."""
    norm = (plan or "Analytics").strip().lower()
    if norm == "basic":
        return BASIC_LOGS_USD_PER_GB
    if norm == "auxiliary":
        return AUXILIARY_LOGS_USD_PER_GB
    return max(0.01, float(payg_usd_per_gb))


def commitment_tier_discount(tier_gb: int) -> float:
    """Return fractional discount vs PAYG for a Commitment Tier (0.0 for PAYG / unknown)."""
    eff = max(0, int(tier_gb or 0))
    for sched_gb, disc in COMMITMENT_TIER_SCHEDULE:
        if sched_gb == eff:
            return disc
    return 0.0


def parse_workspace_commitment_tier_gb(pricing_tier: str | None) -> int:
    """Parse active Commitment Tier GB/day (e.g. ``1000 GB/day Commitment Tier`` -> ``1000``).

    Safely ignores PAYG SKU names such as ``PerGB2018``, ``Standalone``, ``Free``, etc.
    """
    raw = (pricing_tier or "").strip().lower().replace(",", "")
    if not raw:
        return 0
    if raw.startswith("pergb") or raw in (
        "standalone",
        "pernode",
        "free",
        "standard",
        "premium",
        "payg",
        "pay-as-you-go",
        "pay-as-you-go (0 gb/day)",
        "lacluster",
    ):
        return 0
    if raw.isdigit():
        val = int(raw)
        return val if val in COMMITMENT_TIERS_GB else 0
    m = re.search(
        r"\b(\d{2,5})\s*(?:gb(?:/d|/day|/mo|/month)?|commitment|capacity|tier)\b"
        r"|(?:capacityreservation|commitment|tier)[^\d]{0,20}(\d{2,5})\b",
        raw,
    )
    if m:
        candidate = int(m.group(1) or m.group(2))
        if candidate in COMMITMENT_TIERS_GB or (50 <= candidate <= 50000 and candidate != 2018):
            return candidate
    return 0


def evaluate_commitment_tiers(
    daily_gb_samples: list[float] | None = None,
    *,
    avg_daily_gb: float | None = None,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
    current_tier_gb: int = 0,
    billing_days: int = BILLING_DAYS_PER_MONTH,
) -> dict[str, Any]:
    """Compare Pay-As-You-Go vs. 100..5000 GB/day Commitment Tiers with daily overage math.

    In Microsoft Sentinel & Log Analytics, committing to tier ``T`` GB/day bills a fixed
    daily floor of ``T * effective_tier_rate`` plus any daily overage ``max(0, day_gb - T)``
    at that tier's discounted per-GB rate.
    """
    eff_payg = max(0.01, float(payg_usd_per_gb or DEFAULT_PAYG_USD_PER_GB))
    eff_days = max(1, int(billing_days or BILLING_DAYS_PER_MONTH))
    eff_current_tier = max(0, int(current_tier_gb or 0))

    samples = [max(0.0, float(x)) for x in (daily_gb_samples or []) if x is not None]
    if not samples:
        fallback_avg = max(0.0, float(avg_daily_gb or 0.0))
        samples = [fallback_avg] * eff_days

    sorted_samples = sorted(samples)
    sample_count = len(samples)
    mean_gb = sum(samples) / sample_count if sample_count else 0.0
    p50_gb = _percentile(sorted_samples, 50.0)
    p90_gb = _percentile(sorted_samples, 90.0)
    scale_to_month = eff_days / float(sample_count)

    payg_daily_avg_usd = mean_gb * eff_payg
    payg_monthly_usd = round(sum(g * eff_payg for g in samples) * scale_to_month, 2)

    tier_comparison: list[dict[str, Any]] = [
        {
            "tier_gb": 0,
            "label": "Pay-As-You-Go (0 GB/day)",
            "discount_pct": 0.0,
            "effective_usd_per_gb": round(eff_payg, 4),
            "daily_commitment_usd": 0.0,
            "avg_overage_gb": round(mean_gb, 2),
            "monthly_cost_usd": payg_monthly_usd,
            "monthly_usd": payg_monthly_usd,
            "monthly_savings_usd": 0.0,
            "savings_usd": 0.0,
            "breakeven_gb_per_day": 0.0,
            "is_recommended": False,
        }
    ]

    best_tier_gb = 0
    best_monthly_usd = payg_monthly_usd
    prev_tier_gb = 0
    prev_rate = eff_payg

    for tier_gb, discount in COMMITMENT_TIER_SCHEDULE:
        tier_rate = eff_payg * (1.0 - discount)
        daily_base_usd = tier_gb * tier_rate

        total_sample_cost = 0.0
        total_overage_gb = 0.0
        for g in samples:
            overage_gb = max(0.0, g - float(tier_gb))
            total_overage_gb += overage_gb
            total_sample_cost += daily_base_usd + (overage_gb * tier_rate)

        monthly_cost_usd = round(total_sample_cost * scale_to_month, 2)
        savings_vs_payg = round(payg_monthly_usd - monthly_cost_usd, 2)
        avg_overage_gb = round(total_overage_gb / sample_count, 2)

        # Exact breakeven daily GB vs the immediately lower tier (when daily volume stays <= tier_gb)
        if prev_tier_gb == 0:
            breakeven_gb = round((tier_gb * tier_rate) / eff_payg, 1)
        else:
            breakeven_gb = round((tier_gb * tier_rate) / prev_rate, 1)

        if monthly_cost_usd < best_monthly_usd - 0.01:
            best_monthly_usd = monthly_cost_usd
            best_tier_gb = tier_gb

        tier_comparison.append(
            {
                "tier_gb": tier_gb,
                "label": f"{tier_gb:,} GB/day Commitment Tier",
                "discount_pct": round(discount * 100.0, 1),
                "effective_usd_per_gb": round(tier_rate, 4),
                "daily_commitment_usd": round(daily_base_usd, 2),
                "avg_overage_gb": avg_overage_gb,
                "monthly_cost_usd": monthly_cost_usd,
                "monthly_usd": monthly_cost_usd,
                "monthly_savings_usd": savings_vs_payg,
                "savings_usd": savings_vs_payg,
                "savings_vs_payg_usd": savings_vs_payg,
                "breakeven_gb_per_day": breakeven_gb,
                "is_recommended": False,
            }
        )
        prev_tier_gb = tier_gb
        prev_rate = tier_rate

    tier_comparison[0]["savings_vs_payg_usd"] = 0.0

    current_monthly_usd = next(
        (t["monthly_cost_usd"] for t in tier_comparison if t["tier_gb"] == eff_current_tier),
        payg_monthly_usd,
    )
    if eff_current_tier > 0:
        for entry in tier_comparison:
            delta_vs_current = round(current_monthly_usd - float(entry["monthly_cost_usd"]), 2)
            entry["savings_usd"] = delta_vs_current
            entry["monthly_savings_usd"] = delta_vs_current

    for entry in tier_comparison:
        if entry["tier_gb"] == best_tier_gb:
            entry["is_recommended"] = True

    monthly_savings_usd = round(max(0.0, current_monthly_usd - best_monthly_usd), 2)
    active_tier_savings_vs_payg_usd = round(max(0.0, payg_monthly_usd - current_monthly_usd), 2)

    return {
        "payg_usd_per_gb": round(eff_payg, 4),
        "current_tier_gb": eff_current_tier,
        "current_monthly_usd": current_monthly_usd,
        "active_tier_savings_vs_payg_usd": active_tier_savings_vs_payg_usd,
        "billing_days": eff_days,
        "mean_daily_gb": round(mean_gb, 2),
        "p50_daily_gb": round(p50_gb, 2),
        "p90_daily_gb": round(p90_gb, 2),
        "payg_daily_usd": round(payg_daily_avg_usd, 2),
        "payg_monthly_usd": payg_monthly_usd,
        "recommended_tier_gb": best_tier_gb,
        "recommended_monthly_usd": best_monthly_usd,
        "monthly_savings_usd": monthly_savings_usd,
        "tier_comparison": tier_comparison,
    }
