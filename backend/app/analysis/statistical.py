"""
Tier 2: statistical detection.

Two things live here that a single-node monitor structurally cannot do:

  1. Cross-node asymmetry. Nodes behind one VIP are running the same build and
     taking roughly the same traffic, so they are natural controls for each
     other. A node that diverges from its peers is the highest-signal finding
     this product produces - and it is exactly the failure the load balancer
     will happily keep routing into.

  2. Exhaustion forecasting. Memory, handles and disk fail in a predictable,
     monotonic way. Linear regression on a recent window gives a defensible
     time-to-breach. Anything that is not monotonic is deliberately NOT
     forecast here - see the honesty note at the bottom of the module.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import numpy as np

from app.analysis.rules import RawFinding
from app.core.config import settings

T = settings.thresholds


@dataclass
class NodeMetric:
    hostname: str
    value: float


# --------------------------------------------------------------------------- #
# Cross-node asymmetry
# --------------------------------------------------------------------------- #
# Metrics worth comparing across peers, with the direction that means "bad" and
# a floor below which the difference is noise rather than signal.
ASYMMETRY_METRICS: dict[str, dict] = {
    "cpu_percent": {
        "direction": "high",
        "floor": 25.0,
        "label_en": "CPU utilisation",
        "label_ar": "استخدام المعالج",
    },
    "worker_private_mb": {
        "direction": "high",
        "floor": 512.0,
        "label_en": "worker private bytes",
        "label_ar": "ذاكرة عملية العامل",
    },
    "queue_depth": {
        "direction": "high",
        "floor": 5.0,
        "label_en": "request queue depth",
        "label_ar": "عمق قائمة الانتظار",
    },
    "time_in_gc": {
        "direction": "high",
        "floor": 10.0,
        "label_en": "time in garbage collection",
        "label_ar": "وقت جمع المهملات",
    },
    "requests_per_sec": {
        "direction": "both",
        "floor": 1.0,
        "label_en": "request rate",
        "label_ar": "معدل الطلبات",
    },
    "contention_rate": {
        "direction": "high",
        "floor": 10.0,
        "label_en": "lock contention rate",
        "label_ar": "معدل التنازع على الأقفال",
    },
}


def detect_asymmetry(
    cluster: str,
    metric: str,
    samples: list[NodeMetric],
) -> list[RawFinding]:
    """Flag nodes that diverge from their peers.

    Uses median + MAD rather than mean + stdev: with a handful of nodes, one
    genuinely sick node would drag a mean far enough to hide itself. The median
    stays anchored to the healthy majority, which is the whole point.
    """
    spec = ASYMMETRY_METRICS.get(metric)
    if spec is None or len(samples) < 3:
        return []

    values = np.array([s.value for s in samples], dtype=float)
    median = float(np.median(values))
    mad = float(np.median(np.abs(values - median)))

    # 1.4826 scales MAD to be a consistent estimator of sigma for normal data.
    sigma = mad * 1.4826
    if sigma < 1e-6:
        # Peers are identical; only an exact-match break is meaningful and
        # that will be caught by the deterministic rules instead.
        return []

    out: list[RawFinding] = []
    for s in samples:
        deviation = (s.value - median) / sigma
        if spec["direction"] == "high" and deviation < T.asymmetry_sigma:
            continue
        if spec["direction"] == "both" and abs(deviation) < T.asymmetry_sigma:
            continue
        if spec["direction"] == "low" and deviation > -T.asymmetry_sigma:
            continue
        if abs(s.value - median) < spec["floor"]:
            continue

        direction_word_en = "above" if s.value > median else "below"
        direction_word_ar = "أعلى من" if s.value > median else "أقل من"
        peers = [p.hostname for p in samples if p.hostname != s.hostname]

        out.append(
            RawFinding(
                rule_id=f"asymmetry.{metric}",
                severity="warning",
                detector="asymmetry",
                entity_type="node",
                entity_name=s.hostname,
                title_en=(
                    f"{s.hostname} is an outlier for {spec['label_en']}: "
                    f"{s.value:,.1f} vs peer median {median:,.1f}"
                ),
                title_ar=(
                    f"{s.hostname} يخرج عن نمط أقرانه في {spec['label_ar']}: "
                    f"{s.value:,.1f} مقابل الوسيط {median:,.1f}"
                ),
                metric_value=s.value,
                threshold_value=median,
                confidence=min(0.95, 0.5 + abs(deviation) / 20),
                evidence={
                    "cluster": cluster,
                    "metric": metric,
                    "node_value": round(s.value, 2),
                    "peer_median": round(median, 2),
                    "deviation_sigma": round(deviation, 2),
                    "direction": direction_word_en,
                    "direction_ar": direction_word_ar,
                    "peer_count": len(peers),
                    "peers": peers[:8],
                    "note": (
                        "All nodes behind this VIP run the same build and take comparable "
                        "traffic, so peers act as controls. The load balancer is still "
                        "routing to this node."
                    ),
                },
            )
        )
    return out


# --------------------------------------------------------------------------- #
# Exhaustion forecasting
# --------------------------------------------------------------------------- #
@dataclass
class TimeSeries:
    timestamps: list[datetime]
    values: list[float]

    def as_arrays(self) -> tuple[np.ndarray, np.ndarray]:
        t0 = self.timestamps[0]
        x = np.array([(t - t0).total_seconds() / 3600.0 for t in self.timestamps], dtype=float)
        y = np.array(self.values, dtype=float)
        return x, y


def forecast_exhaustion(
    hostname: str,
    entity_name: str | None,
    metric_label_en: str,
    metric_label_ar: str,
    series: TimeSeries,
    ceiling: float,
    unit: str = "MB",
    rule_id: str = "forecast.exhaustion",
    min_r2: float = 0.85,
    min_points: int = 12,
) -> list[RawFinding]:
    """Project a monotonically rising metric forward to a known ceiling.

    Only emits when the fit is good (r^2 >= min_r2) and the projected breach is
    inside the configured horizon. A weak fit means the metric is not actually
    trending, and a forecast on a weak fit is just a guess wearing a lab coat.
    """
    if len(series.values) < min_points:
        return []

    x, y = series.as_arrays()
    if float(np.ptp(x)) < 0.5:  # need at least ~30 minutes of history
        return []

    slope, intercept = np.polyfit(x, y, 1)
    if slope <= 0:
        return []

    predicted = slope * x + intercept
    ss_res = float(np.sum((y - predicted) ** 2))
    ss_tot = float(np.sum((y - np.mean(y)) ** 2))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 0.0
    if r2 < min_r2:
        return []

    current = float(y[-1])
    if current >= ceiling:
        return []

    hours_to_breach = (ceiling - current) / slope
    if hours_to_breach <= 0 or hours_to_breach > T.forecast_horizon_hours:
        return []

    breach_at = series.timestamps[-1] + timedelta(hours=hours_to_breach)
    severity = "critical" if hours_to_breach <= 4 else "warning"

    return [
        RawFinding(
            rule_id=rule_id,
            severity=severity,
            detector="forecast",
            entity_type="pool" if entity_name else "node",
            entity_name=entity_name,
            title_en=(
                f"{metric_label_en} on track to reach {ceiling:,.0f} {unit} "
                f"in about {_humanise_hours(hours_to_breach)}"
            ),
            title_ar=(
                f"{metric_label_ar} في طريقه للوصول إلى {ceiling:,.0f} {unit} "
                f"خلال {_humanise_hours_ar(hours_to_breach)} تقريباً"
            ),
            metric_value=current,
            threshold_value=ceiling,
            predicted_breach_at=breach_at,
            confidence=round(min(0.95, r2), 3),
            evidence={
                "host": hostname,
                "current_value": round(current, 1),
                "ceiling": ceiling,
                "unit": unit,
                "growth_per_hour": round(float(slope), 2),
                "r_squared": round(r2, 3),
                "hours_to_breach": round(hours_to_breach, 1),
                "sample_count": len(series.values),
                "window_hours": round(float(x[-1] - x[0]), 1),
                "method": "ordinary least squares on the recent window",
            },
        )
    ]


def detect_change_point(series: TimeSeries, min_points: int = 20) -> tuple[bool, float]:
    """Cheap two-window mean shift test. Used to distinguish 'this metric has
    always been high' from 'this metric changed', which is what a deployment
    regression looks like."""
    if len(series.values) < min_points:
        return False, 0.0
    y = np.array(series.values, dtype=float)
    split = len(y) // 2
    left, right = y[:split], y[split:]
    pooled_std = math.sqrt((np.var(left) + np.var(right)) / 2) or 1e-9
    effect = abs(float(np.mean(right) - np.mean(left))) / pooled_std
    return effect > 2.0, round(effect, 2)


def _humanise_hours(hours: float) -> str:
    if hours < 1:
        return f"{int(hours * 60)} minutes"
    if hours < 24:
        return f"{hours:.1f} hours"
    return f"{hours / 24:.1f} days"


def _humanise_hours_ar(hours: float) -> str:
    if hours < 1:
        return f"{int(hours * 60)} دقيقة"
    if hours < 24:
        return f"{hours:.1f} ساعة"
    return f"{hours / 24:.1f} يوم"


# --------------------------------------------------------------------------- #
# What this module deliberately does not forecast
# --------------------------------------------------------------------------- #
# Sudden dependency failures, deployment regressions and traffic spikes are not
# predictable from these signals - they are only detectable quickly. Presenting
# a "prediction" for them would be dressing up a coin flip, and the first time
# it was wrong in front of an operator it would cost the product its
# credibility. Detection latency for those is handled by the rules tier instead.
