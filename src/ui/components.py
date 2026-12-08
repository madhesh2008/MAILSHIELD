"""Signature instrument-cluster UI components for MAILSHIELD."""

import html
import math
from typing import Any


GAUGE_ZONES: dict[str, dict[str, Any]] = {
    "CLEAR": {"angle": -60.0, "color": "#06B6D4", "label": "CLEAR"},
    "CAUTION": {"angle": 0.0, "color": "#F59E0B", "label": "CAUTION"},
    "DANGER": {"angle": 60.0, "color": "#EF4444", "label": "DANGER"},
    "UNAVAILABLE": {"angle": -85.0, "color": "#64748B", "label": "UNAVAILABLE"},
}


def map_analysis_to_gauge_state(result: dict[str, Any]) -> dict[str, Any]:
    """Map an analysis result dict to a categorical Threat Tachometer state.

    Never invents a threat percentage or overrides the ML classification.
    """
    status = result.get("analysis_status")
    if status != "success" or result.get("predicted_label") is None:
        return {**GAUGE_ZONES["UNAVAILABLE"], "state": "UNAVAILABLE"}

    label = str(result.get("predicted_label")).lower()
    if label == "phishing":
        return {**GAUGE_ZONES["DANGER"], "state": "DANGER"}

    inds = result.get("suspicious_indicators") or {}
    ind_total = int(inds.get("suspicious_indicator_total", 0))
    if ind_total > 0:
        return {**GAUGE_ZONES["CAUTION"], "state": "CAUTION"}

    return {**GAUGE_ZONES["CLEAR"], "state": "CLEAR"}


def render_threat_tachometer_svg(
    state_info: dict[str, Any],
    subtitle: str = "",
) -> str:
    """Build a responsive SVG Threat Tachometer dial for the given state."""
    angle_deg = float(state_info.get("angle", -85.0))
    accent = str(state_info.get("color", "#64748B"))
    label = html.escape(str(state_info.get("label", "UNAVAILABLE")))
    safe_sub = html.escape(subtitle)

    cx, cy, r = 150, 140, 100
    rad = math.radians(angle_deg - 90.0)
    nx = cx + 78.0 * math.cos(rad)
    ny = cy + 78.0 * math.sin(rad)

    ticks = []
    for deg in range(-90, 91, 15):
        t_rad = math.radians(deg - 90.0)
        r_in = 88.0 if deg % 30 == 0 else 93.0
        x1, y1 = cx + r_in * math.cos(t_rad), cy + r_in * math.sin(t_rad)
        x2, y2 = cx + 100.0 * math.cos(t_rad), cy + 100.0 * math.sin(t_rad)
        ticks.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="#475569" stroke-width="1.5" />'
        )

    return f"""
    <div style="max-width:340px;margin:0 auto;text-align:center;">
      <svg viewBox="0 0 300 185" width="100%" xmlns="http://www.w3.org/2000/svg">
        <path d="M 50 140 A 100 100 0 0 1 115 46" fill="none" stroke="#06B6D4" stroke-width="8" stroke-opacity="0.35" />
        <path d="M 118 45 A 100 100 0 0 1 182 45" fill="none" stroke="#F59E0B" stroke-width="8" stroke-opacity="0.35" />
        <path d="M 185 46 A 100 100 0 0 1 250 140" fill="none" stroke="#EF4444" stroke-width="8" stroke-opacity="0.35" />
        {"".join(ticks)}
        <line x1="{cx}" y1="{cy}" x2="{nx:.1f}" y2="{ny:.1f}" stroke="{accent}" stroke-width="3.5" stroke-linecap="round" />
        <circle cx="{cx}" cy="{cy}" r="7" fill="{accent}" />
        <text x="{cx}" y="166" text-anchor="middle" fill="{accent}" font-family="Space Grotesk, sans-serif" font-size="16" font-weight="700" letter-spacing="0.08em">{label}</text>
        <text x="{cx}" y="181" text-anchor="middle" fill="#94A3B8" font-family="JetBrains Mono, monospace" font-size="10">{safe_sub}</text>
      </svg>
    </div>
    """


def render_page_header(title: str, subtitle: str, badge_text: str = "", badge_color: str = "#06B6D4") -> str:
    """Render a cohesive instrument-cluster page header."""
    safe_title = html.escape(title)
    safe_sub = html.escape(subtitle)
    badge_html = ""
    if badge_text:
        safe_badge = html.escape(badge_text)
        badge_html = (
            f'<span style="font-family:\'JetBrains Mono\',monospace;font-size:0.75rem;'
            f'padding:0.22rem 0.6rem;border-radius:4px;border:1px solid {badge_color};'
            f'color:{badge_color};letter-spacing:0.06em;">{safe_badge}</span>'
        )
    return f"""
    <div style="display:flex;justify-content:space-between;align-items:flex-end;
                border-bottom:1px solid #1E293B;padding-bottom:0.85rem;margin-bottom:1.25rem;">
      <div>
        <div style="font-family:'Space Grotesk',sans-serif;font-size:1.75rem;font-weight:700;
                    color:#F8FAFC;line-height:1.2;">{safe_title}</div>
        <div style="font-family:'Inter',sans-serif;font-size:0.9rem;color:#94A3B8;
                    margin-top:0.25rem;">{safe_sub}</div>
      </div>
      <div>{badge_html}</div>
    </div>
    """


def render_instrument_tile(label: str, value: str, accent: str = "#38BDF8", note: str = "") -> str:
    """Render a custom instrument-cluster metric tile."""
    safe_label = html.escape(label)
    safe_value = html.escape(value)
    safe_note = html.escape(note)
    note_html = (
        f'<div style="font-family:\'Inter\',sans-serif;font-size:0.75rem;color:#64748B;margin-top:0.25rem;">{safe_note}</div>'
        if safe_note
        else ""
    )
    return f"""
    <div style="background:#111827;border:1px solid #1E293B;border-top:2px solid {accent};
                border-radius:8px;padding:0.9rem 1rem;margin-bottom:0.75rem;">
      <div style="font-family:'JetBrains Mono',monospace;font-size:0.72rem;color:#94A3B8;
                  text-transform:uppercase;letter-spacing:0.07em;">{safe_label}</div>
      <div style="font-family:'JetBrains Mono',monospace;font-size:1.45rem;font-weight:600;
                  color:#F8FAFC;margin-top:0.25rem;">{safe_value}</div>
      {note_html}
    </div>
    """
