"""Static SVG badge for a passport.

The badge shows capability counts, annotation coverage and a short hash.
It never shows a safety score, grade or green-means-safe coloring: a
passport records declared capability, it does not endorse a server.
Neutral slate tones only.
"""

from __future__ import annotations

import xml.sax.saxutils as saxutils


def badge_text(passport: dict) -> tuple[str, str]:
    summary = passport.get("summary") or {}
    by_effect = summary.get("by_effect") or {}
    by_reach = summary.get("by_reach") or {}
    if not by_effect:
        legacy = summary.get("by_capability") or {}
        by_effect = {k: legacy.get(k, 0) for k in ("read", "write", "destructive", "unknown")}
        by_reach = {"external": legacy.get("external", 0)}
    coverage = summary.get("annotation_coverage")
    if coverage is None and summary.get("tool_count"):
        coverage = summary.get("annotated_tools", 0) / summary["tool_count"]
    coverage_text = f"ann {coverage:.0%}" if coverage is not None else "ann n/a"
    short_hash = (passport.get("capability_hash") or "")[:8]
    label = "MCP passport"
    value = (
        f"{summary.get('tool_count', 0)} tools: "
        f"{by_effect.get('read', 0)}R {by_effect.get('write', 0)}W "
        f"{by_effect.get('destructive', 0)}D, ext {by_reach.get('external', 0)}, "
        f"{coverage_text}, #{short_hash}"
    )
    return label, value


def badge_svg(passport: dict) -> str:
    label, value = badge_text(passport)
    # Verdana 11px average glyph width is about 6.5px; add padding.
    label_width = int(len(label) * 6.5) + 16
    value_width = int(len(value) * 6.5) + 16
    width = label_width + value_width
    label_esc = saxutils.escape(label)
    value_esc = saxutils.escape(value)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" aria-label="{label_esc}: {value_esc}">
  <title>{label_esc}: {value_esc}</title>
  <rect width="{label_width}" height="20" fill="#334155"/>
  <rect x="{label_width}" width="{value_width}" height="20" fill="#64748b"/>
  <g fill="#ffffff" font-family="Verdana, Geneva, sans-serif" font-size="11">
    <text x="{label_width / 2}" y="14" text-anchor="middle">{label_esc}</text>
    <text x="{label_width + value_width / 2}" y="14" text-anchor="middle">{value_esc}</text>
  </g>
</svg>
'''
