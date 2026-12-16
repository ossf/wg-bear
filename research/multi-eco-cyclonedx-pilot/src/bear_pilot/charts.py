# SPDX-License-Identifier: Apache-2.0
"""Pure-Python SVG chart generation for BEAR study summaries."""

from __future__ import annotations

from html import escape
from typing import Any


def render_ecosystem_svg(summary: dict[str, Any]) -> str:
    """Render an SVG bar summary of Scorecard coverage and weak dependency rates."""
    ecos = summary.get("ecosystems") or {}
    row_height = 68
    top_pad = 72
    bottom_pad = 48
    width = 760
    height = max(220, top_pad + max(len(ecos), 1) * row_height + bottom_pad)
    bar_x = 120
    bar_w = 560

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="BEAR Ecosystem Risk Summary">',
        f'<rect width="{width}" height="{height}" fill="#ffffff" rx="8"/>',
        '<text x="24" y="34" font-family="Segoe UI, Arial, sans-serif" font-size="18" '
        'font-weight="700" fill="#0f172a">Inherited Supply Chain Risk &amp; Scorecard Coverage</text>',
        '<text x="24" y="54" font-family="Segoe UI, Arial, sans-serif" font-size="12" '
        'fill="#475569">Scored vs. Missing Scorecard vs. Missing Repo, and Weak (&lt;6.0) Dependency Share</text>',
    ]

    for idx, (eco, data) in enumerate(ecos.items()):
        y = top_pad + idx * row_height
        total = max(int(data.get("dependencies_total", 0)), 1)
        cov = data.get("scorecard_coverage", {})
        scored = int(cov.get("scored", 0))
        no_sc = int(cov.get("no_scorecard", 0))
        no_repo = int(cov.get("no_repo", 0))
        weak_total = int((data.get("weak_dependencies") or {}).get("total", 0))

        w_scored = bar_w * (scored / total)
        w_nosc = bar_w * (no_sc / total)
        w_norepo = bar_w * (no_repo / total)
        w_weak = bar_w * (weak_total / total)

        parts.append(
            f'<text x="24" y="{y + 18}" font-family="Segoe UI, Arial, sans-serif" '
            f'font-size="13" font-weight="600" fill="#1e293b">{escape(str(eco))}</text>'
        )
        parts.append(
            f'<text x="24" y="{y + 34}" font-family="Segoe UI, Arial, sans-serif" '
            f'font-size="11" fill="#64748b">{int(data.get("dependencies_total", 0))} deps</text>'
        )
        parts.append(
            f'<rect x="{bar_x:.1f}" y="{y + 4}" width="{w_scored:.1f}" height="14" fill="#2563eb"/>'
        )
        parts.append(
            f'<rect x="{bar_x + w_scored:.1f}" y="{y + 4}" width="{w_nosc:.1f}" height="14" fill="#94a3b8"/>'
        )
        parts.append(
            f'<rect x="{bar_x + w_scored + w_nosc:.1f}" y="{y + 4}" width="{w_norepo:.1f}" height="14" fill="#e2e8f0"/>'
        )
        parts.append(
            f'<rect x="{bar_x:.1f}" y="{y + 24}" width="{bar_w:.1f}" height="10" fill="#f1f5f9"/>'
        )
        parts.append(
            f'<rect x="{bar_x:.1f}" y="{y + 24}" width="{w_weak:.1f}" height="10" fill="#f97316"/>'
        )
        weak_pct = (100.0 * weak_total / total) if data.get("dependencies_total") else 0.0
        parts.append(
            f'<text x="{bar_x + bar_w + 10}" y="{y + 26}" font-family="Segoe UI, Arial, sans-serif" '
            f'font-size="11" fill="#334155">{scored}/{total} scored | {weak_pct:.0f}% weak</text>'
        )

    ly = height - 22
    legend = [
        ("#2563eb", "Scored"),
        ("#94a3b8", "No Scorecard"),
        ("#e2e8f0", "No Repo"),
        ("#f97316", "Weak (<6.0)"),
    ]
    lx = 120
    for color, label in legend:
        parts.append(f'<rect x="{lx}" y="{ly - 10}" width="10" height="10" fill="{color}"/>')
        parts.append(
            f'<text x="{lx + 14}" y="{ly - 1}" font-family="Segoe UI, Arial, sans-serif" '
            f'font-size="11" fill="#475569">{label}</text>'
        )
        lx += 110

    parts.append("</svg>")
    return "\n".join(parts)
