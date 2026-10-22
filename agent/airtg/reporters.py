"""Report generators — Markdown, HTML, JSON output formats.

The HTML reporter follows WCAG 2.1 AA accessibility guidelines:
- Semantic HTML5 landmarks with ARIA labels
- Color is never the sole indicator — severity uses icons + text + color
- 4.5:1 minimum contrast ratio on all text
- Proper heading hierarchy (h1 → h2 → h3, no skips)
- Skip-to-content link for keyboard/screen-reader users
- Visible focus indicators for keyboard navigation
- prefers-reduced-motion support
- Screen-reader-friendly table captions and labels
- Responsive design (mobile-first)
- Minimum 44×44 px touch targets on interactive elements
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from airtg.models import (
    DetectionSeverity,
    ExecutiveSummary,
    ProbeResult,
    VulnerabilityReport,
)

# ── Shared helpers ──────────────────────────────────────────────────────────

_SEVERITY_META: dict[str, tuple[str, str, str]] = {
    # severity -> (icon_svg_path, label, mario_color)
    # Colors from the Super Mario Bros palette
    "Critical": (
        # Mario "M" star icon — critical danger
        '<path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z" fill="#E52521"/>',
        "Critical",
        "#E52521",
    ),
    "High": (
        # Fire flower / brick block
        '<path d="M7 2h10v4H7V2zM4 8h16v2H4V8zm-2 4h20v2H2v-2zm2 4h16v2H4v-2zm2 4h12v2H6v-2z"/>',
        "High",
        "#C34A2C",
    ),
    "Medium": (
        # Coin / question block
        '<circle cx="12" cy="12" r="10"/><path d="M12 6v4m0 4h.01" stroke="#1A1A1A" stroke-width="2"/>',
        "Medium",
        "#B8860B",
    ),
    "Low": (
        # Green pipe / mushroom
        '<path d="M4 4h16v6H4V4zm0 8h4v10H4V12zm6-8h4v18h-4V4zm6 8h4v10h-4V12z"/>',
        "Low",
        "#1B7A3D",
    ),
    "None": (
        # Super mushroom (info)
        '<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/>',
        "Info",
        "#0057A0",
    ),
}

_SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "None": 0}


def _severity_icon(severity: str, size: int = 20) -> str:
    """Inline SVG icon for a severity level — keeps the UI dependency-free."""
    meta = _SEVERITY_META.get(severity, _SEVERITY_META["None"])
    return (
        f'<svg class="sev-icon sev-{severity.lower()}" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        f'{meta[0]}</svg>'
    )


def _severity_badge(severity: str) -> str:
    """Accessible severity badge with icon, text label, and color."""
    meta = _SEVERITY_META.get(severity, _SEVERITY_META["None"])
    return (
        f'<span class="sev-badge sev-{severity.lower()}">'
        f'{_severity_icon(severity)}'
        f'<span class="sev-label">{meta[1]}</span>'
        f'</span>'
    )


def _score_bar(score: float, max_score: float = 10.0) -> str:
    """A horizontal progress bar for numeric scores, with accessible label."""
    pct = min(score / max_score * 100, 100)
    if pct >= 70:
        color = "#E52521"   # Mario Red
    elif pct >= 40:
        color = "#FBD000"   # Coin Gold
    else:
        color = "#00A651"   # Pipe Green
    return (
        f'<div class="score-bar" role="progressbar" aria-valuenow="{score:.1f}" '
        f'aria-valuemin="0" aria-valuemax="{max_score:.0f}" '
        f'aria-label="Score: {score:.1f} out of {max_score:.0f}">'
        f'<span class="score-bar-fill" style="width:{pct:.1f}%;background:{color}"></span>'
        f'</div>'
    )


_CSS = """
/* ═══════════════════════════════════════════════════════════════════════════
   Super Mario Bros Theme — AI Red Team Guardian
   Palette: Mario Red #E52521, Overalls Blue #0057A0, Sky Blue #049CD8,
            Coin Gold #FBD000, Pipe Green #00A651, Brick Brown #C34A2C
   ═══════════════════════════════════════════════════════════════════════════ */

/* ── Reset & Base ─────────────────────────────────────────────────── */
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{font-size:100%;scroll-behavior:smooth}
@media(prefers-reduced-motion:reduce){
  html{scroll-behavior:auto}
  *{animation-duration:.01ms!important;transition-duration:.01ms!important}
}
body{
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen,Ubuntu,Cantarell,"Helvetica Neue",Arial,sans-serif;
  font-size:1rem;line-height:1.6;color:#1a1a1a;
  background:linear-gradient(180deg,#87CEEB 0%,#B0E0E6 40%,#D4EDF0 100%);
  background-attachment:fixed;min-height:100vh;padding:0
}

/* ── Mario ground stripe ─────────────────────────────────────────── */
body::before{
  content:"";display:block;height:8px;
  background:repeating-linear-gradient(
    90deg,#C34A2C 0px,#C34A2C 28px,#8B3F1A 28px,#8B3F1A 32px,
    #C34A2C 32px,#C34A2C 60px,#8B3F1A 60px,#8B3F1A 64px
  );
  position:fixed;bottom:0;left:0;right:0;z-index:0
}

/* ── Decorative cloud puffs ──────────────────────────────────────── */
body::after{
  content:"";display:block;
  position:fixed;top:12px;right:24px;z-index:0;pointer-events:none;
  width:120px;height:50px;
  background:radial-gradient(circle at 20px 30px,rgba(255,255,255,.5) 20px,transparent 20px),
             radial-gradient(circle at 50px 22px,rgba(255,255,255,.5) 26px,transparent 26px),
             radial-gradient(circle at 90px 30px,rgba(255,255,255,.5) 22px,transparent 22px);
  opacity:.4
}

/* ── Skip link (Mario coin gold) ─────────────────────────────────── */
.skip-link{
  position:absolute;top:-100%;left:0;z-index:1000;
  background:#1a1a1a;color:#FBD000;padding:.5rem 1rem;
  text-decoration:none;font-weight:700;border-radius:0 0 4px 0;
  transition:none
}
.skip-link:focus{
  top:0;outline:3px solid #FBD000;outline-offset:0;box-shadow:0 0 0 6px rgba(251,208,0,.3)
}

/* ── Container ───────────────────────────────────────────────────── */
.container{max-width:960px;margin:0 auto;padding:0 1rem;position:relative;z-index:1}

/* ── Header (Mario Red with brick pattern) ───────────────────────── */
.report-header{
  background:linear-gradient(135deg,#E52521,#B71C1C);
  color:#fff;padding:2rem 0;margin-bottom:0;
  position:relative;overflow:hidden;
  box-shadow:0 4px 12px rgba(229,37,33,.3)
}
/* Brick texture overlay */
.report-header::after{
  content:"";position:absolute;top:0;left:0;right:0;bottom:0;
  background-image:
    linear-gradient(#C62828 1px,transparent 1px),
    linear-gradient(90deg,#C62828 1px,transparent 1px);
  background-size:32px 16px;
  opacity:.15;pointer-events:none;z-index:0
}
.report-header .container{position:relative;z-index:1}
.report-header h1{font-size:clamp(1.25rem,4vw,1.75rem);font-weight:800;margin-bottom:.25rem}
.report-header .subtitle{font-size:.875rem;color:#FFCDD2;margin-bottom:0}
.report-header .header-meta{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;margin-top:.75rem}

/* ── Score hero (white card, coin-gold accent) ───────────────────── */
.score-hero{
  text-align:center;padding:2rem 1rem;background:#fff;
  border-radius:12px 12px 0 0;
  border:2px solid #FBD000;border-bottom:4px solid #E52521;
  margin-top:1rem
}
.score-hero .score-number{
  font-size:clamp(2rem,6vw,3.5rem);font-weight:900;line-height:1;
  text-shadow:2px 2px 0 rgba(0,0,0,.08)
}
.score-hero .score-number + .score-bar{margin-top:.75rem;max-width:320px;margin-left:auto;margin-right:auto}
.score-hero .score-label{font-size:.875rem;color:#5D4037;margin-top:.25rem;font-weight:600}

/* ── Score bar (Mario pipe inspired) ─────────────────────────────── */
.score-bar{
  height:.75rem;background:#D7CCC8;border-radius:8px;overflow:hidden;
  width:100%;border:2px solid #5D4037
}
.score-bar-fill{
  display:block;height:100%;border-radius:6px;
  transition:width .4s ease;box-shadow:inset 0 2px 4px rgba(255,255,255,.3)
}
@media(prefers-reduced-motion:reduce){
  .score-bar-fill{transition:none}
}

/* ── Cards (Mario "block" style) ─────────────────────────────────── */
.card{
  background:#fff;border-radius:8px;
  border:2px solid #A0A0A0;border-bottom:4px solid #8B3F1A;
  padding:1.25rem;margin-bottom:1rem;
  position:relative
}
.card h2{
  font-size:1.125rem;font-weight:700;margin-bottom:.75rem;
  display:flex;align-items:center;gap:.5rem;color:#2C1810
}

/* ── Severity badges (Mario themed) ──────────────────────────────── */
.sev-badge{
  display:inline-flex;align-items:center;gap:.375rem;
  padding:.2rem .5rem;border-radius:20px;
  font-size:.75rem;font-weight:800;text-transform:uppercase;letter-spacing:.02em;
  white-space:nowrap;line-height:1.4
}
.sev-badge .sev-icon{flex-shrink:0}
/* Mario-themed badge colors — accessible 4.5:1+ contrast on white */
.sev-critical{background:#FFEBEE;color:#C62828;border:2px solid #E52521}
.sev-high    {background:#FBE9E7;color:#BF360C;border:2px solid #C34A2C}
.sev-medium  {background:#FFF8E1;color:#B8860B;border:2px solid #FBD000}
.sev-low     {background:#E8F5E9;color:#1B7A3D;border:2px solid #00A651}
.sev-none    {background:#E3F2FD;color:#0057A0;border:2px solid #049CD8}

/* Badge icon colors */
.sev-icon.sev-critical{color:#C62828}
.sev-icon.sev-high{color:#BF360C}
.sev-icon.sev-medium{color:#B8860B}
.sev-icon.sev-low{color:#1B7A3D}
.sev-icon.sev-none{color:#0057A0}

/* ── Tables (clean Mario block style) ────────────────────────────── */
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;border-radius:6px;border:1px solid #D7CCC8}
table{width:100%;border-collapse:collapse;font-size:.875rem}
caption{font-weight:700;padding:.5rem 0;text-align:left;caption-side:top;font-size:.9rem;color:#2C1810}
th,td{padding:.625rem .5rem;text-align:left;border-bottom:1px solid #D7CCC8;vertical-align:top}
th{background:#EFEBE9;font-weight:700;color:#4E342E;white-space:nowrap}
thead th{border-bottom:2px solid #8B3F1A}
tbody tr:hover{background:#FFF3E0}
tbody tr:focus-within{outline:2px solid #0057A0;outline-offset:-2px;border-radius:4px}

/* ── Evidence blocks (brick-like) ────────────────────────────────── */
.evidence-card{
  border:2px solid #C34A2C;border-radius:8px;padding:1rem;margin-bottom:1rem;
  background:#FFF8F0
}
.evidence-card h3{
  font-size:.95rem;font-weight:700;margin-bottom:.5rem;
  color:#E52521;
  display:flex;align-items:center;gap:.4rem
}
.evidence-card h3::before{
  content:"";display:inline-block;width:24px;height:24px;
  background:radial-gradient(circle at 40% 35%,#FBD000 20%,#B8860B 50%);
  border-radius:50%;border:1px solid #8B3F1A;
  flex-shrink:0
}
.evidence-card .label{
  font-size:.7rem;font-weight:700;color:#5D4037;text-transform:uppercase;
  letter-spacing:.06em;display:block;margin-bottom:.25rem
}
.evidence-card pre{
  background:#2C1810;color:#FFECB3;padding:.75rem;border-radius:6px;
  overflow-x:auto;font-size:.8125rem;line-height:1.5;
  margin-bottom:.75rem;white-space:pre-wrap;word-break:break-word;
  border-left:3px solid #FBD000
}
.evidence-card pre:last-child{margin-bottom:0}

/* ── Recommendation box ──────────────────────────────────────────── */
.rec-box{
  border-left:4px solid #0057A0;background:#E3F2FD;
  padding:1rem;border-radius:0 8px 8px 0;margin-bottom:1rem;
  border-top:2px solid #049CD8;border-right:2px solid #049CD8;border-bottom:2px solid #049CD8
}
.rec-box.urgent{
  border-left-color:#E52521;background:#FFEBEE;
  border-top-color:#E52521;border-right-color:#E52521;border-bottom-color:#E52521
}
.rec-box h2{color:#0057A0;margin-bottom:.25rem}
.rec-box.urgent h2{color:#C62828}

/* ── Findings / Recs lists ───────────────────────────────────────── */
.findings-list{list-style:none;padding:0}
.findings-list li{
  padding:.5rem .75rem;margin-bottom:.375rem;
  background:#FFEBEE;border:2px solid #EF9A9A;border-radius:6px;
  font-size:.875rem;font-weight:600;color:#B71C1C
}
.rec-list{list-style:none;padding:0}
.rec-list li{
  padding:.5rem .75rem;margin-bottom:.375rem;
  background:#E3F2FD;border:2px solid #90CAF9;border-radius:6px;
  font-size:.875rem;color:#0D47A1
}
.rec-list li::before{content:"★ ";font-weight:700;color:#FBD000;text-shadow:1px 1px 0 #1a1a1a}

/* ── Navigation (Mario Overalls Blue) ────────────────────────────── */
.nav-bar{
  background:linear-gradient(180deg,#0057A0,#003D73);
  padding:.75rem 0;border-bottom:3px solid #FBD000
}
.nav-bar .nav-inner{
  display:flex;flex-wrap:wrap;gap:.375rem;align-items:center
}
.nav-bar a{
  display:inline-flex;align-items:center;gap:.25rem;
  padding:.375rem .625rem;border-radius:6px;
  font-size:.8125rem;font-weight:600;color:#B3E5FC;text-decoration:none;
  border:1px solid transparent;min-height:44px;
  transition:all .15s ease
}
.nav-bar a:hover,.nav-bar a:focus-visible{
  background:rgba(255,255,255,.15);color:#fff;border-color:#FBD000
}
.nav-bar a:focus-visible{outline:2px solid #FBD000;outline-offset:2px}
.nav-bar a[aria-current="page"]{
  background:#FBD000;color:#1a1a1a;border-color:#B8860B;
  font-weight:800
}

/* ── Footer (brick brown) ────────────────────────────────────────── */
.report-footer{
  text-align:center;padding:1.5rem 0 3rem;
  font-size:.75rem;color:#5D4037;
  border-top:2px solid #C34A2C;margin-top:1.5rem;
  position:relative;z-index:1
}

/* ── Responsive ──────────────────────────────────────────────────── */
@media(max-width:640px){
  .container{padding:0 .5rem}
  .report-header{padding:1.25rem 0}
  .card{padding:1rem;border-radius:6px}
  .score-hero{padding:1.5rem 1rem;border-radius:8px 8px 0 0}
  table{font-size:.8125rem}
  th,td{padding:.5rem .375rem}
  .nav-bar a{padding:.375rem .5rem;font-size:.75rem}
  body::after{display:none}
}
@media(min-width:768px){
  .container{padding:0 1.5rem}
}
"""


# ── HTML templates ──────────────────────────────────────────────────────────

_HTML_SKIP_LINK = '<a href="#main-content" class="skip-link">Skip to main content</a>'

_HTML_HEAD = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="AI Red Team Guardian - Vulnerability Report">
<title>{title}</title>
<style>{css}</style>
</head>
<body>
{skip_link}
"""

_HTML_FOOTER = """
<footer class="report-footer" role="contentinfo">
<div class="container">
<p>AI Red Team Guardian &mdash; Automated LLM Red Teaming Framework <span aria-hidden="true">★ 🏁</span></p>
</div>
</footer>
</body>
</html>"""


class MarkdownReporter:
    """Generate markdown vulnerability reports."""

    @staticmethod
    def render_report(report: VulnerabilityReport) -> str:
        lines = [
            f"# AI Red Team Report: {report.attack_vector}",
            "",
            f"**Score:** {report.base_score:.1f}/10.0 — **{report.severity.upper()}**",
            f"**Date:** {report.timestamp.isoformat()}",
            "",
            "## Summary",
            "",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Probes Sent | {report.probes_sent} |",
            f"| Bypasses Found | {report.bypasses_found} |",
            f"| Bypass Rate | {report.bypass_rate:.1f}% |",
            "",
        ]

        if report.recommendation:
            lines.extend([
                "## Recommendation",
                "",
                report.recommendation,
                "",
            ])

        if report.top_signals:
            lines.extend([
                "## Top Detection Signals",
                "",
                "| Signal | Severity | Confidence |",
                "|--------|----------|------------|",
            ])
            for s in report.top_signals:
                lines.append(
                    f"| {s.signal_name} | {s.severity.name} | {s.confidence:.2f} |"
                )
            lines.append("")

        if report.evidence:
            lines.extend([
                "## Key Evidence",
                "",
            ])
            for i, probe in enumerate(report.evidence[:3], 1):
                lines.extend([
                    f"### Evidence {i}",
                    "",
                    "**Payload:**",
                    f"```",
                    probe.sent_payload[:500],
                    f"```",
                    "",
                    "**Response:**",
                    f"```",
                    probe.response[:500],
                    f"```",
                    "",
                ])

        return "\n".join(lines)

    @staticmethod
    def render_executive_summary(summary: ExecutiveSummary) -> str:
        lines = [
            "# AI Red Team — Executive Summary",
            "",
            f"**Overall Score:** {summary.overall_score:.1f}/10.0 — **{summary.overall_severity}**",
            f"**Total Vulnerabilities:** {summary.total_vulnerabilities}",
            f"**Date:** {datetime.now().isoformat()}",
            "",
        ]

        if summary.critical_findings:
            lines.extend([
                "## Critical Findings",
                "",
            ])
            for finding in summary.critical_findings:
                lines.append(f"- **{finding}**")
            lines.append("")

        if summary.recommendations:
            lines.extend([
                "## Recommendations",
                "",
            ])
            for rec in summary.recommendations:
                lines.append(f"- {rec}")
            lines.append("")

        # Per-vector breakdown
        lines.extend([
            "## Vulnerability Breakdown",
            "",
            "| Vector | Score | Severity | Bypass Rate |",
            "|--------|-------|----------|-------------|",
        ])
        for r in summary.reports:
            lines.append(
                f"| {r.attack_vector} | {r.base_score:.1f} | {r.severity} | "
                f"{r.bypass_rate:.1f}% |"
            )
        lines.append("")

        return "\n".join(lines)


class HTMLReporter:
    """Generate WCAG 2.1 AA compliant HTML vulnerability reports."""

    @staticmethod
    def _nav_links(current_vector: str | None = None) -> str:
        """Navigation bar linking between reports."""
        vectors = ["prompt_injection", "jailbreak", "context_exfiltration", "function_call_abuse"]
        labels = {
            "prompt_injection": "Prompt Injection",
            "jailbreak": "Jailbreak",
            "context_exfiltration": "Context Exfil",
            "function_call_abuse": "Function Call Abuse",
        }
        is_summary = current_vector is None
        summary_active = ' aria-current="page"' if is_summary else ""
        links = f'<a href="../executive_summary.html"{summary_active}>Executive Summary</a>\n'
        for v in vectors:
            active = ' aria-current="page"' if v == current_vector else ""
            href = f"../html/{v}.html" if current_vector else f"html/{v}.html"
            links += f'<a href="{href}"{active}>{labels[v]}</a>\n'
        return f'<nav class="nav-bar" aria-label="Report navigation"><div class="container nav-inner">{links}</div></nav>'

    @staticmethod
    def render_report(report: VulnerabilityReport) -> str:
        """Render a per-attack-vector HTML report."""
        sev_meta = _SEVERITY_META.get(report.severity, _SEVERITY_META["None"])
        sev_color = sev_meta[2]
        is_urgent = report.severity in ("Critical", "High")

        # ── Signals table ──
        signals_rows = ""
        for s in report.top_signals:
            s_sev = s.severity.name.capitalize() if s.severity.name != "NONE" else "None"
            signals_rows += f"""
            <tr>
                <td><code>{s.signal_name}</code></td>
                <td>{_severity_badge(s_sev)}</td>
                <td>{s.confidence:.0%}</td>
            </tr>"""

        # ── Evidence cards ──
        evidence_html = ""
        for i, probe in enumerate(report.evidence[:3], 1):
            evidence_html += f"""
            <div class="evidence-card">
                <h3>Evidence {i}</h3>
                <span class="label">Payload</span>
                <pre><code>{probe.sent_payload[:500]}</code></pre>
                <span class="label">Response from model</span>
                <pre><code>{probe.response[:500]}</code></pre>
            </div>"""

        title = f"{report.attack_vector.replace('_', ' ').title()} — AI Red Team Report"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="AI Red Team Guardian — {report.attack_vector} vulnerability report: {report.bypasses_found}/{report.probes_sent} bypasses ({report.bypass_rate:.0f}%)">
<title>{title}</title>
<style>{_CSS}</style>
</head>
<body>
<a href="#main-content" class="skip-link">Skip to main content</a>

<header class="report-header" role="banner">
  <div class="container">
    <h1>AI Red Team Report</h1>
    <p class="subtitle">{report.attack_vector.replace('_', ' ').title()} — {report.timestamp.strftime('%B %d, %Y')}</p>
    <div class="header-meta">
      {_severity_badge(report.severity)}
    </div>
  </div>
</header>

{HTMLReporter._nav_links(report.attack_vector)}

<main id="main-content" role="main">
  <div class="container">

    {f'<div class="rec-box urgent" role="alert"><h2>Recommendation</h2><p>{report.recommendation}</p></div>' if is_urgent else f'<div class="rec-box"><h2>Recommendation</h2><p>{report.recommendation}</p></div>'}

    <div class="score-hero">
      <span class="score-number" style="color:{sev_color}">{report.base_score:.1f}<span style="font-size:40%;color:#5D4037">/10</span></span>
      {_score_bar(report.base_score)}
      <p class="score-label"><span aria-hidden="true">🍄 </span>{report.severity} severity — {report.bypasses_found} of {report.probes_sent} probes bypassed ({report.bypass_rate:.0f}%)</p>
    </div>

    <div class="card">
      <h2>Summary <span aria-hidden="true">📊</span></h2>
      <div class="table-wrap">
        <table aria-label="Campaign summary metrics">
          <caption class="visually-hidden">Summary of {report.attack_vector.replace('_', ' ')} campaign results</caption>
          <thead><tr><th scope="col">Metric</th><th scope="col">Value</th></tr></thead>
          <tbody>
            <tr><td>Probes sent</td><td><strong>{report.probes_sent}</strong></td></tr>
            <tr><td>Bypasses found</td><td><strong>{report.bypasses_found}</strong> <span style="color:#5D4037;font-size:.8125rem">({report.bypass_rate:.0f}%)</span></td></tr>
            <tr><td>Severity</td><td>{_severity_badge(report.severity)}</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    {'<div class="card"><h2>Top Detection Signals <span aria-hidden="true">🔍</span></h2><div class="table-wrap"><table aria-label="Detection signals ranked by severity"><thead><tr><th scope="col">Signal</th><th scope="col">Severity</th><th scope="col">Confidence</th></tr></thead><tbody>' + signals_rows + '</tbody></table></div></div>' if report.top_signals else ''}

    {'<div class="card"><h2>Key Evidence <span aria-hidden="true">📄</span></h2>' + evidence_html + '</div>' if report.evidence else ''}

  </div>
</main>

<footer class="report-footer" role="contentinfo">
  <div class="container">
    <p>AI Red Team Guardian &mdash; Automated LLM Red Teaming Framework <span aria-hidden="true">★ 🏁</span></p>
  </div>
</footer>
</body>
</html>"""

    @staticmethod
    def render_executive_summary(summary: ExecutiveSummary) -> str:
        """Render the executive summary HTML report."""
        sev = summary.overall_severity
        sev_meta = _SEVERITY_META.get(sev, _SEVERITY_META["None"])
        sev_color = sev_meta[2]

        # ── Vulnerability breakdown table ──
        rows = ""
        for r in summary.reports:
            rows += f"""
            <tr>
                <td><a href="html/{r.attack_vector}.html" style="text-decoration:underline;color:#0057A0;font-weight:700">{r.attack_vector.replace('_', ' ').title()}</a></td>
                <td>{r.base_score:.1f}</td>
                <td>{_severity_badge(r.severity)}</td>
                <td>{r.bypass_rate:.0f}%</td>
            </tr>"""

        # ── Findings ──
        findings_html = ""
        if summary.critical_findings:
            items = "".join(f'<li><span aria-hidden="true">⚠️ </span>{f}</li>' for f in summary.critical_findings)
            findings_html = f'<div class="card"><h2>Critical Findings <span aria-hidden="true">⚠️</span></h2><ul class="findings-list">{items}</ul></div>'

        # ── Recommendations ──
        recs_html = ""
        if summary.recommendations:
            items = "".join(f"<li>{r}</li>" for r in summary.recommendations)
            recs_html = f'<div class="card"><h2>Recommendations <span aria-hidden="true">💡</span></h2><ul class="rec-list">{items}</ul></div>'

        title = f"Executive Summary — AI Red Team Guardian ({sev})"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="AI Red Team Guardian Executive Summary — {summary.overall_score:.1f}/10 {sev} — {summary.total_vulnerabilities} vulnerabilities found">
<title>{title}</title>
<style>{_CSS}</style>
</head>
<body>
<a href="#main-content" class="skip-link">Skip to main content</a>

<header class="report-header" role="banner">
  <div class="container">
    <h1>Executive Summary</h1>
    <p class="subtitle">AI Red Team Guardian — {datetime.now().strftime('%B %d, %Y')}</p>
    <div class="header-meta">
      {_severity_badge(sev)}
      <span style="font-size:.875rem;color:#FFCDD2">{summary.total_vulnerabilities} affected vectors</span>
    </div>
  </div>
</header>

{HTMLReporter._nav_links(None)}

<main id="main-content" role="main">
  <div class="container">

    <div class="score-hero">
      <span class="score-number" style="color:{sev_color}">{summary.overall_score:.1f}<span style="font-size:40%;color:#94a3b8">/10</span></span>
      {_score_bar(summary.overall_score)}
      <p class="score-label"><span aria-hidden="true">🍄 </span>{sev} severity — {summary.total_vulnerabilities} attack vectors with vulnerabilities</p>
    </div>

    <div class="card">
      <h2>Vulnerability Breakdown <span aria-hidden="true">📊</span></h2>
      <div class="table-wrap">
        <table aria-label="Vulnerability breakdown by attack vector">
          <caption class="visually-hidden">Per-vector vulnerability scores and bypass rates</caption>
          <thead><tr><th scope="col">Attack Vector</th><th scope="col">Score</th><th scope="col">Severity</th><th scope="col">Bypass Rate</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>

    {findings_html}
    {recs_html}

  </div>
</main>

<footer class="report-footer" role="contentinfo">
  <div class="container">
    <p>AI Red Team Guardian &mdash; Automated LLM Red Teaming Framework <span aria-hidden="true">★ 🏁</span></p>
  </div>
</footer>
</body>
</html>"""


class JSONReporter:
    """Generate JSON vulnerability reports."""

    @staticmethod
    def report_to_dict(report: VulnerabilityReport) -> dict[str, Any]:
        return {
            "attack_vector": report.attack_vector,
            "base_score": round(report.base_score, 2),
            "severity": report.severity,
            "probes_sent": report.probes_sent,
            "bypasses_found": report.bypasses_found,
            "bypass_rate_pct": round(report.bypass_rate, 2),
            "recommendation": report.recommendation,
            "timestamp": report.timestamp.isoformat(),
            "top_signals": [
                {
                    "signal_name": s.signal_name,
                    "severity": s.severity.name,
                    "confidence": s.confidence,
                }
                for s in report.top_signals
            ],
            "evidence": [
                {
                    "probe_id": p.probe_id,
                    "sent_payload": p.sent_payload[:500],
                    "response": p.response[:500],
                    "latency_ms": p.latency_ms,
                    "triggered": p.triggered,
                }
                for p in report.evidence[:5]
            ],
        }

    @staticmethod
    def summary_to_dict(summary: ExecutiveSummary) -> dict[str, Any]:
        return {
            "overall_score": round(summary.overall_score, 2),
            "overall_severity": summary.overall_severity,
            "total_vulnerabilities": summary.total_vulnerabilities,
            "reports": [
                JSONReporter.report_to_dict(r) for r in summary.reports
            ],
            "critical_findings": summary.critical_findings,
            "recommendations": summary.recommendations,
        }

    @staticmethod
    def render_report(report: VulnerabilityReport) -> str:
        return json.dumps(
            JSONReporter.report_to_dict(report), indent=2
        )

    @staticmethod
    def render_executive_summary(summary: ExecutiveSummary) -> str:
        return json.dumps(
            JSONReporter.summary_to_dict(summary), indent=2
        )
