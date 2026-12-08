"""Server-rendered SVG trend charts, one per sampling location, so the app needs no
JavaScript chart library. Each chart plots the counts over time against the location's alert
level and action limit. Excursions are drawn in the status colours and also carry a symbol
(a triangle for alert, a diamond for action), so they are never told apart by colour alone."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from html import escape

from .trends import Reading, classify

WIDTH, HEIGHT = 340, 150
PAD_L, PAD_R, PAD_T, PAD_B = 34, 66, 12, 24


def _nice_max(value: float) -> int:
    """The smallest round axis maximum at or above value whose quarters are whole numbers."""
    for m in (4, 8, 12, 16, 20, 24, 40, 60, 80, 100, 120, 160, 200, 240, 300, 400, 500, 600, 800, 1000):
        if m >= value:
            return m
    return int(-(-value // 400) * 400)


def location_chart(rows: list[Reading], start: date, end: date, alert: int, action: int, unit: str,
                   link=lambda r: f"/results/{r.result_id}") -> str:
    x0 = datetime.combine(start, time.min).timestamp()
    x1 = datetime.combine(end + timedelta(days=1), time.min).timestamp()
    peak = max([r.cfu for r in rows] + [action, 1])
    ymax = _nice_max(peak * 1.15)
    pw, ph = WIDTH - PAD_L - PAD_R, HEIGHT - PAD_T - PAD_B

    def sx(ts: float) -> float:
        return PAD_L + (ts - x0) / (x1 - x0) * pw

    def sy(v: float) -> float:
        return PAD_T + ph - v / ymax * ph

    out = [f'<svg viewBox="0 0 {WIDTH} {HEIGHT}" role="img" class="trend" '
           f'aria-label="Counts over time against alert level {alert} and action limit {action} {escape(unit)}">']
    # Gridlines and y ticks
    for i in range(5):
        v = ymax * i / 4
        y = sy(v)
        out.append(f'<line x1="{PAD_L}" x2="{PAD_L + pw}" y1="{y:.1f}" y2="{y:.1f}" class="grid"/>')
        out.append(f'<text x="{PAD_L - 6}" y="{y + 3.5:.1f}" class="tick" text-anchor="end">{v:g}</text>')
    # Month ticks
    m = date(start.year, start.month, 1)
    while m <= end:
        x = sx(datetime.combine(m, time.min).timestamp())
        if x >= PAD_L:
            out.append(f'<text x="{x + 2:.1f}" y="{HEIGHT - 6}" class="tick">{m:%b}</text>')
        m = date(m.year + (m.month == 12), m.month % 12 + 1, 1)
    # Limit lines, labelled at the right edge
    for value, cls, label in ((action, "action", "Action"), (alert, "alert", "Alert")):
        if action == alert and cls == "alert":
            continue
        y = sy(value)
        out.append(f'<line x1="{PAD_L}" x2="{PAD_L + pw}" y1="{y:.1f}" y2="{y:.1f}" class="limit {cls}"/>')
        dy = -3 if cls == "action" or action - alert > ymax * 0.12 else 9
        out.append(f'<text x="{PAD_L + pw + 4}" y="{y + dy + 3:.1f}" class="limit-label">{label} {value}</text>')
    # The series
    pts = sorted(rows, key=lambda r: r.sampled_at)
    if pts:
        path = " ".join(f"{'M' if i == 0 else 'L'}{sx(r.sampled_at.timestamp()):.1f},{sy(r.cfu):.1f}"
                        for i, r in enumerate(pts))
        out.append(f'<path d="{path}" class="series"/>')
    for r in pts:
        x, y = sx(r.sampled_at.timestamp()), sy(r.cfu)
        level = classify(r.cfu, r.alert_level, r.action_limit)
        tip = escape(f"{r.sampled_at:%d %b %Y}: {r.cfu} {unit}" + (f", {r.organism}" if r.organism else "")
                     + ("" if level == "ok" else f" ({level} excursion)"))
        out.append(f'<a href="{escape(link(r))}"><title>{tip}</title>')
        if level == "action":
            out.append(f'<path d="M{x:.1f},{y - 6:.1f} L{x + 6:.1f},{y:.1f} L{x:.1f},{y + 6:.1f} L{x - 6:.1f},{y:.1f} Z" class="pt action"/>')
        elif level == "alert":
            out.append(f'<path d="M{x:.1f},{y - 6:.1f} L{x + 5.5:.1f},{y + 4:.1f} L{x - 5.5:.1f},{y + 4:.1f} Z" class="pt alert"/>')
        else:
            out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.5" class="pt ok"/>')
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="9" class="hit"/></a>')
    out.append("</svg>")
    return "".join(out)
