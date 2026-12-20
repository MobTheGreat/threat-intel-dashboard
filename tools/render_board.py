"""Render the two dashboard pages from the computed sample metrics.

The BI report itself is defined by the measures in model/ and a report
layout. This renderer exists so the result can be seen, and the numbers
checked, without a BI tool: it reads the synthetic dataset, runs the same
calculations through metrics.py, and writes two self-contained HTML pages
using the dashboard's design tokens.

    python tools/render_board.py                write build/page1.html, page2.html
    python tools/render_board.py --screenshot   also save PNGs to screenshots/

Everything rendered is randomly generated sample data.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from metrics import Model  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")

CSS = """
:root{--ground:#0D0D0D;--panel:#16171A;--line:#24262C;--ink:#E6E8EC;--dim:#8A90A0;
--faint:#6B7080;--accent:#3987E5;--warn:#E8A317;--bad:#F0483E;--good:#3FB950;--caps:#FF6B60;
--h0:rgba(20,22,27,.30);--h1:#2C4A75;--h2:#6E5D14;--h3:#8A3A12;--h4:#B32430;}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{background-color:var(--ground);
background-image:
 radial-gradient(1100px 700px at 78% 18%,rgba(57,135,229,.16),transparent 60%),
 radial-gradient(900px 600px at 18% 82%,rgba(44,74,117,.20),transparent 62%),
 linear-gradient(118deg,transparent 0 38%,rgba(120,150,190,.05) 38% 41%,transparent 41%),
 linear-gradient(118deg,transparent 0 56%,rgba(120,150,190,.04) 56% 61%,transparent 61%),
 linear-gradient(180deg,#11141A 0%,#0D0D0D 55%,#090A0C 100%);
background-size:cover;color:var(--ink);
font-family:"Segoe UI",system-ui,-apple-system,sans-serif;
padding:16px 20px 12px;display:flex;flex-direction:column;gap:11px;overflow:hidden}
.panel{background:rgba(22,23,26,.65);border:1px solid var(--line);border-radius:14px}
header{display:flex;align-items:center;gap:20px}
.eyebrow{font-size:11.5px;letter-spacing:2.2px;color:var(--caps);font-weight:700}
h1{font-size:32px;font-weight:600;letter-spacing:-.5px;line-height:1.15;color:#fff}
.stat{padding:9px 18px;min-width:150px}
.stat .v{font-size:15px;font-weight:600}
.stat .l{font-size:9.5px;letter-spacing:1.4px;color:var(--dim);margin-top:3px}
.chip{margin-left:auto;font-size:11px;letter-spacing:1.6px;font-weight:700;
color:#0D0D0D;background:var(--warn);padding:5px 12px;border-radius:4px}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:11px}
.kpi{padding:14px 18px}
.kpi .v{font-size:40px;font-weight:600;line-height:1.05;letter-spacing:-1px}
.kpi .l{font-size:10px;letter-spacing:1.5px;color:var(--dim);margin-top:5px}
.card{padding:13px 15px;display:flex;flex-direction:column;min-height:0}
.card h2{font-size:12px;letter-spacing:1.2px;font-weight:600;margin-bottom:9px}
svg{width:100%;flex:1;min-height:0}
table{width:100%;border-collapse:collapse;font-size:11.5px}
th{text-align:left;color:var(--dim);font-weight:500;font-size:9.5px;letter-spacing:1.1px;
padding:5px 6px;border-bottom:1px solid var(--line)}
td{padding:5.5px 6px;border-bottom:1px solid rgba(36,38,44,.6);color:#C9CDD6}
footer{font-size:9.5px;color:var(--faint);line-height:1.5}
.legend{display:flex;gap:13px;align-items:center;font-size:9.5px;color:var(--dim);letter-spacing:1px}
.sw{display:inline-block;width:11px;height:11px;border-radius:2px;margin-right:5px;vertical-align:-1px}
.mid{display:grid;grid-template-columns:1.45fr 1fr 1fr;gap:11px;flex:1;min-height:0}
.low{display:grid;grid-template-columns:1fr 1fr;gap:11px;height:208px}
.barrow{display:flex;align-items:center;gap:9px;margin-bottom:7px;font-size:11px}
.barrow .n{width:190px;color:#C9CDD6;text-align:right;white-space:nowrap;
overflow:hidden;text-overflow:ellipsis}
.barrow .t{height:14px;border-radius:2px}
.barrow .v{color:var(--dim);font-size:10px;width:24px}
.matrix{padding:9px;flex:1;min-height:0;overflow:hidden}
table.mx{width:100%;height:100%;border-collapse:separate;border-spacing:2px;table-layout:fixed}
table.mx tr:first-child{height:30px}
table.mx th{font-size:8.5px;color:#DCE6F5;background:#1B2436;padding:5px 3px;
border-radius:4px;font-weight:600;text-align:center;line-height:1.2;border:none;
vertical-align:middle}
table.mx td{font-size:7.5px;line-height:1.2;padding:3px 4px;border-radius:3px;
color:#C9CDD6;vertical-align:top;border:none}
.c0{background:var(--h0);color:#4E545E}.c1{background:var(--h1)}
.c2{background:var(--h2)}.c3{background:var(--h3)}.c4{background:var(--h4);color:#fff}
"""

FOOT = ("SOURCES: SYNTHETIC SAMPLE DATASET &middot; no live or licensed feed is used.<br>"
        "Every figure, name and date on this page is randomly generated. ")


def heat(n):
    return "c0" if n <= 0 else "c1" if n <= 2 else "c2" if n <= 5 else "c3" if n <= 8 else "c4"


def shell(title, body):
    return (f"<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<title>{title}</title><style>{CSS}</style></head><body>\n{body}\n"
            "</body></html>\n")


def page_one(m):
    h = m.headline()
    vol = m.monthly_volume()
    top = m.top_techniques()
    sectors = m.sector_split()
    recent = m.recent(5)
    cve_colour = "var(--warn)" if h["cve_coverage_degraded"] else "var(--ink)"

    peak = max([v[0] for v in vol] or [1]) or 1
    bars = []
    for i, (all_n, hi_n) in enumerate(vol):
        x = 46 + i * 42
        ht = int(110 * all_n / peak)
        hh = int(110 * hi_n / peak)
        bars.append(f'<rect x="{x}" y="{198-ht}" width="28" height="{ht}" fill="#3987E5"/>')
        if hh:
            bars.append(f'<rect x="{x}" y="{198-ht-hh}" width="28" height="{hh}" fill="#F0483E"/>')
        bars.append(f'<text x="{x+14}" y="214" fill="#8A90A0" font-size="9.5" '
                    f'text-anchor="middle">M{i+1}</text>')

    tmax = top[0][1] if top else 1
    techrows = "".join(
        f'<div class="barrow"><span class="n">{k.replace("|", ": ")}</span>'
        f'<span class="t" style="width:{int(70*v/tmax)}%;background:'
        f'{"#B32430" if v >= tmax*.8 else "#8A3A12"}"></span>'
        f'<span class="v">{v}</span></div>' for k, v in top)

    smax = sum(n for _, n in sectors) or 1
    off, rings, labels = 0, [], []
    palette = ["#3987E5", "#3FB950", "#E8A317", "#8A3A12", "#2C4A75"]
    for i, (name, n) in enumerate(sectors):
        dash = int(402 * n / smax)
        rings.append(f'<circle r="64" stroke="{palette[i % len(palette)]}" '
                     f'stroke-dasharray="{dash} 402" stroke-dashoffset="-{off}"/>')
        off += dash
    for i, (name, n) in enumerate(sectors[:4]):
        px, py = (4, 22) if i == 0 else (216, 22) if i == 1 else (4, 186) if i == 2 else (216, 186)
        anc = "end" if px > 100 else "start"
        labels.append(f'<text x="{px}" y="{py}" text-anchor="{anc}" fill="#C9CDD6" '
                      f'font-size="9.5">{name}</text>'
                      f'<text x="{px}" y="{py+12}" text-anchor="{anc}" fill="#8A90A0" '
                      f'font-size="9.5">{n}</text>')

    sev = {4: ("4 - High", "#F0483E"), 3: ("3 - Elevated", "#E8A317"),
           2: ("2 - Moderate", "#3987E5"), 1: ("1 - Low", "#3FB950")}
    rows = "".join(
        f'<tr><td>{r["date"]}</td>'
        f'<td style="color:{sev.get(r["level"],("?","#888"))[1]};font-weight:600">'
        f'{sev.get(r["level"],("?","#888"))[0]}</td>'
        f'<td>{r["ref"]}</td><td>{r["type"]}</td><td>{r["iocs"]}</td></tr>'
        for r in recent)

    body = f"""
<header>
  <div><div class="eyebrow">SAMPLE SECTOR &nbsp;&middot;&nbsp; OPERATIONAL TECHNOLOGY</div>
  <h1>Operations Overview</h1></div>
  <div class="panel stat"><div class="v">ROLLING 12 MONTHS</div><div class="l">REPORTING WINDOW</div></div>
  <div class="panel stat"><div class="v">SAMPLE RUN</div><div class="l">DATA AS OF</div></div>
  <div class="chip">SAMPLE DATA ONLY</div>
</header>
<div class="kpis">
  <div class="panel kpi"><div class="v" style="color:var(--accent)">{h['total_reports']}</div><div class="l">REPORTS</div></div>
  <div class="panel kpi"><div class="v" style="color:var(--bad)">{h['high_severity']}</div><div class="l">HIGH SEVERITY</div></div>
  <div class="panel kpi"><div class="v">{h['pct_high']*100:.1f}%</div><div class="l">% HIGH</div></div>
  <div class="panel kpi"><div class="v">{h['actor_groups']}</div><div class="l">ACTOR GROUPS</div></div>
  <div class="panel kpi"><div class="v" style="color:{cve_colour}">{h['cited_cves']}</div><div class="l">CITED CVEs</div></div>
  <div class="panel kpi"><div class="v" style="color:{cve_colour}">{h['kev_cves']}</div><div class="l">KNOWN EXPLOITED</div></div>
</div>
<div class="mid">
  <div class="panel card"><h2>REPORT VOLUME &mdash; ROLLING 12 MONTHS</h2>
    <svg viewBox="0 0 560 230" preserveAspectRatio="none">
      <g stroke="#24262C" opacity=".8"><line x1="36" y1="88" x2="552" y2="88"/>
      <line x1="36" y1="143" x2="552" y2="143"/><line x1="36" y1="198" x2="552" y2="198"/></g>
      {''.join(bars)}
      <g font-size="9.5"><circle cx="300" cy="10" r="4" fill="#3987E5"/>
      <text x="310" y="13" fill="#8A90A0">All reports</text>
      <circle cx="396" cy="10" r="4" fill="#F0483E"/>
      <text x="406" y="13" fill="#8A90A0">High severity</text></g>
    </svg></div>
  <div class="panel card"><h2>REPORTS BY SUB-SECTOR</h2>
    <svg viewBox="0 0 220 210"><g transform="translate(110,104)" fill="none" stroke-width="31">
    {''.join(rings)}</g>
    <text x="110" y="100" text-anchor="middle" fill="#E6E8EC" font-size="27" font-weight="600">{h['total_reports']}</text>
    <text x="110" y="118" text-anchor="middle" fill="#8A90A0" font-size="9">REPORTS</text>
    {''.join(labels)}</svg></div>
  <div class="panel card"><h2>CVE ENRICHMENT</h2>
    <svg viewBox="0 0 220 210">
      <text x="110" y="62" text-anchor="middle" fill="#E6E8EC" font-size="34" font-weight="600">{h['cves_scored']}</text>
      <text x="110" y="80" text-anchor="middle" fill="#8A90A0" font-size="9" letter-spacing="1.2">SCORED</text>
      <text x="110" y="124" text-anchor="middle" fill="{cve_colour}" font-size="34" font-weight="600">{h['cited_cves']-h['cves_scored']}</text>
      <text x="110" y="142" text-anchor="middle" fill="#8A90A0" font-size="9" letter-spacing="1.2">AWAITING A SCORE</text>
      <text x="110" y="182" text-anchor="middle" fill="#F0483E" font-size="20" font-weight="600">{h['critical_cves']}</text>
      <text x="110" y="196" text-anchor="middle" fill="#8A90A0" font-size="9" letter-spacing="1.2">CRITICAL</text>
    </svg></div>
</div>
<div class="low">
  <div class="panel card"><h2>MOST-OBSERVED TECHNIQUES &mdash; TOP {len(top)}</h2>{techrows}</div>
  <div class="panel card"><h2>MOST RECENT REPORTS</h2>
    <table><tr><th>RELEASED</th><th>SEVERITY</th><th>REFERENCE</th><th>TYPE</th><th>CVEs</th></tr>
    {rows}</table></div>
</div>
<footer>{FOOT}Page 1 of 2.</footer>
"""
    return shell("Operations Overview - Sample", body)


def page_two(m):
    counts = m.compute_cells()
    breadth = m.actor_breadth()
    unmapped = m.unmapped_tags()
    tactics, by_tactic = [], {}
    for c in m.cells:
        by_tactic.setdefault(c["Tactic"], []).append(c)
        if c["Tactic"] not in tactics:
            tactics.append(c["Tactic"])
    depth = max(len(v) for v in by_tactic.values())

    head = "".join(f"<th>{t}</th>" for t in tactics)
    body_rows = []
    for r in range(depth):
        tds = []
        for t in tactics:
            col = by_tactic[t]
            if r < len(col):
                cell = col[r]
                n = counts.get(cell["CellKey"], 0)
                lbl = cell["TechniqueName"] + (f" ({n})" if n else "")
                tds.append(f'<td class="{heat(n)}">{lbl}</td>')
            else:
                tds.append('<td class="c0"></td>')
        body_rows.append("<tr>" + "".join(tds) + "</tr>")

    bmax = breadth[0][1] if breadth else 1
    bars = "".join(
        f'<div class="barrow"><span class="n" style="width:118px">{a}</span>'
        f'<span class="t" style="width:{int(70*n/bmax)}%;background:#3987E5"></span>'
        f'<span class="v">{n}</span></div>' for a, n in breadth)

    warn = (f' &nbsp;&middot;&nbsp; <span style="color:var(--warn)">&#9888; '
            f'{len(unmapped)} UNMAPPED TAGS</span>') if unmapped else ""

    body = f"""
<header>
  <div><div class="eyebrow">TECHNIQUE FRAMEWORK &nbsp;&middot;&nbsp; SAMPLE SCOPE</div>
  <h1>Technique Coverage</h1></div>
  <div class="panel stat" style="min-width:236px">
    <div class="legend" style="margin-bottom:4px">
      <span><i class="sw" style="background:rgba(20,22,27,.5);border:1px solid #2A2D35"></i>0</span>
      <span><i class="sw" style="background:#2C4A75"></i>1&ndash;2</span>
      <span><i class="sw" style="background:#6E5D14"></i>3&ndash;5</span>
      <span><i class="sw" style="background:#8A3A12"></i>6&ndash;8</span>
      <span><i class="sw" style="background:#B32430"></i>9+</span>
    </div><div class="l">COVERAGE HEAT &mdash; ACTOR GROUPS</div></div>
  <div class="panel stat"><div class="v">SAMPLE RUN</div><div class="l">DATA AS OF</div></div>
  <div class="chip">SAMPLE DATA ONLY</div>
</header>
<div class="panel matrix"><table class="mx"><tr>{head}</tr>{''.join(body_rows)}</table></div>
<div class="low" style="height:186px">
  <div class="panel card"><h2>HOW TO READ THIS &mdash; PRIORITISING DETECTION WORK</h2>
    <div style="font-size:9.5px;letter-spacing:1.1px;color:var(--dim);margin-bottom:7px">WHY THE HEAT MATTERS</div>
    <p style="font-size:11.5px;color:#A8AEBC;line-height:1.55">Each cell counts the distinct
    adversary groups observed using that technique in this scope and window. The hottest cells
    are where the most groups operate, so they are where detection work pays off first. A cold
    cell means nothing was observed here, not that it is covered. The warning beside this panel
    counts tag spellings that reach no cell: those techniques drop out of the ranking silently,
    which makes a gap in coverage look like coverage.</p></div>
  <div class="panel card"><h2>TOP ACTOR GROUPS &mdash; DISTINCT TECHNIQUES USED{warn}</h2>{bars}</div>
</div>
<footer>{FOOT}Page 2 of 2.</footer>
"""
    return shell("Technique Coverage - Sample", body)


def main() -> None:
    m = Model()
    os.makedirs(BUILD, exist_ok=True)
    for name, html in (("page1.html", page_one(m)), ("page2.html", page_two(m))):
        path = os.path.join(BUILD, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(html)
        print(f"wrote {path}")

    if "--screenshot" in sys.argv:
        from playwright.sync_api import sync_playwright
        out = os.path.join(ROOT, "screenshots")
        os.makedirs(out, exist_ok=True)
        shots = [("page1.html", "01-operations-overview.png"),
                 ("page2.html", "02-technique-coverage.png")]
        with sync_playwright() as pw:
            b = pw.chromium.launch()
            pg = b.new_page(viewport={"width": 2560, "height": 1440},
                            device_scale_factor=1)
            for src, dst in shots:
                pg.goto("file:///" + os.path.join(BUILD, src).replace("\\", "/"))
                pg.wait_for_timeout(500)
                pg.screenshot(path=os.path.join(out, dst))
                print(f"wrote {os.path.join(out, dst)}")
            b.close()


if __name__ == "__main__":
    main()
