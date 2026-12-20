"""Compute the dashboard's metrics from the synthetic dataset.

This mirrors, in plain Python, the calculations defined in
model/measures.tmdl. It exists so the logic can be read, run and checked
without a BI tool, and so the renderer has something real to draw.

    python tools/metrics.py            print a summary
"""
import collections
import csv
import datetime as dt
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "sample_data")
TOP_N = 6
HIGH_SEVERITY_LEVEL = 4          # the feed's scale runs 0-4; only the top counts
ICS_FRAMEWORK = "ICS Technique"  # framework gate, see note in compute_cells


def load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def truthy(v):
    return str(v).strip().upper() == "TRUE"


class Model:
    def __init__(self):
        self.reports = load("reports.csv")
        self.report_actor = load("report_actor.csv")
        self.report_sector = load("report_sector.csv")
        self.report_tech = load("report_technique.csv")
        self.report_cve = load("report_cve.csv")
        self.cve_detail = {r["CveId"]: r for r in load("cve_detail.csv")}
        self.sectors = load("sectors.csv")
        self.cells = load("matrix_cells.csv")
        self.tech_map = load("technique_map.csv")

        self.in_scope_sectors = {r["Sector"] for r in self.sectors if truthy(r["InScope"])}
        # A report is in scope when any sector it is tagged with is in scope.
        scoped = {r["ReportId"] for r in self.report_sector
                  if r["Sector"] in self.in_scope_sectors}
        self.scope = scoped
        self.by_id = {r["ReportId"]: r for r in self.reports}

    # ---- scoping -------------------------------------------------------
    def scoped_reports(self, months=None):
        rows = [r for r in self.reports if r["ReportId"] in self.scope]
        if months:
            newest = max(dt.date.fromisoformat(r["ReleaseDate"]) for r in self.reports)
            cutoff = newest - dt.timedelta(days=int(months * 30.44))
            rows = [r for r in rows
                    if dt.date.fromisoformat(r["ReleaseDate"]) >= cutoff]
        return rows

    # ---- headline numbers ---------------------------------------------
    def headline(self):
        rows = self.scoped_reports(12)
        ids = {r["ReportId"] for r in rows}
        total = len(rows)
        high = sum(1 for r in rows if int(r["ThreatLevel"]) >= HIGH_SEVERITY_LEVEL)
        actors = {a["ActorGroup"] for a in self.report_actor if a["ReportId"] in ids}
        cited = {c["CveId"] for c in self.report_cve if c["ReportId"] in ids}
        detail = [self.cve_detail[c] for c in cited if c in self.cve_detail]
        scored = [d for d in detail if d["Cvss"]]
        return {
            "total_reports": total,
            "high_severity": high,
            "pct_high": (high / total) if total else 0.0,
            "actor_groups": len(actors),
            "cited_cves": len(cited),
            "cves_scored": len(scored),
            "kev_cves": sum(1 for d in detail if truthy(d["IsKev"])),
            "critical_cves": sum(1 for d in scored if d["SeverityLabel"] == "Critical"),
            "ioc_total": sum(int(r["IOCCount"]) for r in rows),
            # amber when the enrichment source has not scored everything it was
            # asked about - the dashboard colours the CVE cards with this
            "cve_coverage_degraded": len(scored) < len(cited),
        }

    # ---- matrix --------------------------------------------------------
    def compute_cells(self):
        """Distinct actor groups per matrix cell.

        Two details carried over from the model. The tag to cell lookup is
        indirect, because one technique can arrive under several tag
        spellings and all of them must land on the same cell. The framework
        gate matters because a tag can belong to more than one framework,
        and counting the wrong one inflates the cell.
        """
        tag_to_cells = collections.defaultdict(set)
        for m in self.tech_map:
            tag_to_cells[m["SourceTag"]].add(m["CellKey"])

        actors_by_report = collections.defaultdict(set)
        for a in self.report_actor:
            actors_by_report[a["ReportId"]].add(a["ActorGroup"])

        cell_actors = collections.defaultdict(set)
        ids = {r["ReportId"] for r in self.scoped_reports(12)}
        for t in self.report_tech:
            if t["Framework"] != ICS_FRAMEWORK or t["ReportId"] not in ids:
                continue
            for key in tag_to_cells.get(t["SourceTag"], ()):
                cell_actors[key] |= actors_by_report.get(t["ReportId"], set())
        return {k: len(v) for k, v in cell_actors.items()}

    def actor_breadth(self):
        """Distinct matrix cells each actor group has been observed using."""
        tag_to_cells = collections.defaultdict(set)
        for m in self.tech_map:
            tag_to_cells[m["SourceTag"]].add(m["CellKey"])
        actors_by_report = collections.defaultdict(set)
        for a in self.report_actor:
            actors_by_report[a["ReportId"]].add(a["ActorGroup"])

        breadth = collections.defaultdict(set)
        ids = {r["ReportId"] for r in self.scoped_reports(12)}
        for t in self.report_tech:
            if t["Framework"] != ICS_FRAMEWORK or t["ReportId"] not in ids:
                continue
            for actor in actors_by_report.get(t["ReportId"], ()):
                breadth[actor] |= tag_to_cells.get(t["SourceTag"], set())
        ranked = sorted(((a, len(c)) for a, c in breadth.items() if c),
                        key=lambda x: (-x[1], x[0]))
        return ranked[:TOP_N]

    def unmapped_tags(self):
        """Data quality canary: tags present in the data that reach no cell.

        Deliberately ignores the page filters. A tag that stops mapping is a
        silent gap in the matrix, and it must be visible no matter what the
        viewer has selected. Getting this wrong is a real bug that shipped:
        when the measure inherited the filter context, selecting a cell made
        the count jump from a handful to over a hundred.
        """
        known = {m["SourceTag"] for m in self.tech_map}
        seen = {t["SourceTag"] for t in self.report_tech
                if t["Framework"] == ICS_FRAMEWORK}
        return sorted(seen - known)

    def sector_split(self):
        ids = {r["ReportId"] for r in self.scoped_reports(12)}
        c = collections.Counter(s["Sector"] for s in self.report_sector
                                if s["ReportId"] in ids
                                and s["Sector"] in self.in_scope_sectors)
        return c.most_common()

    def monthly_volume(self):
        rows = self.scoped_reports(12)
        buckets = collections.OrderedDict()
        newest = max(dt.date.fromisoformat(r["ReleaseDate"]) for r in self.reports)
        for back in range(11, -1, -1):
            y, m = divmod((newest.year * 12 + newest.month - 1) - back, 12)
            buckets[(y, m + 1)] = [0, 0]
        for r in rows:
            d = dt.date.fromisoformat(r["ReleaseDate"])
            key = (d.year, d.month)
            if key in buckets:
                buckets[key][0] += 1
                if int(r["ThreatLevel"]) >= HIGH_SEVERITY_LEVEL:
                    buckets[key][1] += 1
        return list(buckets.values())

    def top_techniques(self):
        ids = {r["ReportId"] for r in self.scoped_reports(12)}
        tag_to_cells = collections.defaultdict(set)
        for m in self.tech_map:
            tag_to_cells[m["SourceTag"]].add(m["CellKey"])
        c = collections.Counter()
        for t in self.report_tech:
            if t["Framework"] != ICS_FRAMEWORK or t["ReportId"] not in ids:
                continue
            for key in tag_to_cells.get(t["SourceTag"], ()):
                c[key] += 1
        return c.most_common(TOP_N)

    def recent(self, n=5):
        rows = sorted(self.scoped_reports(12),
                      key=lambda r: r["ReleaseDate"], reverse=True)[:n]
        out = []
        for r in rows:
            iocs = sum(1 for c in self.report_cve if c["ReportId"] == r["ReportId"])
            out.append({"date": r["ReleaseDate"], "level": int(r["ThreatLevel"]),
                        "ref": r["ReportId"], "type": r["ReportType"], "iocs": iocs})
        return out


def main() -> None:
    m = Model()
    h = m.headline()
    print("Headline (in-scope sectors, rolling 12 months)")
    print(f"  reports                 {h['total_reports']}")
    print(f"  high severity           {h['high_severity']}  ({h['pct_high']:.1%})")
    print(f"  actor groups            {h['actor_groups']}")
    print(f"  cited CVEs              {h['cited_cves']}")
    print(f"  of those, scored        {h['cves_scored']}")
    print(f"  known exploited         {h['kev_cves']}")
    print(f"  critical                {h['critical_cves']}")
    print(f"  CVE coverage degraded   {h['cve_coverage_degraded']}")
    print()
    cells = m.compute_cells()
    print(f"Matrix: {len(cells)} of {len(m.cells)} cells have at least one group")
    print(f"Top actor groups by technique breadth:")
    for a, n in m.actor_breadth():
        print(f"  {a:16s} {n}")
    print()
    u = m.unmapped_tags()
    print(f"Data quality canary: {len(u)} unmapped tag spelling(s) {u if u else ''}")
    print()
    print("Reports by sub-sector:")
    for s, n in m.sector_split():
        print(f"  {s:24s} {n}")


if __name__ == "__main__":
    main()
