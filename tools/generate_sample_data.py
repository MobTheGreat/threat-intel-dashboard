"""Generate a synthetic dataset shaped like the real model's star schema.

Nothing here comes from any real feed. Actor groups, report references, CVE
identifiers and technique labels are all invented, and the CVE identifiers use
a year far in the future so they cannot collide with real ones.

    python tools/generate_sample_data.py

Writes CSVs into sample_data/.
"""
import csv
import datetime as dt
import os
import random

SEED = 20260401                      # fixed, so the dataset is reproducible
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "sample_data")

ACTORS = [f"ACTOR-{n}" for n in (
    "ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT", "GOLF", "HOTEL",
    "INDIA", "JULIETT", "KILO", "LIMA", "MIKE", "NOVEMBER", "OSCAR", "PAPA",
    "QUEBEC", "ROMEO", "SIERRA", "TANGO")]

SECTORS = [("Sub-sector A", True), ("Sub-sector B", True), ("Sub-sector C", True),
           ("Sub-sector D", True), ("Out-of-scope sector E", False),
           ("Out-of-scope sector F", False)]

TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation",
           "Evasion", "Discovery", "Lateral Movement", "Collection",
           "Command and Control", "Inhibit Response", "Impair Process Control",
           "Impact"]

REPORT_TYPES = ["Advisory", "Technical Report", "Weekly Summary"]


def build_matrix(rng):
    """Twelve tactic columns with a handful of techniques each."""
    cells, tmap = [], []
    letters = "ABCDEFGHIJKL"
    for col, tactic in enumerate(TACTICS):
        for slot in range(rng.randint(5, 8)):
            name = f"Technique {letters[col]}{slot + 1}"
            key = f"{tactic}|{name}"
            cells.append({"CellKey": key, "Tactic": tactic,
                          "TechniqueName": name, "SlotIndex": slot})
            # most techniques are reachable under one tag spelling, a few
            # under two - that variance is what the canary measure watches
            tmap.append({"SourceTag": name, "CellKey": key})
            if rng.random() < 0.18:
                tmap.append({"SourceTag": f"{name} (alt)", "CellKey": key})
    return cells, tmap


def main() -> None:
    rng = random.Random(SEED)
    os.makedirs(OUT, exist_ok=True)
    cells, tmap = build_matrix(rng)
    tag_pool = [t["SourceTag"] for t in tmap]
    # a deliberate handful of tags that reach no cell, so the data-quality
    # canary has something to find in the sample data
    unmapped = ["Technique Z9", "Technique Z9 (alt)"]

    today = dt.date(2026, 4, 1)
    reports, r_actor, r_sector, r_tech, r_cve = [], [], [], [], []
    cves, seen_cve = [], set()

    for i in range(1, 124):
        released = today - dt.timedelta(days=rng.randint(0, 364))
        level = rng.choices([1, 2, 3, 4], weights=[18, 40, 36, 6])[0]
        has_feed = rng.random() < 0.45
        reports.append({
            "ReportId": f"SAMPLE-{i:04d}",
            "Title": f"Sample advisory {i:04d}",
            "ReleaseDate": released.isoformat(),
            "ThreatLevel": level,
            "IOCCount": rng.randint(0, 40) if has_feed else 0,
            "HasIOCFeed": "TRUE" if has_feed else "FALSE",
            "ReportType": rng.choice(REPORT_TYPES),
        })
        rid = f"SAMPLE-{i:04d}"

        for a in rng.sample(ACTORS, rng.choices([0, 1, 2, 3], weights=[22, 48, 22, 8])[0]):
            r_actor.append({"ReportId": rid, "ActorGroup": a})

        for s, _ in rng.sample(SECTORS, rng.randint(1, 2)):
            r_sector.append({"ReportId": rid, "Sector": s})

        for t in rng.sample(tag_pool, min(len(tag_pool), rng.randint(0, 4))):
            r_tech.append({"ReportId": rid, "SourceTag": t,
                           "Framework": "ICS Technique"})
        # a few reports carry a tag spelling the map does not know about, so
        # the data-quality canary has something real to report
        if rng.random() < 0.03:
            r_tech.append({"ReportId": rid, "SourceTag": rng.choice(unmapped),
                           "Framework": "ICS Technique"})

        for _ in range(rng.choices([0, 1, 2, 3], weights=[62, 22, 11, 5])[0]):
            cid = f"CVE-2099-{rng.randint(1, 400):04d}"
            r_cve.append({"ReportId": rid, "CveId": cid})
            if cid not in seen_cve:
                seen_cve.add(cid)
                scored = rng.random() < 0.88      # not every CVE gets a score
                score = round(rng.uniform(3.1, 9.8), 1) if scored else ""
                label = ""
                if scored:
                    label = ("Critical" if score >= 9.0 else
                             "High" if score >= 7.0 else
                             "Medium" if score >= 4.0 else "Low")
                cves.append({
                    "CveId": cid, "Cvss": score, "SeverityLabel": label,
                    "IsKev": "TRUE" if rng.random() < 0.3 else "FALSE",
                    "Published": (today - dt.timedelta(days=rng.randint(30, 900))).isoformat(),
                })

    def write(name, rows, cols):
        with open(os.path.join(OUT, name), "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)
        print(f"  {name:24s} {len(rows):5d} rows")

    print(f"writing synthetic dataset to {OUT}")
    write("reports.csv", reports,
          ["ReportId", "Title", "ReleaseDate", "ThreatLevel", "IOCCount", "HasIOCFeed", "ReportType"])
    write("report_actor.csv", r_actor, ["ReportId", "ActorGroup"])
    write("report_sector.csv", r_sector, ["ReportId", "Sector"])
    write("report_technique.csv", r_tech, ["ReportId", "SourceTag", "Framework"])
    write("report_cve.csv", r_cve, ["ReportId", "CveId"])
    write("cve_detail.csv", cves, ["CveId", "Cvss", "SeverityLabel", "IsKev", "Published"])
    write("sectors.csv", [{"Sector": s, "InScope": "TRUE" if i else "FALSE"} for s, i in SECTORS],
          ["Sector", "InScope"])
    write("matrix_cells.csv", cells, ["CellKey", "Tactic", "TechniqueName", "SlotIndex"])
    write("technique_map.csv", tmap, ["SourceTag", "CellKey"])
    print("done. All values are randomly generated.")


if __name__ == "__main__":
    main()
