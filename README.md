# Threat Intelligence Dashboard

A semantic model and dashboard that turns a feed of threat intelligence
reports into a single operational picture: how much is coming in, how severe
it is, which actor groups are active, which techniques they use, and which
cited vulnerabilities are already known to be exploited.

## Disclaimer

This is a cleaned demonstration version of the project. Product and vendor
names have been generalized. All data, names, IP addresses, and threat
information shown here are randomly generated. Nothing in this repository
comes from a real organization, environment, or intelligence source.

## Summary

An operations team subscribed to a threat intelligence feed and also tracked
public vulnerability data. Both were useful and neither was visible. Reading
them meant opening reports one at a time, and nobody could answer simple
questions quickly: is this month worse than last month, which groups are most
active against us, are any of the vulnerabilities being cited already under
active exploitation.

This project models that data properly and calculates the answers once, so
every view agrees. A report feed becomes a star schema. Vulnerability
enrichment joins on the identifiers the reports cite. Technique tags are
mapped onto a published technique matrix so coverage can be seen at a glance.
Fifty six calculations sit on top, and two pages present them: an overview for
people walking past a wall screen, and a technique matrix for analysts.

The repository contains the calculation layer, the model design, a synthetic
dataset, and tooling that computes and renders the result so you can see it
without a BI tool.

## Why the coverage view matters

This is the part that makes the dashboard worth building, so it is worth
stating plainly.

The technique framework lists hundreds of behaviours. No team can write and
maintain a detection for every one of them, and no team should try. Without
some way to rank them, coverage work gets driven by whatever report somebody
read most recently.

Colouring each cell by **how many distinct adversary groups have been observed
using that technique**, inside the sector and the time window that apply to
you, changes the question. It stops being "what could an attacker do" and
becomes "what are attackers actually doing to organisations like this one".
That ranking is a detection backlog. Start at the hottest cells.

**Why distinct groups and not report volume.** Ten reports about one group
describe one group's tradecraft. One report each about ten groups says the
technique is in general use and you are likely to meet it whoever turns up.
Breadth of adoption predicts exposure better than how much has been written.

**A cold cell is not a covered cell.** It means nothing was observed in this
window and this scope. Unknown and safe are different things, and the two get
confused constantly when a matrix is read as a scorecard.

**The gap is the deliverable.** Put the techniques you can already detect next
to the techniques adversaries are actually using, and the difference is the
work. The heat map is the input to that comparison, not the end of it.

**It also supports a second question.** If one particular group matters to
you, the breadth chart shows how wide its technique spread is. That is the
difference between writing one rule and building a set of detections shaped
like the way that group operates.

**And this is why the data quality canary is on the page.** If a technique tag
stops mapping to a cell, that technique quietly drops out of the ranking. The
cell goes cold while the behaviour carries on. A gap analysis built on it
would be wrong in the worst possible direction: it would show as covered
something nobody is watching. That is too important to leave in a log file, so
the count sits in the panel title where the people using the matrix will see
it.

## Status

Working. The model and the two pages were built, deployed and used. This
public copy carries the calculation layer and the design, with a synthetic
dataset in place of the real feed.

## The initial ask

> I am paying for threat intelligence and I cannot see it. Give me one screen
> that tells me what is happening, what is severe, who is doing it, and
> whether anything they cite is already being exploited.

## Tools used

- DAX, for the calculation layer
- TMDL, the text format the model is defined in
- Python 3, for the sample data generator, the metric engine and the renderer
- Mermaid, for the model diagram in these docs
- A REST deployment path, for pushing model and report definitions

## Process flow

```mermaid
flowchart LR
    A[Report feed] --> B[Fact table, one row per report]
    C[Public vulnerability data] --> D[CVE enrichment]
    B --> E[Bridge tables]
    E --> F[Dimensions]
    D --> F
    B --> G[Tag to cell mapping]
    G --> H[Technique matrix]
    F --> I[Measure layer]
    H --> I
    I --> J[Overview page]
    I --> K[Technique coverage page]
    I --> L[Data quality canary]
    L -->|unmapped tags| K
```

## Steps taken, and why

1. **Modelled the feed as a star schema.** One row per report, with bridge
   tables for everything a report can mention more than one of. A flat table
   would have duplicated reports once per actor group and broken every count.

2. **Made every bridge filter both ways.** Picking an actor group has to
   narrow the reports, and picking a report has to narrow the actor list. One
   directional relationships only did the first, which made the pages feel
   broken.

3. **Put the reporting scope in one column.** Which sectors are in scope is a
   flag on the sector dimension, not a filter repeated on every visual.
   Changing scope is one edit.

4. **Mapped technique tags to matrix cells instead of matching text.** The
   feed records the same technique under several spellings. Matching the text
   directly meant a technique silently disappeared from the matrix whenever a
   spelling drifted.

5. **Added a data quality canary.** Because the mapping is a lookup, an
   unmapped spelling is a silent gap rather than an error. A measure counts
   tags that reach no cell, and the matrix page prints that count in a panel
   title, so a gap announces itself on the screen.

6. **Joined public vulnerability enrichment on the cited identifiers.** This
   is what turns "this report cites three vulnerabilities" into "one of them
   is already known to be exploited".

7. **Coloured the vulnerability cards from a coverage measure.** When the
   enrichment source returns fewer scores than there are cited identifiers,
   the cards turn amber. Degraded enrichment shows up as a colour rather than
   as a quietly wrong number.

8. **Automated deployment.** Model and report definitions are pushed through
   an API rather than clicked through a UI, so a change is reviewable and
   repeatable.

## Problems found, and how they were fixed

| Problem | Cause | Fix |
| --- | --- | --- |
| The data quality canary reported a different number depending on what you clicked | The measure inherited the visual's filter context, so selecting a cell filtered the mapping table too | Evaluate it with filters removed, so it always answers the same question |
| Removing filters from a measure stripped more scope than intended | Removing filters from an entire table also clears the tables it expands to, including the fact table | Remove filters from the specific column, not the table |
| One new measure broke every query in the model | An expression form that imported without complaint but failed at evaluation time, taking the whole calculation script with it | Rewrote the measure a different way; the lesson is that a model can import cleanly and still be broken |
| Deployments failed at random times of day | They collided with the scheduled data refresh | Wait for the model to go idle, then retry on the specific refresh conflict |
| Two pages showed different numbers for the same thing | One counted actor groups per cell, the other counted reports per technique. Both were right and the units were never stated | Labelled the units, and reconciled them in the panel titles |
| A severity figure was being read as a total | The feed's scale runs from zero to four, and the label did not say which levels were included | Named the level in the card label |

## Screenshots

See `screenshots/captions.md` for per image notes. Both images are renders of
the synthetic dataset produced by `tools/render_board.py`, using the
dashboard's own design tokens.

![Overview](screenshots/01-operations-overview.png)

![Technique coverage](screenshots/02-technique-coverage.png)

This is a cleaned demonstration version of the project. Product and vendor
names have been generalized. All data, names, IP addresses, and threat
information shown here are randomly generated. Nothing in this repository
comes from a real organization, environment, or intelligence source.

## How to run it with the sample data

You need Python 3.10 or newer. No BI tool and no credentials are required.

Generate the synthetic dataset:

```bash
python tools/generate_sample_data.py
```

Compute the metrics and print a summary:

```bash
python tools/metrics.py
```

Render both pages to `build/`:

```bash
python tools/render_board.py
```

To save the rendered pages as images as well, install Playwright
(`pip install playwright` then `playwright install chromium`) and run:

```bash
python tools/render_board.py --screenshot
```

The dataset is generated from a fixed seed, so the same numbers come out every
time, and the figures printed by `tools/metrics.py` are the figures drawn on
the pages.

## What is in here

| Path | What it is |
| --- | --- |
| `model/measures.tmdl` | The calculation layer, all 56 measures, with the comments that explain them |
| `docs/measure-catalogue.md` | The same measures as readable documentation, grouped by subject |
| `docs/data-model.md` | Table roles, the relationship diagram, and the design decisions |
| `tools/generate_sample_data.py` | Builds the synthetic dataset |
| `tools/metrics.py` | Computes the metrics in plain Python, mirroring the measures |
| `tools/render_board.py` | Renders both pages from the computed metrics |
| `sample_data/` | The generated dataset |
| `screenshots/` | Rendered output |

## Limits, and what could come next

- **The data source queries are not included.** The real model pulls from a
  licensed feed over an authenticated API. Those queries are left out
  deliberately. The repository ships a synthetic dataset instead.
- **The report layout is not included as a report definition.** What is here
  is the calculation layer, the model design, and a renderer that draws the
  same pages. Rebuilding the layout in a BI tool from the measure catalogue
  would be straightforward.
- **`tools/metrics.py` mirrors the measures, it does not execute them.** It
  exists so the logic is runnable and checkable outside a BI tool. If the two
  ever disagreed, the measures are the ones that shipped.
- **Row level security is not modelled.** Everyone who could open the
  dashboard was entitled to all of it. A wider audience would need per sector
  or per business unit restrictions.
- **The technique matrix is point in time.** It shows current coverage, not
  how coverage has moved. Keeping a monthly snapshot would let it show drift.

## License

Released under the MIT License. See `LICENSE`.
