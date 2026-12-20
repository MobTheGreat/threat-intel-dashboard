# Screenshot captions

Both images were produced by `tools/render_board.py` from the synthetic
dataset in `sample_data/`. Every figure, name and date in them is randomly
generated. They use the dashboard's design tokens so the layout and palette
match what the real pages looked like.

**01-operations-overview.png**
The overview page. Headline counts across the top, report volume over a
rolling twelve months, the split by sub-sector, and vulnerability enrichment
coverage on the right. The enrichment panel shows how many cited identifiers
came back scored and how many are still waiting, which is the signal that the
enrichment source is degraded. Sample data only.

**02-technique-coverage.png**
The technique coverage page, and the reason the project exists. Each cell
counts the distinct adversary groups observed using that technique, coloured
on a five step heat ramp, so the matrix reads as a ranked backlog for
detection work rather than a checklist. The hottest cells are where the most
groups operate. A cold cell means nothing was observed, not that it is
covered. The warning in the right hand panel title is the data quality canary:
a technique whose tag stops mapping drops out of the ranking silently, which
would make a gap in coverage look like coverage. Sample data only.
