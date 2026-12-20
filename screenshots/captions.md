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
The technique coverage page. Each cell counts the distinct actor groups
observed using that technique, coloured on a five step heat ramp. The warning
in the right hand panel title is the data quality canary reporting tag
spellings that reach no cell. Sample data only.
