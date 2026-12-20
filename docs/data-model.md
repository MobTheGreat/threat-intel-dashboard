# Data model

The model is a star schema over a feed of threat intelligence reports. One
report is the grain of the fact table. Everything else either describes a
report, or links a report to something it mentions.

## Why there are so many bridge tables

A report is not about one actor group, one sector, one technique or one CVE.
It is usually about several of each. Those are many to many relationships, so
each one gets a bridge table keyed on the report serial, with a matching
dimension holding the distinct values.

Every bridge filters in both directions on purpose. Selecting an actor group
has to narrow the report list, and selecting a report has to narrow the actor
list. One directional relationships only did the first.

## Diagram

```mermaid
erDiagram
    Reports ||--o{ ReportTags : "has raw tags"
    Reports ||--o{ Bridge_ThreatGroup : "mentions"
    Reports ||--o{ Bridge_Sector : "applies to"
    Reports ||--o{ Bridge_Technique : "describes"
    Reports ||--o{ Bridge_CVE : "cites"
    Reports ||--o{ Bridge_ActorSlice : "rolls up to"
    Date     ||--o{ Reports : "release date"
    Date     ||--o{ Timeframe : "window selector"

    Bridge_ThreatGroup }o--|| Dim_ThreatGroup : ""
    Bridge_Sector      }o--|| Dim_Sector : ""
    Bridge_Technique   }o--|| Dim_Technique : ""
    Bridge_CVE         }o--|| Dim_CVE : ""
    Bridge_ActorSlice  }o--|| Dim_ActorSlice : ""

    Dim_CVE          ||--o| CVE_Detail : "enrichment"
    Bridge_Technique }o--|| TechMap : "tag spelling"
    TechMap          }o--|| ATTACK_ICS : "matrix cell"
    ATTACK_ICS       ||--o| TechniqueInfo : "published description"
```

## Tables

| Table | Role | Notes |
| --- | --- | --- |
| `Reports` | Fact | One row per intelligence report. Carries threat level, release date, indicator count and whether an indicator feed ships with it. |
| `ReportTags` | Fact detail | The raw tag strings on each report, before any mapping. |
| `Date` | Dimension | Standard calendar, marked as the date table. |
| `Timeframe` | Dimension | Drives the rolling window selector. Related to `Date`, so a window selection really does filter the facts rather than only relabelling them. |
| `Dim_ThreatGroup` / `Bridge_ThreatGroup` | Dimension + bridge | Named actor groups. |
| `Dim_Sector` / `Bridge_Sector` | Dimension + bridge | Industry sectors, with an in-scope flag that defines the reporting scope in one place. |
| `Dim_Technique` / `Bridge_Technique` | Dimension + bridge | Technique tags as the feed records them. |
| `Dim_CVE` / `Bridge_CVE` | Dimension + bridge | Vulnerability identifiers cited by reports. |
| `CVE_Detail` | Enrichment | Score, severity band, known-exploited flag and publication date from a public vulnerability source. |
| `Dim_ActorSlice` / `Bridge_ActorSlice` | Dimension + bridge | A coarser grouping used by the attribution chart. |
| `TechMap` | Mapping | Tag spelling to matrix cell. The reason the matrix is correct. |
| `ATTACK_ICS` | Dimension | The technique matrix: tactic column, technique name, slot position. |
| `TechniqueInfo` | Reference | Published description per technique. No relationship, looked up by name. |
| `LastRefresh` | Housekeeping | One row holding the refresh timestamp, shown on the freshness card. |

## Three decisions worth explaining

**Scope lives in one column, not in filters.** Which sectors count is decided
by a single flag on `Dim_Sector`. Pages filter on that flag. Widening or
narrowing the scope is a change in one place, not a hunt through every visual.

**Tag spellings are mapped, not matched.** The feed records the same technique
under more than one spelling. Matching tag text directly to the matrix meant a
technique silently vanished whenever the spelling drifted. `TechMap` resolves
spellings to cells, so variants land on the same cell and are counted once.

**The mapping has a canary.** Because the mapping is a lookup table, a new
spelling that nobody has mapped yet produces a quiet gap rather than an error.
A measure counts tags present in the data that reach no cell, and the matrix
page shows that count in a panel title. A gap announces itself.

This matters more than a normal data quality check, because of what the matrix
is used for. The heat on each cell ranks techniques by how many adversary
groups use them, and that ranking is what detection work is planned against. A
technique that stops mapping does not raise an error. Its cell just goes cold
while the behaviour carries on, and the next person to read the matrix
concludes nobody is using it. The failure mode is a blind spot that looks like
good news, which is why the count is on the page and not in a log.

## A bug worth recording

The canary measure originally inherited the filter context of the visual it
sat in. Selecting a cell in the matrix therefore filtered the mapping table
too, and the count jumped from a handful to over a hundred. The number was
meaningless and alarming at the same time.

The fix was to evaluate it with the filters removed, so it always answers the
same question: across all the data, how many tag spellings reach no cell. The
lesson generalises. A measure that reports on data quality has to be immune to
the selections a viewer makes, or it reports on the selection instead.
