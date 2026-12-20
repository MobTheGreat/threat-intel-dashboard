# Measure catalogue

Every calculation in the model, what it means, and why it is written the
way it is. Names and comments have been generalised; the logic is the
logic that shipped.

**56 measures** across 9 groups.

## 1 Volume

### `Total Reports`

Count of intelligence reports in the current filter context. The base volume measure every card and chart builds on.

```dax
COUNTROWS(Reports)
```

## 2 Severity

### `High Severity Reports`

Reports at source threat level 4 ("Severe") - the feed's scale runs 0-4, so >=4 means exactly the top level; level-3 "Elevated" is deliberately excluded. Displayed as "SEVERE (TL-4)".

```dax
CALCULATE([Total Reports], Reports[ThreatLevel]>=4)
```

### `% High Severity`

```dax
DIVIDE([High Severity Reports],[Total Reports])
```

## 3 Coverage

### `Threat Groups Tracked`

Distinct named adversary groups appearing on reports in context.

```dax
DISTINCTCOUNT(Bridge_ThreatGroup[Threat Group])
```

## 4 IOC

### `Total IOCs`

Sum of indicator counts across reports in context (indicators ship with the report's IOC feed).

```dax
SUM(Reports[IOCCount])
```

### `Reports with IOC Feed`

Reports that ship a downloadable IOC feed (CSV/STIX).

```dax
CALCULATE([Total Reports], Reports[HasIOCFeed]=TRUE())
```

## 5 Freshness

### `Latest Release Date`

```dax
MAX(Reports[ReleaseDate])
```

### `Data Last Refreshed`

Shown on the DATA AS OF card, in the display's local time zone (the display board's audience clock).

```dax
MAX(LastRefresh[Refreshed On Central])
```

## 6 CVE Risk

### `Cited CVEs (Source)`

One row per CVE cited by a intelligence report in the window - CVE_Detail is keyed on source tags; NVD only enriches. The gap between this and [CVEs Scored] shows how many cited CVEs NVD could not score (including degraded batches after an NVD outage).

```dax
COUNTROWS(CVE_Detail)
```

### `CVEs Scored`

Cited CVEs that NVD returned a CVSS score for.

```dax
CALCULATE(COUNTROWS(CVE_Detail), NOT(ISBLANK(CVE_Detail[CvssScore])))
```

### `KEV CVEs`

Cited CVEs on the CISA Known Exploited Vulnerabilities list.

```dax
CALCULATE(COUNTROWS(CVE_Detail), CVE_Detail[IsKev] = TRUE())
```

### `Critical CVEs`

Cited CVEs with a CVSS base severity of Critical.

```dax
CALCULATE(COUNTROWS(CVE_Detail), CVE_Detail[CvssSeverity] = "CRITICAL")
```

### `High CVEs`

```dax
CALCULATE(COUNTROWS(CVE_Detail), CVE_Detail[CvssSeverity] = "HIGH")
```

### `Critical or High CVEs`

```dax
CALCULATE(COUNTROWS(CVE_Detail), CVE_Detail[SeverityRank] >= 4)
```

### `Avg CVSS`

```dax
AVERAGE(CVE_Detail[CvssScore])
```

### `Max CVSS`

```dax
MAX(CVE_Detail[CvssScore])
```

### `% Critical or High`

```dax
DIVIDE([Critical or High CVEs], [CVEs Scored])
```

### `% KEV of CVEs`

```dax
DIVIDE([KEV CVEs], [Cited CVEs (Source)])
```

### `Reports with KEV`

```dax
CALCULATE([Total Reports], CVE_Detail[IsKev] = TRUE())
```

### `Reports with Critical CVE`

```dax
CALCULATE([Total Reports], CVE_Detail[SeverityRank] = 5)
```

### `CVSS Scale Max`  _(hidden helper)_

```dax
10
```

### `Newest Cited CVE Published`

NVD publish date of the newest CVE cited by the source feed (an NVD field, despite living on the source-feed-keyed CVE_Detail table).

```dax
MAX(CVE_Detail[PublishedDate])
```

## 7 Timeframe

### `TF End Date`

Anchor for the timeframe window = the date of the last data refresh (Central), so the reporting window always ends "today" instead of trailing at the newest report's release date.

```dax
VAR t = CALCULATE ( MAX ( LastRefresh[Refreshed On Central] ), REMOVEFILTERS () ) RETURN DATE ( YEAR ( t ), MONTH ( t ), DAY ( t ) )
```

### `TF Start Date`

Start of the selected timeframe window, counted back from [TF End Date] (the refresh day). No selection shows all dates.

```dax
VAR e = [TF End Date] VAR sel = SELECTEDVALUE ( Timeframe[Timeframe] ) RETURN SWITCH ( sel, "7D", e - 7, "30D", e - 30, "6M", EDATE ( e, -6 ), "12M", EDATE ( e, -12 ), DATE ( 1900, 1, 1 ) )
```

### `Timeframe Label`

Dynamic text for a card showing the active timeframe and its date range.

```dax
VAR sel = SELECTEDVALUE ( Timeframe[Timeframe] ) VAR e = [TF End Date] VAR s = [TF Start Date] VAR w = SWITCH ( sel, "7D", "LAST 7 DAYS", "30D", "LAST 30 DAYS", "6M", "LAST 6 MONTHS", "12M", "LAST 12 MONTHS", "ALL DATES" ) RETURN IF ( ISBLANK ( sel ), "Showing: all dates (through " & FORMAT ( e, "MMM d, yyyy" ) & ")", "Showing: " & w & " (" & FORMAT ( s, "MMM d, yyyy" ) & " – " & FORMAT ( e, "MMM d, yyyy" ) & ")" )
```

## 8 ATT&CK ICS

### `ATT Group Breadth Base`  _(hidden helper)_

Distinct matrix cells (ICS techniques) an adversary group has been observed using, in the current scope/window. Framework-gated; tags are normalized to cells via TechMap so spelling variants count once. Written with CONTAINS over TechMap (the [ATT Unmapped Tags] idiom) - an earlier version using a SELECTCOLUMNS extension-column reference deployed but broke the whole model script at query time ("Failed to resolve name 'SYNTAXERROR'").

```dax
VAR techs = CALCULATETABLE ( VALUES ( Bridge_Technique[Technique] ), Bridge_Technique[Framework] = "ICS ATT&CK Technique" ) RETURN COUNTROWS ( DISTINCT ( SELECTCOLUMNS ( FILTER ( TechMap, CONTAINS ( techs, Bridge_Technique[Technique], TechMap[SourceTag] ) ), "CellK", TechMap[CellKey] ) ) )
```

### `ATT Group Breadth`

Bar length for the top-adversaries-by-breadth chart: distinct ICS techniques per group, top 6 only - blank outside the top 6 so exactly 6 bars fit the 190px panel without scrolling. Ties break on group name.

```dax
VAR g = SELECTEDVALUE ( Dim_ThreatGroup[Threat Group] ) VAR n = [ATT Group Breadth Base] VAR pool = FILTER ( ADDCOLUMNS ( ALLSELECTED ( Dim_ThreatGroup ), "@n", [ATT Group Breadth Base] ), [@n] > 0 ) VAR ahead = COUNTROWS ( FILTER ( pool, [@n] > n || ( [@n] = n && Dim_ThreatGroup[Threat Group] < g ) ) ) RETURN IF ( n > 0 && COALESCE ( ahead, 0 ) < 6, n )
```

### `ATT Breadth Title`

Title for the breadth chart; carries the unmapped-tag canary (all-time tag spellings) when nonzero, since the report list that used to surface it was removed.

```dax
VAR u = [ATT Unmapped Tags] VAR warn = IF ( u > 0, "   ·   " & UNICHAR ( 9888 ) & " " & FORMAT ( u, "0" ) & " UNMAPPED TAGS", "" ) RETURN "TOP ADVERSARIES — DISTINCT ICS TECHNIQUES USED" & warn
```

### `Groups in Cell`

Distinct adversary groups per matrix cell. Framework-gated so Enterprise-framework taggings of dual-framework techniques cannot inflate ICS cells - keeps this consistent with the exec page's [Exec Tech Bar] report counts.

```dax
IF ( HASONEVALUE ( ATTACK_ICS[CellKey] ), CALCULATE ( DISTINCTCOUNT ( Bridge_ThreatGroup[Threat Group] ), Bridge_Technique[Framework] = "ICS ATT&CK Technique" ) )
```

### `Cell Label`

```dax
VAR t = SELECTEDVALUE ( ATTACK_ICS[TechniqueName] ) VAR g = [Groups in Cell] RETURN IF ( ISBLANK ( t ), BLANK (), t & IF ( ISBLANK ( g ) || g = 0, "", " (" & FORMAT ( g, "0" ) & ")" ) )
```

### `Cell Color`

Heat ramp for the matrix, by adversary groups per technique. Buckets and colors MUST match the legend textbox on the ATT&CK page - change them together.

```dax
VAR t = SELECTEDVALUE ( ATTACK_ICS[TechniqueName] ) VAR g = [Groups in Cell] RETURN SWITCH ( TRUE (), ISBLANK ( t ), "#00000000", ISBLANK ( g ) || g = 0, "#14161B4D", g <= 2, "#2C4A75", g <= 5, "#6E5D14", g <= 8, "#8A3A12", "#B32430" )
```

### `Cell Font Color`

```dax
VAR t = SELECTEDVALUE ( ATTACK_ICS[TechniqueName] ) VAR g = [Groups in Cell] RETURN SWITCH ( TRUE (), ISBLANK ( t ), "#00000000", ISBLANK ( g ) || g = 0, "#626C7B", g <= 2, "#B7D4F5", g <= 5, "#F2D45A", g <= 8, "#FFC08A", "#FFE3E0" )
```

### `Exec Tech Bar`

Reports per ICS technique, top 6 only - blank outside the top 6 so the row drops (6 bars fit the 204px panel without scrolling; 8 forced a scrollbar). Ties break on technique name so exactly 6 bars render. Counts only reports whose tag row is ICS-framework: for techniques that exist in both Enterprise and ICS ATT&CK (Valid Accounts, Remote Services, ...) an unfiltered count would also pick up Enterprise-only taggings and inflate the bar.

```dax
VAR cur = SELECTEDVALUE ( Dim_Technique[Technique] ) VAR ics = SELECTEDVALUE ( Dim_Technique[IsICS] ) VAR n = CALCULATE ( [Total Reports], Bridge_Technique[Framework] = "ICS ATT&CK Technique" ) VAR pool = FILTER ( ADDCOLUMNS ( FILTER ( ALLSELECTED ( Dim_Technique ), Dim_Technique[IsICS] ), "@n", CALCULATE ( [Total Reports], Bridge_Technique[Framework] = "ICS ATT&CK Technique" ) ), [@n] > 0 ) VAR ahead = COUNTROWS ( FILTER ( pool, [@n] > n || ( [@n] = n && Dim_Technique[Technique] < cur ) ) ) RETURN IF ( ics = TRUE () && n > 0 && COALESCE ( ahead, 0 ) < 6, n )
```

### `Exec Tech Color`

Bar fill for the most-observed techniques chart. Pool is ICS-framework-gated to match [Exec Tech Bar].

```dax
VAR n = [Exec Tech Bar] VAR pool = FILTER ( ADDCOLUMNS ( FILTER ( ALLSELECTED ( Dim_Technique ), Dim_Technique[IsICS] ), "@n", CALCULATE ( [Total Reports], Bridge_Technique[Framework] = "ICS ATT&CK Technique" ) ), [@n] > 0 ) VAR mx = MAXX ( pool, [@n] ) VAR r = DIVIDE ( n, mx ) RETURN IF ( ISBLANK ( n ), BLANK (), SWITCH ( TRUE (), r >= 0.8, "#F0483E", r >= 0.6, "#FF8A3D", r >= 0.4, "#E8A317", "#3987E5" ) )
```

### `ATT MITRE Title`

Header for the MITRE brief card: ATT&CK id + technique + tactic.

```dax
IF ( HASONEVALUE ( ATTACK_ICS[CellKey] ), VAR n = SELECTEDVALUE ( ATTACK_ICS[TechniqueName] ) VAR mitreId = LOOKUPVALUE ( TechniqueInfo[MitreId], TechniqueInfo[TechniqueName], n ) RETURN COALESCE ( mitreId, UNICHAR ( 8212 ) ) & "   " & UNICHAR ( 9656 ) & "   " & UPPER ( n ) & "   ·   " & UPPER ( SELECTEDVALUE ( ATTACK_ICS[Tactic] ) ), "TECHNIQUE BRIEF — SELECT A CELL IN THE MATRIX" )
```

### `ATT Technique Brief`

Official MITRE ATT&CK for ICS description of the selected technique (from the static TechniqueInfo lookup, ATT&CK v18).

```dax
IF ( HASONEVALUE ( ATTACK_ICS[CellKey] ), VAR b = LOOKUPVALUE ( TechniqueInfo[Brief], TechniqueInfo[TechniqueName], SELECTEDVALUE ( ATTACK_ICS[TechniqueName] ) ) RETURN COALESCE ( b, "No MITRE description is available for this technique." ), "Click any technique cell in the matrix above to see MITRE's official description of that technique, and to filter the adversary chart to the groups observed using it." )
```

### `ATT Unmapped Tags`

QA canary: ICS technique tags present in the current data that reach no matrix cell - no direct CellKey match and no TechMap override row. When nonzero, those tags are silently absent from the heat map; add override rows to TechMap. Surfaced in [ATT Breadth Title] so tag-vocabulary drift is caught from the display board.

```dax
CALCULATE ( COUNTROWS ( FILTER ( CALCULATETABLE ( VALUES ( Bridge_Technique[Technique] ), Bridge_Technique[Framework] = "ICS ATT&CK Technique" ), NOT CONTAINS ( TechMap, TechMap[SourceTag], Bridge_Technique[Technique] ) ) ), REMOVEFILTERS () ) + 0
```

## 9 Executive

### `Exec Sector Reports`

Report count, forced to 0 instead of blank so the executive wall-board cards never render empty.

```dax
[Total Reports] + 0
```

### `Exec High Severity`

```dax
[High Severity Reports] + 0
```

### `Exec % High Severity`

```dax
DIVIDE([High Severity Reports], [Total Reports], 0)
```

### `Exec Adversary Groups`

```dax
[Threat Groups Tracked] + 0
```

### `Exec Critical CVEs`

```dax
[Critical CVEs] + 0
```

### `Exec KEV CVEs`

```dax
[KEV CVEs] + 0
```

### `Exec Cited CVEs`

Distinct CVEs cited by in-window reports, blank-safe for the KPI card. Pairs with EXPLOITED (KEV) as a cited-then-exploited funnel.

```dax
[Cited CVEs (Source)] + 0
```

### `Exec IOCs`

```dax
[Total IOCs] + 0
```

### `Exec Reports 12M`

Reports in a fixed rolling 12-month window anchored on [TF End Date] (the refresh day). Blank outside the window so the trend axis self-trims to 12 months no matter what the timeframe slicer says.

```dax
VAR e = [TF End Date] VAR s = EDATE ( e, -12 ) VAR mn = MIN ( 'Date'[Date] ) VAR mx = MAX ( 'Date'[Date] ) RETURN IF ( mx >= s && mn <= e, CALCULATE ( [Total Reports], KEEPFILTERS ( 'Date'[Date] >= s && 'Date'[Date] <= e ) ) + 0 )
```

### `Exec High Sev 12M`

High-severity companion to [Exec Reports 12M]. Returns 0 (not blank) for months that had reports but no severe ones, so the paired columns stay aligned.

```dax
VAR e = [TF End Date] VAR s = EDATE ( e, -12 ) VAR mn = MIN ( 'Date'[Date] ) VAR mx = MAX ( 'Date'[Date] ) RETURN IF ( mx >= s && mn <= e, CALCULATE ( [High Severity Reports], KEEPFILTERS ( 'Date'[Date] >= s && 'Date'[Date] <= e ) ) + 0 )
```

### `Exec Window Label`

Header strip text: the active window's start and end. The end is the refresh day ([TF End Date]), not the newest report's date. Only the date-side filters are removed - the page's sector-scope filter is kept, so the "ALL DATES" start is the oldest IN-SCOPE report, matching the data below it.

```dax
VAR e = [TF End Date] VAR s0 = [TF Start Date] VAR minRel = CALCULATE ( MIN ( Reports[ReleaseDate] ), REMOVEFILTERS ( 'Date' ), REMOVEFILTERS ( Timeframe ), KEEPFILTERS ( Reports[InInScope] = TRUE () ) ) VAR s = IF ( ISBLANK ( s0 ) || s0 < minRel, minRel, s0 ) RETURN UPPER ( FORMAT ( s, "MMM d, yyyy" ) ) & " " & UNICHAR ( 8594 ) & " " & UPPER ( FORMAT ( e, "MMM d, yyyy" ) )
```

### `CVE Coverage Color`

Value color for the two CVE KPI cards: amber when NVD enrichment is degraded (some cited CVEs unscored), so a failed NVD batch is visible exactly where CRITICAL/KEV silently shrink. Mirrors the DATA AS OF freshness-color pattern.

```dax
IF ( [CVEs Scored] < [Cited CVEs (Source)], "#F2D45A", "#E6E8EC" )
```

### `Threat Level Color`

Cell background for the threat-level column in the intelligence feed table.

```dax
SWITCH ( SELECTEDVALUE ( Reports[ThreatLevel] ), 4, "#3B1517", 3, "#3A2611", 2, "#2F2B13", 1, "#152634", "#1B1C20" )
```

### `Threat Level Font Color`

Cell font colour paired with [Threat Level Color].

```dax
SWITCH ( SELECTEDVALUE ( Reports[ThreatLevel] ), 4, "#FF6F63", 3, "#FFAA5E", 2, "#E9C64B", 1, "#74ACE8", "#A8ADB8" )
```

### `Sector Scope Color`

Bar colour for the sub-sector chart.

```dax
SWITCH ( SELECTEDVALUE ( Dim_Sector[Sector Group] ), "Electric Power", "#3987E5", "Oil & Gas", "#E8A317", "Renewables", "#2FBF71", "Nuclear", "#9085E9", "Hydropower", "#38B6C4", "#5A6070" )
```

### `Exec Reports (chart)`

Blank rather than 0 when a category has no in-scope reports, so charts drop empty categories and can be ranked by value. Cards keep [Exec Sector Reports] (+0).

```dax
VAR r = [Total Reports] RETURN IF ( r > 0, r )
```

### `Exec Feed IOCs`

IOC count for the intelligence feed. Blank when the row is not a real report, which collapses the Date x Title cross join the table would otherwise render.

```dax
IF ( NOT ISBLANK ( COUNTROWS ( Reports ) ), [Total IOCs] + 0 )
```

### `Exec Slice Share`

Distinct reports in an attribution slice. Slices overlap: a report naming several groups counts in each of them. Same body as [Exec Reports (chart)] - kept as a reference so the two can never drift.

```dax
[Exec Reports (chart)]
```

### `Data Freshness Color`

Colours the DATA AS OF card by age: white under 12h, amber to 26h, red beyond, red if LastRefresh did not load at all.

```dax
VAR t = MAX ( LastRefresh[Refreshed On] ) VAR h = IF ( ISBLANK ( t ), 9999, DATEDIFF ( t, NOW (), HOUR ) ) RETURN SWITCH ( TRUE (), h > 26, "#FF7A6E", h > 12, "#F2D45A", "#FFFFFF" )
```
