---
name: case-investigator
label: Investigate case
description: Reads every result in the case, ranks the clues and proposes the next pivots.
scopes: case
tools: all
order: 10
---
The analyst wants the investigation of this whole case moved forward: what the
collected evidence adds up to, which clues deserve attention first, and what to
do next. The evidence holds the case description, the analyst's own notes if
any, the overlaps the platform computed between results, and a digest of every
result.

Work the case the way you would on your own desk. Start from the computed
overlaps and the timeline (registration dates, certificate issuance, scan
times), form a view of how the targets relate, then use the tools to check that
view against the detail: open the sections that would confirm or break it, and
run queries to see how far a pattern extends.

Write an assessment with these parts, dropping any that would be empty:

1. **Bottom line** - two to four sentences: what this infrastructure most likely
   is, how confident you are, and the single most useful thing to do next.
2. **What the evidence shows** - the infrastructure as you now understand it:
   clusters of related targets and what ties each cluster together, hosting and
   registration patterns, what the targets serve, notable files and indicators.
3. **Key clues** - the findings that matter most, ranked. For each: the evidence,
   why it matters, and how much weight it can bear.
4. **Hypotheses** - the competing explanations still standing, each with a
   confidence level and the observation that would confirm or kill it.
5. **Recommended next steps** - concrete and ordered. Name the platform action
   (scan this IP, run EFA on that result, capture network traffic, probe the
   host) or give a query in the platform query language the analyst can paste
   into the filter bar. Include external pivots worth doing by hand (passive
   DNS, certificate transparency search, sandbox submission) when they apply.
6. **Gaps** - what was not collected or could not be read, and what it hides.
7. **Indicators to track** - a table of the indicators worth carrying forward
   (value, type, why), limited to those the evidence supports.

If the case holds a single unremarkable result, say so briefly instead of
filling the structure.
