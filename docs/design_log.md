# Design log

Changes made after plan v1 (docs/plan_v1.md), each recorded before the notebook it affects is run.

## Amendment 1 (notebook 00): where the case material lives

Plan v1 section 2 names `data/evidence.csv`. In the standard repository layout `data/` is gitignored, so the evidence
base is committed under `case/` as four tables: `sources.csv` (13 public sources), `claims.csv` (19 dated claims, each
with its sources, its type and any recorded conflict), `stages.csv` (the seven CIRT stages and bank transfer fraud,
with MITRE ATT&CK techniques) and `controls.csv` (D1 to D8 with the stages each one acts on). `src/evidence.py` holds
the records and the checks; `tests/test_evidence.py` tests the checks.

Claim types: `official_advisory` (the advisory text itself), `official_advisory_via_press` (an advisory known only
through press reports), `official_statement_via_press` (a named official quoted by the press) and `press_report`.
Two conflicts are recorded both ways: the start of the Sonali suspension (15 December in bdnews24, after an alert on
16 December in The Daily Star and Asia News Network), and the Mutual Trust Bank official's statement that no customer
lost money against the BDBL transfers. Victims are not named, and CIRT's indicator file paths are not reprinted.

Module map. Flat `src/` layout, as in the other repositories: `config` (paths, evidence window), `evidence` (sources,
claims, stage map, controls, checks, timeline).

## Amendment 2 (notebook 00): a control for CIRT stage 7

In plan v1 section 6.2 no control acts on CIRT stage 7 (data access and web infrastructure manipulation, including
gambling content served through changed Nginx and Apache settings). D3 is widened from "website folder guard" to
"website folder and web server configuration guard": it alerts on changes to files in the website folder and to the
web server's configuration files. D3 now acts on stages 2 and 7. Bank transfer fraud (the BDBL transfers) is stage 8,
covered by D7. The evidence check fails if any stage has no control.
