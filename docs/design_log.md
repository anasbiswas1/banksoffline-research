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

## Amendment 3 (notebook 01): plan v2 and notebook numbering

Plan v2 (docs/plan_v2.md, 23 December 2026) replaces plan v1. The spine is the incident reconstruction, the root causes
and a defence framework tied to Bangladesh Bank's Guideline on ICT Security v4.0; marked breadcrumbs (D8) is one
component tested in the lab. A CPU case-analysis notebook is inserted as notebook 01, so the lab notebooks move up by
one: 02 mock target and logging, 03 go/no-go gate, 04 main runs, 05 benign traffic, 06 analysis, 07 result figures.

## Amendment 4 (notebook 01): evidence window and new evidence

The evidence window now runs from 1 October 2026, to take in the October PHP precursors, to a cut-off of
23 December 2026. Eight sources (S14 to S21) and ten claims (C20 to C29) are added: the PHP2Shell disclosure and fixes,
the October website shutdowns at Bangladesh Bank and nine banks, the 29 November national alert, the first reported
hit (Islami Bank, 3 December), Bangladesh Bank's disclosure of 14 institutions attacked, the December PHP security
release, the staged restoration of services, the rising reported counts of affected banks, and Bangladesh Bank's
instruction not to resume before clearance. New source kind `industry`; new claim type `industry_advisory`. A third
conflict is recorded both ways: Sonali Bank reported hit on 15 December (C25) against its managing director saying
Sonali itself was not attacked (C19, now citing S11 and S21).

## Amendment 5 (notebook 01): regulatory map corrected and made element-level

Plan v2 section 7.4 cited sub-clauses that do not appear in the guideline's table of contents (5.4.1.4, 5.4.3) and gave
section 5.9 a shortened title. The map now uses only section numbers and titles from the table of contents: 5.4 Server
Security Management, 5.9 Database Security Management, and 11.4 Internet and App Banking in place of chapter 11 as a
whole. Each control is split into elements; each element is marked `required`, `optional` (the guideline asks for it
only "where possible") or `not_found` (absent from the sections listed in `checked`), with a paraphrase of what the
section asks for and the page where it starts. A `not_found` element is a finding about the sections checked, to be
confirmed against the full text before the manuscript states it as a gap in the guideline. A short enforcement table
links reported facts (claims C04, C06, C12) to the section each would breach. Module `src/regulation.py`.

## Amendment 6 (notebook 01): ranking rule

Plan v2 section 7.5 described a score of stages covered per unit of cost with the earliest stage as tie-break. The rule
is fixed before any lab data as chain prevention per unit of cost: a control that stops stage s prevents every later
stage of the same chain, so prevented(D) is the longest remaining chain from any stage D acts on, and the score is
prevented(D) divided by the cost weight (low 1, medium 2). Ties go to the control acting on more stages, then to the
control id. Only D1 to D7 are ranked; D8 is the method under test and enters the order only from lab measurements.
Module `src/ranking.py`.

Module map now: `config`, `evidence`, `regulation`, `ranking`, `figures`.

## Amendment 7 (notebook 01b): both rulebooks read in full

Notebook 01 checked each element only against the sections listed beside it, and three of its seven not-found elements
are in fact required elsewhere in the 2023 guideline: alerts on changes to files and configuration (6.3.8, 6.3.11), a
web application firewall for internet and app banking (11.4.15), and multi-factor authentication for critical systems
(6.7.5). The map is rebuilt from a reading of the whole guideline and of Bangladesh Bank's Cybersecurity Framework
v1.0 (2026), which banks must implement fully by 31 December 2026.

Section keys now carry the document (ICT or CSF). Every element lists the sections that require it, or the nearest
related sections when nothing does, with the exact items cited. Statuses: required, recommended, partly (related rules
cover part of it, or cover it only for other systems), not_found. Each element also records whether its requirement
was in force during the incident (a 2023 guideline requirement) or still within the framework's implementation
window, and the enforcement table may cite only rules in force. Notebook 01's case/clauses.csv,
regulation_elements.csv, regulation_summary.csv, enforcement.csv and figures/F3_guideline_map.png are overwritten;
reports/01_case_analysis.json stays as notebook 01's record and is superseded by reports/01b_guideline_fulltext.json.

Result: 31 elements, 24 required (22 by the 2023 guideline in force during the incident, 2 only by the framework),
5 partly covered and 2 found in neither document: holds on newly added payees, and linking cooperating sessions to
isolate the group. D1, D3 and D6 are fully required. The framework requires decoy systems (6.1.3.12(n)) and quick
blocking, isolation and quarantine (4.1.3.17, 4.1.3.18, 6.1.4.8), so D8 is framed as a way to meet those
requirements at the web layer; its new part is the session linking. Transfer limits for internet banking are set by
separate Bangladesh Bank payment circulars, outside this map.

## Amendment 8 (notebook 02): the empirical half, redesigned to need no attack

Plan v3 replaces the live-attack lab with a traffic study of the selective-response detector (D8). This notebook builds
the detector and a traffic generator, runs the detector over a generated request log, and scores it against recorded
ground truth. There is no deliberately weak target, no exploitation and no penetration agents: the "attacker" is a
scripted client that reads a page and reuses a hidden marker from another session, which is the mechanical signal the
detector keys on. The lab notebooks move to 02 detector and traffic, 03 coverage model, 04 figures.

Modules: src/detector.py (keyed per-session markers, the marker link rule, and two baselines: linking by shared
address and linking by behavioural similarity), src/traffic.py (benign classes B1 normal, B2 shared-address, B3a and
B3b legitimate automation, B4 verified crawlers, B5 benign scanners, B7 returning signed-in customer, and the
cooperation classes H1 and H2, each with recorded ground truth), src/evaluate.py (pairwise precision and recall against
the hostile cooperation groups, customer cost, and a per-class table). Class B3 is fully scripted, so the notebook makes
no paid model calls; reusing the Unexplained Traffic benign-agent data for B3 is left as a later option.

Decision for scoring: a returning customer's two sessions (B7) are a benign group whose correct outcome is no link, so
they are scored through customer cost, not recall. Recall counts only the cooperation groups the detector is meant to
catch (H1, H2).

Results (seed 1, 610 sessions). Marker linking at 64-bit markers: precision 1.00, recall 1.00, customer cost 0.
Linking by shared address: it blocks the shared-address customers and catches none of the cooperation groups.
Linking by similarity: it blocks hundreds of real customers and catches almost none of the cooperation. Marker-length
sweep: customer cost is high at 8-bit markers, falls as the markers lengthen, and reaches zero by 24-bit markers, which
is the false-link bound seen in practice. Outputs: reports/02_main.csv, 02_per_class.csv, 02_marker_length_sweep.csv,
02_detector_eval.json. Module map now: config, evidence, regulation, ranking, figures, detector, traffic, evaluate.

## Amendment 9 (notebook 03): coverage model of the defence framework

Plan v3's coverage notebook reads the reconstructed stages and the eight controls and measures the framework at three
levels, all from the recorded case tables with no attack run. Stage level: how many controls act on each stage (depth),
marking a stage with one control as a single point of failure. Chain level: a chain is broken when any adopted control
acts on one of its stages, and the count of such stages is the chain's break points. Technique level: each stage lists
its reported MITRE ATT&CK techniques, which a control covers by acting on the stage.

All eight stages carry a control, so no stage is left uncovered, but stages 3, 4, 7 and 8 (privilege escalation,
credential collection, data access and the transfer fraud) rest on a single control each. Both chains are broken by the
full framework: the intrusion chain is broken at seven points from stage 1, while the fraud chain is broken at one point
only (D7 at stage 8), so it is the fragile half. The adoption curve adds D1 to D7 in the ranking order and then D8:
stage coverage reaches all eight only at D7, the fraud chain is broken only when D7 is added, and the required rulebook
elements met rises to all twenty-four with the full set. Of the thirty-one elements, the framework meets all
twenty-four required and adds two the rulebooks do not require (new-payee holds under D7 and session linking under D8).

Module src/coverage.py; outputs case/coverage_stage_depth.csv, case/coverage_chains.csv,
case/coverage_adoption_curve.csv and reports/03_coverage.json. Module map now: config, evidence, regulation, ranking,
figures, detector, traffic, evaluate, coverage.

## Amendment 10 (notebook 04): result and framework figures, and the record brought up to date

Plan v3 section 10 listed four result figures (marker mechanism, detector result, coverage model, example link graph).
The set drawn here is: F4 detector results (precision and recall of the three linking methods, and the real customers
each wrongly blocks), F5 marker length (customer cost and precision against marker length), F6 framework architecture
(the web-facing stack in five trust zones with each control placed where it acts), F7 coverage model (control by stage
with single-control stages boxed, and coverage as controls are adopted) and F8 marker mechanism (marks issued per
session, reuse by a second session, the lookup, and the linked group blocked while everyone else stays online). The
example link graph is folded into F8, and the architecture figure is added.

F3 is redrawn with whole-number ticks on the element-count axis; nothing else in it changes. fig_regulation now also
accepts tables read back from CSV, where an empty cell is read as a missing value.

docs/plan_v3.md is added (the plan that notebooks 02 to 04 follow) and README.md is corrected: the repository holds no
deliberately weak target and no attack tooling; the detector is measured on generated request logs.

Outputs: figures/F3_guideline_map.png, F4_detector_results.png, F5_marker_length.png, F6_framework_architecture.png,
F7_coverage_model.png and F8_marker_mechanism.png, all at 600 dpi; reports/04_figures.json (pixel size, dpi and printed
size of each). Module map unchanged.

## Amendment 11 (notebook 05): repeat runs and larger traffic

Notebook 02 scored one generated request log (seed 1). This notebook repeats the study so that every headline number
carries its spread: the three linking methods over 20 seeds at 64-bit markers, the marker-length sweep over the same
20 seeds, and the marker rule on traffic 1, 4 and 16 times the base mix (5 seeds each).

The false-link bound is now counted over every request into the marker space (R: scanners guessing, clients reading
their own markers, and reuse), not only over scanner guesses as in notebook 02: false links are at most R x M / 2^b
for M markers issued. A new count, false links, is the number of links the rule made between sessions that do not
belong to one true cooperation group.

Results. At 64-bit markers the marker rule gave precision 1.00, recall 1.00 and customer cost 0 in all 20 runs; linking
by shared address caught no cooperation group and blocked 60 to 67 customers; linking by similarity blocked 286 to 328
customers with a mean recall of 0.14. Notebook 02's single run showed customer cost reaching zero at 24-bit markers.
Over 20 runs that does not hold: 24-bit markers still produced a false link in 2 of the 20 runs (customer cost at most
2), and on 16 times the traffic they blocked 23 customers on average. No false link appeared from 32 bits upward in any
run at any size, and the observed false links follow the bound at every size. The paper therefore states the bound and
recommends 64-bit markers, for which the bound stays below one in ten million at a thousand times the base traffic,
rather than quoting 24 bits as sufficient.

F4 and F5 are redrawn from the repeat runs (means, with whiskers from the lowest to the highest run); their design is
unchanged. fig_detector and fig_marker_sweep accept either one run or the repeat summary.

Module src/repeat.py. Outputs: reports/05_repeat_by_seed.csv, 05_repeat_summary.csv, 05_sweep_by_seed.csv,
05_sweep_summary.csv, 05_scale_by_seed.csv, 05_scale_summary.csv, 05_repeat_runs.json; figures/F4_detector_results.png
and F5_marker_length.png. Module map now: config, evidence, regulation, ranking, figures, detector, traffic, evaluate,
coverage, repeat.

## Amendment 12 (notebook 06): partial reuse and recorded traffic

Notebooks 02 and 05 scored cooperating sessions that reuse a hidden marker outright, on generated traffic. Two
questions were left open: what happens when a group reuses only part of what its first session collected, and what the
rule costs on recorded traffic.

Partial reuse (src/robust.py). A page shows L real links and J markers that a client working from the raw page cannot
tell apart. If a second session asks for n of the L + J addresses, the chance that the two sessions are linked is
1 - C(L, n) / C(L + J, n). A client that recognises k of the markers faces the same formula with J - k markers. A
client that recognises every marker, which in practice means one that renders each page as a browser does and passes
on only what is visibly shown, is not linked by this rule. That is a stated limit of D8; D1 to D7 are the controls
that stand in such a client's way. The simulation runs 200 pairs per setting over 20 seeds with L = 30.

Recorded traffic (src/reallog.py). The public access log of an online store (Zaker, "Online Shopping Store - Web
Server Logs", Harvard Dataverse, 2019, doi:10.7910/DVN/3QBYB5; five days) is replayed day by day. Harvard Dataverse
was unavailable on 23 December 2026, so the file is fetched from the public copy on Kaggle
(eliasdabbas/web-server-access-logs); its size, line count and SHA-256 are recorded in reports/06_robustness.json so
that the copy can be checked against the original deposit. Requests are grouped into sessions by address and user
agent with a 30-minute gap. Addresses are replaced by counters while the log is read; no address, user agent or log
line is written to the repository, only counts.

The recorded pages carried no markers, so the replay adds them under assumptions chosen against the rule: every
recorded session is served markers; every request the server answered with 404 counts as a random guess into the
marker space; every client whose user agent names a crawler, a monitor or a script library, and that fetched a page,
reads all the markers of its own session; all markers count as issued before the first guess. Search-engine crawlers
are allowlisted by the name in their user agent, standing in for the reverse lookup a deployment would use (the
reverse-lookup file that comes with the Kaggle copy resolves 5,819 of 258,445 addresses, too few to use). The
cooperating groups of the generated mix (25 pairs and 8 groups of five, each session on a fresh address) are added to
every day, and the unchanged detector code is run at 16, 24, 32, 48 and 64-bit markers.

The two blunt alternatives are scored on the same days. Linking by shared address blocks every session on an address
that carries two or more devices; this equals the blocked set of detector.run_ip and is computed without listing the
pairs. For linking by similarity only a floor is computed: sessions with the same user agent and exactly the same set
of pages, seen from two or more addresses. The detector's similarity baseline links all of these and more.

Figure labels corrected in this notebook: F1 (webshells, the spelling of the evidence base), F3 (the framework header
no longer crosses the divider), F4 and F5 (the axis reads honest sessions wrongly blocked, which is what the measure
counts), F8 (marker). New figures: F9 partial reuse, F10 recorded traffic.

Modules src/robust.py and src/reallog.py. Outputs: reports/06_reuse_by_seed.csv, 06_reuse_summary.csv,
06_recognised_summary.csv, 06_markers_needed.csv, 06_log_profile.csv, 06_log_replay.csv, 06_log_replay_summary.csv,
06_log_baselines.csv, 06_robustness.json; figures F1, F3, F4, F5, F8, F9 and F10. Module map now: config, evidence,
regulation, ranking, figures, detector, traffic, evaluate, coverage, repeat, robust, reallog.

Results of notebook 06, written by the notebook from its own run. Partial reuse, 30 real links and 6 markers per page:
a second session that reuses 1, 5, 10 or 20 of the first session's addresses is linked in 0.17, 0.62, 0.88 and 1.00 of
pairs (closed form 0.17, 0.62, 0.88, 1.00); the largest gap between simulation and closed form over all settings is
0.016, and the rule made 0 links between different pairs. A pair that recognises every marker is linked in 0.00 of
cases, as stated above.

Recorded traffic: 10,365,152 lines (0 not parsed), 357,825 sessions from 258,606 addresses over 5 days; 10.1% of
sessions come from clients that say they are automated, and 16.9% of browser sessions come from an address that
carried two or more devices that day. At 64-bit markers the rule linked every added group on every day (lowest recall
1.00, lowest precision 1.00), made 0 false links on its worst day and blocked 0 recorded sessions on its worst day.
False links per day, mean (bound): 16 bits 40543.6 (5.07e+04); 24 bits 793.6 (1.3e+03); 32 bits 2.2 (5.1); 48 bits 0.0
(7.77e-05); 64 bits 0.0 (1.19e-09). Marker lengths with no false link on any recorded day: [48, 64]. Linking by shared
address blocked 10,974 recorded sessions per day (10,180 to 11,842; 15.3% of all recorded sessions) and linked none of
the added groups; linking by similarity blocked at least 3,930 per day (3,424 to 4,288; 5.5%).

## Amendment 13 (notebook 07): map to the NIST Cybersecurity Framework 2.0, and two control names

The 31 control elements were so far checked only against Bangladesh Bank's two rulebooks. Notebook 07 adds a second,
international reference: the NIST Cybersecurity Framework (CSF) 2.0 (NIST CSWP 29, 26 February 2024,
doi:10.6028/NIST.CSWP.29). Its Core lists 106 outcomes, called Subcategories, in 22 Categories under 6 Functions. The
Core was read from the NIST document on 23 December 2026.

The Core lists outcomes, not measures, so each element is read as one way to reach an outcome, and the map records how
well a Subcategory fits it (src/nistmap.py). Direct: the element is one way to reach the outcome the Subcategory
states. Nearest: no Subcategory states this outcome, and the one listed is the closest wider outcome. None: no
Subcategory is close. Every nearest or none carries a note that says what the Core does and does not state. The map
is the author's reading at the level of the Subcategory statements; NIST's implementation examples were not used.
Subcategory texts in the repository are short paraphrases, not quotations.

Naming. Bangladesh Bank's 2026 rulebook is also called a Cybersecurity Framework and its sections are written here as
"CSF 4.1.2". NIST identifiers keep NIST's own form, for example "PR.PS-02", and the new tables carry "nist" in their
names, so the two cannot be mixed up. A test guards this.

Control names. D3 and D8 still carried their first names in src/evidence.py ("Website folder and web server
configuration guard", "Marked breadcrumbs and selective blocking"). They now read "Website and web server guard" and
"Selective response", the names used in the figures since notebook 04. The notebook rewrites case/controls.csv,
case/control_ranking.csv and case/regulation_summary.csv and checks that nothing but these two names changed in any
case table.

Module src/nistmap.py. Outputs: case/nist_csf_map.csv (one row per element: fit, Subcategories, note, and the
element's status in the two rulebooks), case/nist_csf_subcategories.csv (the Subcategories used, with paraphrase),
case/nist_csf_summary.csv (one row per control), reports/07_nist_map.json. Module map now: config, evidence,
regulation, ranking, figures, detector, traffic, evaluate, coverage, repeat, robust, reallog, nistmap.

Results of notebook 07, written by the notebook from its own run. Of the 31 elements, 26 fit a Subcategory directly, 4
have only a nearest one and 1 has none. They use 20 Subcategories in 11 Categories under 4 Functions (Identify,
Protect, Detect, Respond). The elements without a direct fit are: D7 Watch for unusual transactions (nearest); D7
Daily and per-transfer limits (nearest); D7 Hold or cooling-off period for newly added payees (nearest); D7
Transaction alerts to the customer (none); D8 Decoy systems that lure attackers into fake environments (nearest). Of
the 7 elements that the two rulebooks do not require, 4 fit a Subcategory directly, 2 have a nearest one and 1 has
none; of the 24 that the rulebooks require, 22 fit directly.

## Amendment 14 (notebook 08): the paper's figures redrawn

The paper's figures are redrawn as one set, fig1 to fig9, in one style: numbered colour panels with simple icons and a
key row for the explanatory figures, and one colour per method for the charts (marked breadcrumbs blue, with a band
behind its row; shared-address linking orange; similarity linking grey). No result changes: every number, name and date
in a figure is read from the case tables or from a committed report.

Explanatory figures (src/paper_figures.py). fig1_timeline puts the 29 dated claims on a date axis in lanes (software
fixes, government alerts and statements, banks and their services, customers' money, and the reported count of banks),
coloured by how official each claim is; claims that lasted several days are bars, and conflicting claims are marked.
The lanes are a grouping for the reader and carry no claim of their own. The axis is drawn in two parts, a short one up
to the day before the first official advisory and a long one from that day on, with a break mark between them, because
most claims fall in the last two weeks. The bracket (44 days from the public fixes to the first reported hit, 4 days
after the national alert) is computed from the claims. fig2_framework replaces the two earlier drawings of stages and
of architecture: the reported stages with the controls that act on each, the five zones of the bank's web-facing
systems with each control placed where it acts (its rank and cost, the stages it acts on, one square per rulebook
element), and three totals worked out from the tables. fig4_mechanism shows the four steps of marked breadcrumbs.
fig5_replay is new and shows how the recorded log becomes a test of the rule, with the assumptions of amendment 12.

Charts (src/paper_charts.py). fig3_guideline_map adds a third panel to the map of sections: the fit of each control's
elements with the NIST CSF 2.0 (amendment 13). fig6_detector, fig7_recorded, fig8_reuse and fig9_coverage show what
F4, F10, F9 and F7 showed, from the same reports.

Checks. Each explanatory figure records the pairs of text labels that overlap and the notebook stops if there are
any. All figures are saved at 600 dpi (PNG) and as vector PDF, in DejaVu Sans. The earlier drawings F1 to F10 stay in
figures/ as written by notebooks 01 to 06; the paper uses fig1 to fig9.

Paper figure, file and source: Fig. 1 fig1_timeline (case/claims.csv); Fig. 2 fig2_framework (case/stages.csv,
controls.csv, regulation_elements.csv, control_ranking.csv); Fig. 3 fig3_guideline_map (case/regulation_elements.csv,
nist_csf_map.csv); Fig. 4 fig4_mechanism (no data); Fig. 5 fig5_replay (reports/06_robustness.json); Fig. 6
fig6_detector (reports/05_repeat_summary.csv); Fig. 7 fig7_recorded (reports/06_log_replay.csv, 06_log_baselines.csv);
Fig. 8 fig8_reuse (reports/06_reuse_summary.csv); Fig. 9 fig9_coverage (case/coverage_stage_depth.csv,
coverage_adoption_curve.csv).

Modules src/paper_figures.py and src/paper_charts.py. Output: reports/08_paper_figures.json (size of each figure,
its sources and the facts it shows). Module map now: config, evidence, regulation, ranking, figures, detector, traffic,
evaluate, coverage, repeat, robust, reallog, nistmap, paper_figures, paper_charts.
