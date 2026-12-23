# banksoffline-research

Banks Offline (working name): the December 2026 cyber incidents that led dozens of Bangladeshi banks to suspend or
limit their digital services, and a defence framework for them. The repository holds the evidence base for the case
study (public advisories and press reports up to a stated cut-off, each claim with its source, date and type), the map
of the reported attack stages to MITRE ATT&CK, the defence controls D1 to D8 checked against Bangladesh Bank's
Guideline on ICT Security v4.0 and Cybersecurity Framework v1.0 and mapped to the NIST Cybersecurity Framework
2.0, a traffic study of the selective-response detector (D8) and an analytical coverage model of the framework.

The detector is measured on generated request logs and on a replay of a public web server log (an online store, five
days), which is downloaded when the notebook runs and is not stored here. The repository holds no deliberately weak
target, no exploitation and no attack tooling, and no real bank, government or third-party system is touched.

## Notebooks
- `00_setup` repository and evidence base
- `01_case_analysis` incident reconstruction, stage map, control order, figures F1 to F3
- `01b_guideline_fulltext` controls checked against the full text of the two rulebooks
- `02_detector_eval` selective-response detector and two baselines scored on generated traffic
- `03_coverage_model` coverage of the framework by stage, chain, technique and rulebook element
- `04_figures` figures F3 to F8
- `05_repeat_runs` the detector study over 20 seeds and on larger traffic; F4 and F5 redrawn from it
- `06_robustness` cooperating sessions that reuse only part of what they collect, the rule replayed on a public web
  server log, figures F9 and F10
- `07_nist_map` the 31 control elements mapped to the NIST Cybersecurity Framework 2.0; control names D3 and D8
  brought in line with the figures
- `08_paper_figures` the paper's nine figures redrawn as one set, fig1 to fig9

## Layout
- `notebooks/` numbered, independently runnable; each ends with the standard commit cell
- `src/` shared modules (the module map is in `docs/design_log.md`)
- `case/` the evidence base: sources, dated claims, stage map, controls, regulation tables, NIST map, coverage tables
- `reports/` result CSV and JSON files written by the notebook that produced them
- `figures/` the paper's figures fig1 to fig9, 600 dpi PNG and vector PDF; F1 to F10 are earlier drawings
- `docs/` the research plans (`plan_v1.md` to `plan_v3.md`) and the design log of changes made after them
- `tests/` CPU tests (`python -m pytest -q tests`)
- `data/`, `external/` gitignored

## License
MIT
