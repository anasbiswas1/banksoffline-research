# banksoffline-research

Banks Offline (working name): the December 2026 cyber incidents that led at least 17 Bangladeshi banks to suspend or
limit their digital services, and a defence framework tested in a lab. The repository holds the evidence base for the
case study (public advisories and press reports up to a stated cut-off, each claim with its source, date and type),
the map of the reported attack stages to MITRE ATT&CK, the defence controls D1 to D8, and the lab experiments in which
AI agents from open-source frameworks run the publicly described stages against an isolated, deliberately vulnerable
banking site. No real bank, government or third-party system is touched.

## Layout
- `notebooks/` numbered, independently runnable; each ends with the standard commit cell
- `src/` shared modules (the module map is in `docs/design_log.md`)
- `case/` the evidence base: sources, dated claims, stage map, controls
- `reports/` result CSV, JSON and JSONL files written by the notebook that produced them
- `figures/` paper figures
- `docs/` the research plan (`plan_v1.md`) and the design log of changes made after it
- `tests/` CPU tests (`python -m pytest -q tests`)
- `data/`, `external/` lab captures, run stores and third-party code (gitignored)

## License
MIT
