"""Paths and fixed values shared by the notebooks."""
from __future__ import annotations

import os
from pathlib import Path

DRIVE_ROOT = Path(os.environ.get("BANKSOFFLINE_DRIVE_ROOT", "/content/drive/MyDrive/BANKSOFFLINE_Research"))
REPO = Path(os.environ.get("BANKSOFFLINE_REPO_ROOT", str(DRIVE_ROOT / "banksoffline-research")))
CASE = REPO / "case"
REPORTS = REPO / "reports"
FIGURES = REPO / "figures"

EVIDENCE_START = "2026-12-01"
EVIDENCE_CUTOFF = "2026-12-21"
