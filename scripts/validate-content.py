#!/usr/bin/env python3
"""Validate Sentinel content structure. Extend with schema checks."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / "sentinel-content").exists():
    raise SystemExit("sentinel-content directory is missing")
print("Sentinel content directory found.")
