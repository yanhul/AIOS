#!/usr/bin/env python3
"""Retired operational entrypoint. No legacy execution authority."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.vnext_retirement import blocked

def main():
    return blocked("scripts/ci_repair_apply_attempt.py")

if __name__ == "__main__":
    raise SystemExit(main())
