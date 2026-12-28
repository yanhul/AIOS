#!/usr/bin/env python3
"""Retired legacy authority CLI; no signing key is opened."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.vnext_retirement import blocked
def main():
    return blocked("scripts/aios_authority_signer.py")
if __name__ == "__main__":
    raise SystemExit(main())
