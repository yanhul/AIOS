"""Retired legacy MiniMind signer; no key or workload is opened."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from core.vnext_retirement import blocked
def main(argv=None):
    return blocked("adapters/minimind/workload_entry.py")
if __name__ == "__main__":
    raise SystemExit(main())
