"""Exact-type comparisons for authority-bearing counters.

Python treats ``True == 1``, ``False == 0`` and ``2.0 == 2`` as equal, and
``1 in (True, False)`` as true. Attempt numbers, fences and generations are
authority lineage: a bool or float that merely compares equal must fail
closed instead of being accepted as the counter it imitates.
"""
from __future__ import annotations

from typing import Any


def is_exact_int(value: Any, *, minimum: int | None = None) -> bool:
    """True only for a real ``int`` (never bool/float/str) at/above minimum."""
    return type(value) is int and (minimum is None or value >= minimum)


def exact_int_equal(left: Any, right: Any) -> bool:
    """Both sides real ``int`` and numerically equal."""
    return type(left) is int and type(right) is int and left == right


def exact_equal(left: Any, right: Any) -> bool:
    """Equal value and identical concrete type (str/int/bool/None)."""
    return type(left) is type(right) and left == right


def is_exact_bool(value: Any) -> bool:
    return type(value) is bool


__all__ = ["is_exact_int", "exact_int_equal", "exact_equal", "is_exact_bool"]
