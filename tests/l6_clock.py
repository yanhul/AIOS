"""Test helper: run an L6 call at a fixed L6 trusted time (WS-B).

L6 authority decisions no longer accept a caller-supplied ``now``; they read
``core.effect_authority._clock``. Tests that need a specific instant patch
that clock for the duration of one call. Test-only module.
"""
from __future__ import annotations

import contextlib

import core.effect_authority as ea


@contextlib.contextmanager
def l6_clock(t):
    saved = ea._clock
    ea._clock = lambda: t
    try:
        yield
    finally:
        ea._clock = saved


def at_l6_time(t, fn, *args, **kwargs):
    with l6_clock(t):
        return fn(*args, **kwargs)
