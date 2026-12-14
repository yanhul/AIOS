"""Concurrent stdout/stderr drain with a retention cap (design section 7.1, 13.1 item 4).

Both pipes are read until EOF even after the cap; bytes beyond the cap are hashed and counted,
never buffered.
"""
from __future__ import annotations

import hashlib
import os
import selectors

CHUNK = 65536


class _Stream:
    def __init__(self, cap):
        self.cap, self.total, self.full, self.kept = cap, 0, hashlib.sha256(), bytearray()

    def feed(self, data):
        self.total += len(data)
        self.full.update(data)
        room = self.cap - len(self.kept)
        if room > 0:
            self.kept += data[:room]

    def result(self):
        return {"bytes_total": self.total, "digest": self.full.hexdigest(),
                "retained_digest": hashlib.sha256(bytes(self.kept)).hexdigest(),
                "retained_bytes": len(self.kept), "truncated": self.total > len(self.kept),
                "retained": bytes(self.kept)}


def drain(fds: dict, cap: int, deadline_monotonic: float | None = None, clock=None) -> dict:
    """fds: {"stdout": fd, "stderr": fd}. Returns per-stream results plus ``eof`` flags."""
    import time
    clock = clock or time.monotonic
    sel = selectors.DefaultSelector()
    streams = {}
    for name, fd in fds.items():
        os.set_blocking(fd, False)
        sel.register(fd, selectors.EVENT_READ, name)
        streams[name] = _Stream(cap)
    open_fds = set(fds.values())
    timed_out = False
    try:
        while open_fds:
            timeout = None
            if deadline_monotonic is not None:
                timeout = deadline_monotonic - clock()
                if timeout <= 0:
                    timed_out = True
                    break
            for key, _ in sel.select(timeout):
                try:
                    data = os.read(key.fd, CHUNK)
                except BlockingIOError:
                    continue
                if not data:
                    sel.unregister(key.fd)
                    open_fds.discard(key.fd)
                else:
                    streams[key.data].feed(data)
    finally:
        sel.close()
    out = {name: s.result() for name, s in streams.items()}
    out["eof"] = not open_fds
    out["timed_out"] = timed_out
    return out
