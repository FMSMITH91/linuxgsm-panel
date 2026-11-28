"""A download's body read within a byte cap AND an overall deadline.

A socket timeout bounds each read, not the download: a server that sends a few bytes just inside every
timeout kept one read loop (and the worker running it) busy for as long as it liked. The body is read in
slices, and the clock is checked between them, so a download ends at most one read timeout past its
deadline (OWASP Denial of Service Cheat Sheet, "Application attacks": set timeouts on every outgoing
request; Server Side Request Forgery Prevention Cheat Sheet's callers keep their own allowlists).
"""
import time

SLICE = 65536


class DownloadTooSlow(TimeoutError):
    """The body did not arrive whole within its deadline."""


def read_capped(resp, cap, seconds):
    """At most `cap` + 1 bytes of `resp`'s body, read within `seconds`; DownloadTooSlow past that.

    The caller tells "too large" by a length over `cap`, as it did with resp.read(cap + 1).
    """
    clock = time.monotonic
    end = clock() + seconds
    parts, got = [], 0
    while got <= cap:
        if clock() > end:
            raise DownloadTooSlow("the download took longer than %d s" % seconds)
        piece = resp.read(min(SLICE, cap + 1 - got))
        if not piece:
            break
        parts.append(piece)
        got += len(piece)
    return b"".join(parts)
