"""A download's body read within a byte cap AND an overall deadline.

A socket timeout bounds each receive, not the download: a server that sends a few bytes just inside every
timeout kept one read loop (and the worker running it) busy for as long as it liked. The body is taken as
each receive brings it (read1; read(n) loops inside until it has n bytes) and the clock is checked between
them, so a download ends at most one receive's timeout past its deadline. (OWASP's Denial of Service Cheat
Sheet, "Rate limiting", asks for an absolute connection timeout on incoming connections and has no section
on outgoing ones; Python's socket documentation is the authority for the timeout being per operation. The
callers keep their own SSRF allowlists.)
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
    read = getattr(resp, "read1", None) or resp.read
    parts, got = [], 0
    while got <= cap:
        if clock() > end:
            raise DownloadTooSlow("the download took longer than %d s" % seconds)
        piece = read(min(SLICE, cap + 1 - got))
        if not piece:
            break
        parts.append(piece)
        got += len(piece)
    return b"".join(parts)
