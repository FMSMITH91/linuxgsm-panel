"""Part 349 of the unit suite: lengths an add-on page sends, the upstream resolver's rules, SFTP in a website.

1. The add-on page proxy reads a length only when it is plain digits: a negative, signed, prefixed or
   underscored chunk size, or an odd Content-Length, ends the answer (it once looped for ever without a read,
   and every other request of the panel's one process waited); real chunked pages still come through.

HOW IT RUNS. Routes on part12's app with part289's link, host read and scripted tunnel. Nothing reaches a host,
the network or data/.
"""
import itertools as _it349

from unit.part01 import check, eq
from unit.part12 import _p9_patch, _p9_restore_all
from unit.part279 import _open_answer279
from unit.part289 import _harness289, _teardown289
from panel.services import addon_web_http as _ht349


# ── 1. lengths the add-on sends ─────────────────────────────────────────────────────────────────
_CHUNKED349 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
_SIZED349 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
_LENGTHS349 = {
    "chunk -5": _CHUNKED349 + b"-5\r\nabc\r\n",
    "chunk +3": _CHUNKED349 + b"+3\r\nabc\r\n0\r\n\r\n",
    "chunk 0x3": _CHUNKED349 + b"0x3\r\nabc\r\n0\r\n\r\n",
    "chunk 0_3": _CHUNKED349 + b"0_3\r\nabc\r\n0\r\n\r\n",
    "chunk of nine digits": _CHUNKED349 + b"000000003\r\nabc\r\n0\r\n\r\n",
    "chunk longer than its size": _CHUNKED349 + b"3\r\nabcdef\r\n0\r\n\r\n",
    "endless trailer": _CHUNKED349 + b"3\r\nabc\r\n0\r\n" + b"T: 1\r\n" * 20000 + b"\r\n",
    "length +3": _SIZED349 + b"Content-Length: +3\r\n\r\nabc",
    "length of 5000 digits": _SIZED349 + b"Content-Length: " + b"9" * 5000 + b"\r\n\r\nabc",
    "two lengths": _SIZED349 + b"Content-Length: 3\r\nContent-Length: 5\r\n\r\nabcde",
}
_COUNTED349 = ("length +3", "length of 5000 digits", "two lengths")
_GOOD349 = {
    "chunks": _CHUNKED349 + b"3;x=1\r\nabc\r\n00A\r\n0123456789\r\n0\r\nT: 1\r\n\r\n",
    "length": _SIZED349 + b"Content-Length: 3\r\n\r\nabcEXTRA",
    "same length twice": _SIZED349 + b"Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
}


def _page349(ctx, answer):
    """(status, what the browser got) of one GET answered by `answer`; at most 500 pieces are read."""
    # A refused answer makes the next request read the port again: its answer is queued.
    ctx["answers"].append(_open_answer279(ctx["sid"], ctx["port"]))
    ctx["page"][0] = answer
    try:
        r = ctx["fresh"].get(ctx["loc"], buffered=False)     # reads up to the body's first piece
    except _ht349.UpstreamError:
        return 200, "cut short"
    if r.status_code != 200:
        return r.status_code, "refused"
    got = []
    try:
        got.extend(_it349.islice(r.response, 500))
    except _ht349.UpstreamError:
        return 200, "cut short"
    finally:
        r.close()
    return 200, "no end" if len(got) == 500 else b"".join(got)


def _lengths349():
    res, ctx = {}, {"member": (0, 0), "sid": 0}
    try:
        ctx = _harness289("len", 49)
        for name, page in {**_LENGTHS349, **_GOOD349}.items():
            res[name] = _page349(ctx, page)
    finally:
        _teardown289(ctx)
    return res


_len349 = _lengths349()
eq("add-on page: a chunk size that is not one to eight hex digits (negative, signed, 0x, underscored), a chunk "
   "longer than its size and a trailer with no end stop the answer; nothing loops without reading",
   {k: _len349.get(k) for k in _LENGTHS349 if k not in _COUNTED349},
   {k: (200, "cut short") for k in _LENGTHS349 if k not in _COUNTED349})
eq("add-on page: a Content-Length that is not one plain number is refused before the browser's answer starts",
   {k: _len349.get(k) for k in _COUNTED349}, {k: (502, "refused") for k in _COUNTED349})
eq("add-on page: ordinary chunked and counted answers come through whole (control)",
   {k: _len349.get(k) for k in _GOOD349},
   {"chunks": (200, b"abc0123456789"), "length": (200, b"abc"), "same length twice": (200, b"abc")})
