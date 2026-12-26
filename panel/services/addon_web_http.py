"""HTTP/1.1 to an add-on's page over one tunnel stream (ssh_manager.tunnel), and a WebSocket's splice.

One request per stream, `Connection: close`: nothing is pooled, so a stream never outlives its answer.
The answer's head is read up to addon_web.MAX_HEAD; its body as Content-Length, chunked or up to the
end of the stream, at most addon_web.MAX_RESPONSE_BODY, each read giving up after the stream's own
timeout (OWASP Denial of Service Cheat Sheet: bounded sizes and timeouts on what the panel waits for).

A length the add-on sends is matched whole against its grammar, digits only and few of them, before it is a
number (OWASP Input Validation Cheat Sheet, "Regular Expressions"): int() also reads "-5", "+5", "0x5" and
"1_0", and a negative chunk size once made a loop that never read, never ended and froze the whole panel.
"""
import re
import threading
import time

from panel.services import addon_web as _aw

CHUNK = 64 * 1024
# RFC 9112 section 7.1: chunk-size = 1*HEXDIG; RFC 9110 section 8.6: Content-Length = 1*DIGIT. The digit counts
# hold more than any body allowed here.
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")
_LENGTH = re.compile(r"[0-9]{1,15}")
_LINE_MAX = 4096


class UpstreamError(ConnectionError):
    """The add-on's page answered nothing usable (for the log; the browser sees a plain 502)."""


class Head:
    """An answer's status line and headers, and the bytes read past them."""

    def __init__(self, status, reason, headers, rest):
        """Keep the answer's status, reason phrase, headers and the bytes read past them."""
        self.status, self.reason, self.headers, self.rest = status, reason, headers, rest

    def get(self, name, default=""):
        """The first header called `name` (any case), or `default`."""
        low = name.lower()
        return next((v for k, v in self.headers if k.lower() == low), default)


def send_request(stream, method, target, headers, body=b""):
    """Write one request (its Content-Length when it has a body) to `stream`."""
    lines = ["%s %s HTTP/1.1" % (method, target)] + ["%s: %s" % kv for kv in headers]
    if body or method == "POST":
        lines.append("Content-Length: %d" % len(body))
    stream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)


def read_head(stream):
    """The answer's Head; UpstreamError when the stream ends first or the head is too long or malformed."""
    head, rest = _head_bytes(stream)
    lines = head.decode("latin-1").split("\r\n")
    if any(c in line for line in lines for c in "\r\n\0"):
        # A bare CR or LF (or a NUL) left inside a line once the head is split on CRLF: relayed, it
        # would end the browser's head early and turn the proxy's own headers into body text.
        raise UpstreamError("a bare line break in the answer's head")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdecimal() or len(parts[1]) != 3:
        raise UpstreamError("not an HTTP answer")
    return Head(int(parts[1]), parts[2] if len(parts) > 2 else "", [_header_line(x) for x in lines[1:]], rest)


def _head_bytes(stream):
    """(the head up to its blank line, the bytes read past it)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > _aw.MAX_HEAD:
            raise UpstreamError("the answer's head is too long")
        piece = stream.recv(CHUNK)
        if not piece:
            raise UpstreamError("the add-on closed the connection without an answer" if not buf
                                else "the answer ended inside its head")
        buf += piece
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head, rest


def _header_line(line):
    name, sep, value = line.partition(":")
    if not sep or not name or name != name.strip():
        raise UpstreamError("a malformed header line")
    return name, value.strip()


def _has_body(method, status):
    return method != "HEAD" and status >= 200 and status not in (204, 304)


def content_length(head):
    """The answer's Content-Length, or None without one; UpstreamError when it is not one plain number."""
    values = {v for k, v in head.headers if k.lower() == "content-length"}
    if not values:
        return None
    value = values.pop()
    if values or not _LENGTH.fullmatch(value):
        raise UpstreamError("a malformed Content-Length")
    return int(value)


def body(stream, head, method, cap=None):
    """Yield the response body, de-chunked; UpstreamError past `cap` bytes or on a broken chunk."""
    cap = _aw.MAX_RESPONSE_BODY if cap is None else cap
    if not _has_body(method, head.status):
        return
    if "chunked" in head.get("Transfer-Encoding").lower():
        yield from _chunked(stream, head.rest, cap)
        return
    length = content_length(head)
    if length is not None:
        if length > cap:
            raise UpstreamError("the answer is too large")
        yield from _counted(stream, head.rest, length)
        return
    yield from _to_end(stream, head.rest, cap)


def _counted(stream, rest, left):
    if rest:
        piece = rest[:left]
        left -= len(piece)
        yield piece
    while left > 0:
        piece = stream.recv(min(CHUNK, left))
        if not piece:
            raise UpstreamError("the answer ended early")
        left -= len(piece)
        yield piece


def _to_end(stream, rest, cap):
    total = len(rest)
    if rest:
        yield rest
    while True:
        piece = stream.recv(CHUNK)
        if not piece:
            return
        total += len(piece)
        if total > cap:
            raise UpstreamError("the answer is too large")
        yield piece


class _Reader:
    """Buffered reads of a stream, for chunked framing."""

    def __init__(self, stream, rest):
        self.stream, self.buf, self.at = stream, rest, 0

    def line(self):
        """The bytes up to the next CRLF, at most _LINE_MAX of them."""
        while True:
            end = self.buf.find(b"\r\n", self.at)
            if (end if end >= 0 else len(self.buf)) - self.at > _LINE_MAX:
                raise UpstreamError("a chunk's size line is too long")
            if end >= 0:
                out, self.at = self.buf[self.at:end], end + 2
                return out
            self._more()

    def some(self, most):
        """Between 1 and `most` bytes of a chunk's data."""
        if self.at >= len(self.buf):
            self._more()
        out = self.buf[self.at:self.at + most]
        self.at += len(out)
        return out

    def _more(self):
        piece = self.stream.recv(CHUNK)
        if not piece:
            raise UpstreamError("the answer ended inside a chunk")
        self.buf, self.at = self.buf[self.at:] + piece, 0
        # An add-on that always has the next bytes ready never makes recv wait: tiny chunks would then
        # keep every other request of the panel's one process waiting until the whole body had passed.
        time.sleep(0)


def _chunk_size(line):
    """The size a chunk's first line gives (its extension dropped); UpstreamError for anything but hex digits."""
    size = line.split(b";", 1)[0].rstrip(b" \t")
    if not _CHUNK_SIZE.fullmatch(size):
        raise UpstreamError("a malformed chunk size")
    return int(size, 16)


def _chunked(stream, rest, cap):
    r, total = _Reader(stream, rest), 0
    while True:
        left = _chunk_size(r.line())
        if left == 0:
            _skip_trailer(r)
            return
        total += left
        if total > cap:
            raise UpstreamError("the answer is too large")
        while left > 0:
            piece = r.some(min(left, CHUNK))
            left -= len(piece)
            yield piece
        if r.line():
            raise UpstreamError("a chunk longer than its size")


def _skip_trailer(r):
    """Read the trailer after the last chunk, up to its empty line, at most addon_web.MAX_HEAD bytes."""
    left = _aw.MAX_HEAD
    line = r.line()
    while line:
        left -= len(line) + 2
        if left < 0:
            raise UpstreamError("the answer's trailer is too long")
        line = r.line()


def exchange(stream, method, target, headers, req_body=b""):
    """Send one request and read its answer's head: (Head) for body() to finish."""
    send_request(stream, method, target, headers, req_body)
    return read_head(stream)


# ── a WebSocket, once both sides have switched ─────────────────────────────────────────────────────
def splice(client, upstream, first=b"", still_allowed=None, recheck=None):
    """Copy bytes both ways between the browser's socket and the add-on's stream until either ends.

    `first`: bytes the add-on sent after its 101, for the browser. `still_allowed()` is asked every
    `recheck` seconds (addon_web.RECHECK_SECONDS): when it says no, both ends are closed. Frames are
    not read: the bytes go as they come (the WebSocket's own framing and masking are the two ends').
    """
    recheck = _aw.RECHECK_SECONDS if recheck is None else recheck
    done = threading.Event()
    try:
        if first:
            client.sendall(first)
    except OSError:
        # The browser went before the splice began: the add-on's stream is closed with it, not left
        # open until the add-on drops the idle WebSocket.
        close_both(client, upstream)
        return
    up = threading.Thread(target=_pump, args=(upstream.recv, client.sendall, done), daemon=True)
    up.start()
    down = threading.Thread(target=_pump, args=(client.recv, upstream.sendall, done), daemon=True)
    down.start()
    last = time.monotonic()
    while not done.wait(1.0):
        if still_allowed is not None and time.monotonic() - last >= recheck:
            last = time.monotonic()
            if not still_allowed():
                break
    done.set()
    _close(upstream)
    _close(client)
    up.join(5)
    down.join(5)


def _pump(src_recv, dst_send, done):
    """Copy from one end to the other until either ends or `done` is set; then set `done`."""
    try:
        while not done.is_set():
            try:
                data = src_recv(CHUNK)
            except TimeoutError:
                continue
            if not data:
                break
            dst_send(data)
    except OSError:
        pass                      # either side dropping the connection ends the splice
    finally:
        done.set()


def close_both(client, upstream):
    """Close the browser's socket and the add-on's stream (either may already be closed, or None)."""
    for end in (upstream, client):
        if end is not None:
            _close(end)


def _close(conn):
    try:
        conn.close()
    except Exception:  # nosec B110 - an end the other side already closed
        pass  # closing an already-closed end is the normal way a splice ends
