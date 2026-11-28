"""A domain's TXT records, asked of the host's own resolver: the ownership check of a website's domain.

The panel installs no DNS library (panel/install/requirements.in says why for dnspython), and the C library's lookups
answer A and AAAA only. So this asks for TXT itself, the way the operating system's stub resolver would: one query
over UDP to each name server /etc/resolv.conf names (systemd-resolved's 127.0.0.53 on Ubuntu, in turn, at most
MAX_SERVERS), again over TCP when the answer was cut short (TC). Nothing is sent to the domain itself or to any
server a customer names (OWASP Server Side Request Forgery Prevention Cheat Sheet: the panel only reads what the
host's resolver says), and every answer is held to the query it answers: the same random id from the server asked,
on a socket connected to it, the question echoed back, every length checked against the message before it is read
(OWASP Input Validation Cheat Sheet: what arrives from the network is checked before it is used). A malformed answer
is no answer. Under eventlet the sockets are green, so a slow server never holds the hub.
"""
import secrets
import socket
import struct

RESOLV_CONF = "/etc/resolv.conf"
MAX_SERVERS = 3
TIMEOUT = 3.0                     # seconds per server and per step
_TXT, _IN = 16, 1
_MAX_MESSAGE = 65535


def nameservers(path=None):
    """The name servers the host's resolver uses (resolv.conf's nameserver lines, in order); 127.0.0.53 when none."""
    out = []
    try:
        with open(path or RESOLV_CONF, encoding="ascii", errors="replace") as fh:
            for line in fh.read(65536).splitlines():
                words = line.split()
                if len(words) >= 2 and words[0] == "nameserver" and words[1] not in out:
                    out.append(words[1].split("%", 1)[0])
    except OSError:
        pass
    return out[:MAX_SERVERS] or ["127.0.0.53"]


def query(name, qid):
    """The wire query for `name`'s TXT records, recursion desired, numbered `qid`."""
    labels = name.rstrip(".").split(".")
    if not all(0 < len(label) <= 63 for label in labels) or len(name) > 253:
        raise ValueError("not a name")
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\0"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", _TXT, _IN)


def _name_end(msg, pos):
    """The offset after the (possibly compressed) name starting at `pos`, and the name in lowercase. ValueError."""
    labels, end, seen = [], None, 0
    while True:
        if pos >= len(msg):
            raise ValueError("name past the message")
        n = msg[pos]
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(msg) or seen > 64:
                raise ValueError("bad pointer")
            end = pos + 2 if end is None else end
            pos, seen = ((n & 0x3F) << 8) | msg[pos + 1], seen + 1
            continue
        if n & 0xC0 or pos + 1 + n > len(msg):
            raise ValueError("bad label")
        if n == 0:
            return (pos + 1 if end is None else end), ".".join(labels).lower()
        labels.append(msg[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n


def _strings(rdata):
    """One TXT record's text: its character-strings joined (RFC 7208 joins them the same way). ValueError."""
    out, pos = [], 0
    while pos < len(rdata):
        n = rdata[pos]
        if pos + 1 + n > len(rdata):
            raise ValueError("bad string")
        out.append(rdata[pos + 1:pos + 1 + n].decode("utf-8", "replace"))
        pos += 1 + n
    return "".join(out)


def parse(msg, qid, name):
    """The TXT texts in answer `msg` to query `qid` for `name`: [] for no such name or no record; None if truncated.

    ValueError for an answer that is not to this query, or not well formed.
    """
    if len(msg) < 12:
        raise ValueError("short")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid or not flags & 0x8000 or (flags >> 11) & 0xF:
        raise ValueError("not the answer to this query")
    if flags & 0x0200:
        return None
    if flags & 0xF == 3:
        return []                 # no such name
    if flags & 0xF or qd != 1:
        raise ValueError("refused or odd")
    pos, asked = _name_end(msg, 12)
    if asked != name.rstrip(".").lower() or msg[pos:pos + 4] != struct.pack(">HH", _TXT, _IN):
        raise ValueError("another question")
    pos += 4
    out = []
    for _ in range(an):
        pos, _owner = _name_end(msg, pos)
        if pos + 10 > len(msg):
            raise ValueError("short record")
        rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        if pos + rdlen > len(msg):
            raise ValueError("short data")
        if rtype == _TXT and rclass == _IN:
            out.append(_strings(msg[pos:pos + rdlen]))
        pos += rdlen
    return out


def _family(server):
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def _udp(server, data, port):
    with socket.socket(_family(server), socket.SOCK_DGRAM) as s:
        s.settimeout(TIMEOUT)
        s.connect((server, port))
        s.send(data)
        return s.recv(_MAX_MESSAGE)


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


def _tcp(server, data, port):
    with socket.create_connection((server, port), timeout=TIMEOUT) as s:
        s.sendall(struct.pack(">H", len(data)) + data)
        return _recv_exact(s, struct.unpack(">H", _recv_exact(s, 2))[0])


def lookup(name, servers=None, port=53):
    """The TXT texts of `name` as the host's resolver answers them; None when no server gave a usable answer."""
    for server in servers or nameservers():
        qid = secrets.randbelow(65536)
        try:
            data = query(name, qid)
            got = parse(_udp(server, data, port), qid, name)
            if got is None:
                got = parse(_tcp(server, data, port), qid, name)
        except (OSError, ValueError, struct.error):
            continue              # this server did not answer, or not well: the next one is asked
        if got is not None:
            return got
    return None
