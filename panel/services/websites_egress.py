"""A website's only way out: a proxy to a fixed list of hosts, port 443 only, and a name service for those hosts only.

Run as the site's own account by its user unit (websites.egress_unit), listening on 127.0.0.1:<port> (TCP: the
proxy; UDP on the same number: the name service); pasta forwards the container's 127.0.0.1:3128 to the proxy and
its 127.0.0.1:53 (UDP) to the name service. WordPress reaches its update hosts through it (WP_PROXY_HOST), another
PHP app its own (HTTPS_PROXY and a default stream context: websites.egress_env, PREPEND), an app's build reaches
npm's registry (HTTPS_PROXY). Nothing else gets through:

- a CONNECT only to a host named on the command line (exact match, lowercase) and only port 443;
- the name is resolved HERE and connected to only when every address is a global one (OWASP SSRF
  Prevention Cheat Sheet, "Domain name": validate the resolved addresses, connect only to those; refuse loopback,
  private, link-local, IPv4-mapped and NAT64 ranges), so a name that resolves into the host's own
  networks is refused;
- TLS stays end to end (the proxy never sees inside), with a connection cap and idle timeouts;
- each validated address is tried in turn, and only those (the cheat sheet: connect only to the validated
  addresses, and apply that to retries and fallback connections too), so one unreachable address (an IPv6 one on
  a host without IPv6, say) does not fail the request;
- bytes the client sent after its CONNECT head (a TLS hello sent without waiting) are passed on, not dropped;
- every refusal and failed connection is one line on stderr (the unit's journal: the host name and the reason,
  never anything from inside the tunnel), so a site that cannot reach its update hosts says why.

Some apps look a host's name up themselves and refuse to fetch without an answer, or connect to the address they
got (SMF's fetch_web_data and MyBB's fetch_remote_file check the address is not a private one first; MyBB then
asks for a tunnel to that address). For them:

- the name service answers A and AAAA questions for the listed hosts only, with the same validated global
  addresses the proxy would connect to, and REFUSED for every other name, so no other name is looked up and
  nothing leaves through a lookup;
- a CONNECT to an address is let through only when this name service gave that address for a listed host within
  ANSWER_SECONDS, and the TLS hello the client then sends names that same host (SNI): an address shared with other
  sites (a CDN's) reaches only the listed host's name, as a CONNECT by name does.

One host's app asks over plain HTTP (phpBB's version check: http://version.phpbb.com): a GET or HEAD to a host in
HTTP_UPGRADE (and listed) is fetched over HTTPS instead, the certificate checked against the host's trusted
authorities and its name, the answer passed back; nothing on the internet travels in the clear and port 80 stays
closed. A redirect in that answer is not followed here: the client's next request is checked like any other (the
cheat sheet, "Application layer": do not follow redirects).

Usage: egress_proxy.py <port> <host> [<host> ...]   Standard library only; run with python3 -I.
"""
import ipaddress
import re
import socket
import ssl
import struct
import sys
import threading
import time

MAX_CONNECTIONS = 32
IDLE_SECONDS = 120
HEAD_MAX = 4096
HELLO_MAX = 16384 + 5
# How long an address the name service gave stays one a CONNECT may name, and the time-to-live its answers carry.
ANSWER_SECONDS = 300
DNS_TTL = 60
DNS_MAX_ANSWERS = 8
# The hosts whose plain-HTTP requests are fetched over HTTPS (still only when listed for the site).
HTTP_UPGRADE = frozenset(("version.phpbb.com",))
# The request headers passed on to such a host; every other one stays here.
FORWARD_HEADERS = ("User-Agent", "Accept", "Accept-Encoding", "Accept-Language", "If-Modified-Since", "If-None-Match")
_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
_PATH_RE = re.compile(r"/[!-~]{0,2047}\Z")
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
_ANSWERED = {}            # address -> (listed host, monotonic time it stops counting)
_LOCK = threading.Lock()


def address_ok(text):
    """Whether `text` is an address a site may connect to: global, not mapped, not NAT64, not multicast."""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    if addr.version == 6 and (addr.ipv4_mapped is not None or any(addr in n for n in _NAT64)):
        return False
    return addr.is_global and not addr.is_multicast


def target(request_line, allowed):
    """(host, 443) when `request_line` is a CONNECT to an allowed host on 443, else None."""
    parts = request_line.split(" ")
    if len(parts) != 3 or parts[0] != "CONNECT" or not parts[2].startswith("HTTP/1."):
        return None
    host, sep, port = parts[1].rpartition(":")
    host = host.lower()
    if not sep or port != "443" or not _HOST_RE.match(host) or host not in allowed:
        return None
    return host, 443


def address_target(request_line):
    """The address of a CONNECT to an address on 443 (an IPv6 one in brackets), else None."""
    parts = request_line.split(" ")
    if len(parts) != 3 or parts[0] != "CONNECT" or not parts[2].startswith("HTTP/1."):
        return None
    host, sep, port = parts[1].rpartition(":")
    if not sep or port != "443":
        return None
    try:
        return str(ipaddress.ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host))
    except ValueError:
        return None


def resolve(host, port, getaddrinfo=socket.getaddrinfo):
    """The addresses of `host` to connect to, or [] when any of them is not address_ok (all or nothing)."""
    try:
        infos = getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    addrs = [i[4][0] for i in infos]
    return addrs if addrs and all(address_ok(a) for a in addrs) else []


def remember(host, addrs, now=None):
    """Record that the name service gave `addrs` for `host`, so a CONNECT may name them for ANSWER_SECONDS."""
    until = (time.monotonic() if now is None else now) + ANSWER_SECONDS
    with _LOCK:
        for a in addrs:
            _ANSWERED[a] = (host, until)


def answered_host(addr, now=None):
    """The listed host the name service gave `addr` for, within ANSWER_SECONDS; "" when it gave it for none."""
    now = time.monotonic() if now is None else now
    with _LOCK:
        host, until = _ANSWERED.get(addr, ("", 0))
        return host if now < until else ""


def _pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass  # either side closed or timed out: the tunnel ends
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # already closed


def _read_head(conn):
    """(a client's request head as text, the bytes after it); ("", b"") for none within HEAD_MAX."""
    got = b""
    while b"\r\n\r\n" not in got and len(got) < HEAD_MAX:
        chunk = conn.recv(1024)
        if not chunk:
            return "", b""
        got += chunk
    if b"\r\n\r\n" not in got:
        return "", b""
    head, rest = got.split(b"\r\n\r\n", 1)
    return head.decode("ascii", "replace"), rest


def say(text):
    """One line on stderr (the unit's journal)."""
    try:
        sys.stderr.write("egress: %s\n" % text)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass  # no journal to write to: the answer to the site is unchanged


def connect(addrs, port=443):
    """A connection to the first of `addrs` (all validated) that answers, or None when none does."""
    for addr in addrs:
        try:
            return socket.create_connection((addr, port), timeout=15)
        except OSError as e:
            say("could not connect to %s: %s" % (addr, e.strerror or type(e).__name__))
    return None


def _why(want, addrs):
    if not want:
        return "not an allowed host on 443"
    return "no global address" if not addrs else "no address answered"


def _refuse(conn, line, why, status=b"403 Forbidden"):
    """Answer `status` and say why (the request line's first two words only: the method and its target)."""
    say("refused %s: %s" % (" ".join(line.split(" ")[:2])[:300] or "an empty request", why))
    conn.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


# ── TLS hello: the host a client asks for ────────────────────────────────────────────────────────
def _u16(data, at):
    return struct.unpack("!H", data[at:at + 2])[0]


def _sni_entry(ext):
    """The host name in a server_name extension's body, or ""."""
    at, end = 2, min(len(ext), 2 + _u16(ext, 0))
    while at + 3 <= end:
        kind, size = ext[at], _u16(ext, at + 1)
        if kind == 0:
            return ext[at + 3:at + 3 + size].decode("ascii").lower()
        at += 3 + size
    return ""


def sni(hello):
    """The server name a TLS ClientHello record asks for (lowercase), "" when it is not one or names none."""
    try:
        if hello[0] != 0x16:
            return ""
        body = hello[5:5 + _u16(hello, 3)]
        if body[0] != 1:
            return ""
        at = 4 + 2 + 32                        # the handshake's header, the client's version and its random
        at += 1 + body[at]                     # session id
        at += 2 + _u16(body, at)               # cipher suites
        at += 1 + body[at]                     # compression methods
        end = at + 2 + _u16(body, at)
        at += 2
        while at + 4 <= end:
            kind, size = _u16(body, at), _u16(body, at + 2)
            if kind == 0:
                return _sni_entry(body[at + 4:at + 4 + size])
            at += 4 + size
    except (IndexError, struct.error, UnicodeDecodeError):
        return ""
    return ""


def _read_hello(conn, got):
    """The client's first TLS record (its hello), read on from `got`, at most HELLO_MAX bytes; b"" for none."""
    while len(got) < 5 or len(got) < 5 + _u16(got, 3):
        if len(got) >= HELLO_MAX:
            return b""
        chunk = conn.recv(4096)
        if not chunk:
            return b""
        got += chunk
    return got


# ── the three ways through ───────────────────────────────────────────────────────────────────────
def _tunnel_by_name(conn, line, rest, allowed):
    """A CONNECT to a listed host: the upstream connection, or None (refused and answered)."""
    want = target(line, allowed)
    addrs = resolve(*want) if want else []
    upstream = connect(addrs) if addrs else None
    if upstream is None:
        _refuse(conn, line, _why(want, addrs))
        return None
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    if rest:
        upstream.sendall(rest)
    return upstream


def _tunnel_to_address(conn, line, rest, addr):
    """A CONNECT to an address the name service gave for a listed host, whose hello names that host; else None."""
    host = answered_host(addr) if address_ok(addr) else ""
    if not host:
        _refuse(conn, line, "not an address this proxy's name service gave for an allowed host")
        return None
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    hello = _read_hello(conn, rest)
    asked = sni(hello)
    if asked != host:
        say("closed a tunnel to %s: its TLS hello named %s, not %s" % (addr, asked[:253] or "no host", host))
        return None
    upstream = connect([addr])
    if upstream is not None:
        upstream.sendall(hello)
    return upstream


def _header(lines, name):
    """The value of header `name` (lowercase) among a head's lines, "" when absent."""
    for ln in lines[1:]:
        key, sep, value = ln.partition(":")
        if sep and key.strip().lower() == name:
            return value.strip()
    return ""


def http_target(head, allowed):
    """(method, host, path) of a plain-HTTP GET or HEAD on port 80 to a listed host in HTTP_UPGRADE, else None.

    The target is absolute (`GET http://host/path`, as libcurl sends to a proxy) or a path with a Host header (as
    PHP's own streams do).
    """
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[0] not in ("GET", "HEAD") or not parts[2].startswith("HTTP/1."):
        return None
    if parts[1].startswith("http://"):
        authority, _slash, rest = parts[1][len("http://"):].partition("/")
        path = "/" + rest
    else:
        authority, path = _header(lines, "host"), parts[1]
    host, sep, port = authority.lower().partition(":")
    if (sep and port != "80") or host not in allowed or host not in HTTP_UPGRADE or not _PATH_RE.match(path):
        return None
    return parts[0], host, path


def _upgraded_request(want, lines):
    method, host, path = want
    fwd = ["%s: %s" % (k, _header(lines, k.lower())) for k in FORWARD_HEADERS if _header(lines, k.lower())]
    fwd = [h for h in fwd if not any(c in h for c in "\r\n\x00")]
    return ("\r\n".join(["%s %s HTTP/1.1" % (method, path), "Host: %s" % host] + fwd + ["Connection: close", "", ""])
            .encode("ascii", "replace"))


def _tls(raw, host):
    """`raw` wrapped in TLS 1.2 or later to `host`: its certificate checked against the trusted authorities, and its name.

    OWASP Transport Layer Security Cheat Sheet, "Only Support Strong Protocols": TLS 1.2 and 1.3 only.
    """
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx.wrap_socket(raw, server_hostname=host)


def _fetch_over_https(conn, head, want):
    """Fetch a plain-HTTP request over HTTPS (certificate and name checked) and pass the answer back."""
    addrs = resolve(want[1], 443)
    raw = connect(addrs) if addrs else None
    if raw is None:
        _refuse(conn, head.split("\r\n", 1)[0], "no global address" if not addrs else "no address answered",
                b"502 Bad Gateway")
        return
    try:
        tls = _tls(raw, want[1])
    except (OSError, ValueError) as e:
        raw.close()
        _refuse(conn, head.split("\r\n", 1)[0], "TLS failed: %s" % type(e).__name__, b"502 Bad Gateway")
        return
    try:
        tls.settimeout(IDLE_SECONDS)
        tls.sendall(_upgraded_request(want, head.split("\r\n")))
        while True:
            data = tls.recv(65536)
            if not data:
                break
            conn.sendall(data)
    finally:
        tls.close()


def handle(conn, allowed, slots):
    """Serve one client connection; always closes it and frees its slot."""
    upstream = None
    try:
        conn.settimeout(IDLE_SECONDS)
        head, rest = _read_head(conn)
        line = head.split("\r\n", 1)[0]
        addr = address_target(line)
        fetch = None if line.startswith("CONNECT ") else http_target(head, allowed)
        if fetch:
            _fetch_over_https(conn, head, fetch)
            return
        if addr:
            upstream = _tunnel_to_address(conn, line, rest, addr)
        elif line.startswith("CONNECT "):
            upstream = _tunnel_by_name(conn, line, rest, allowed)
        else:
            _refuse(conn, line, "not a CONNECT to an allowed host on 443")
        if upstream is None:
            return
        upstream.settimeout(IDLE_SECONDS)
        t = threading.Thread(target=_pipe, args=(upstream, conn), daemon=True)
        t.start()
        _pipe(conn, upstream)
        t.join(IDLE_SECONDS)
    except OSError:
        pass  # a client or upstream error ends this connection only
    finally:
        for s in (conn, upstream):
            if s is not None:
                s.close()
        slots.release()


# ── the name service ─────────────────────────────────────────────────────────────────────────────
def dns_question(query):
    """(id, flags, name, type, class, the question's bytes) of a standard query with one question, or None."""
    try:
        qid, flags, count = struct.unpack("!HHH", query[:6])
        if flags & 0xF800 or count != 1:       # a response, or not a standard query, or not one question
            return None
        at, labels = 12, []
        while query[at]:
            size = query[at]
            if size > 63:                      # a compression pointer has no place in a query's one question
                return None
            labels.append(query[at + 1:at + 1 + size])
            at += 1 + size
        qtype, qclass = struct.unpack("!HH", query[at + 1:at + 5])
        return qid, flags, b".".join(labels).decode("ascii").lower(), qtype, qclass, query[12:at + 5]
    except (IndexError, struct.error, UnicodeDecodeError):
        return None


def _records(name, qtype):
    """(rcode, packed addresses) for a question about a listed `name`: its validated global addresses of the type."""
    if qtype not in (1, 28):
        return 0, []
    addrs = resolve(name, 443)
    if not addrs:
        say("could not look up %s: no global address" % name)
        return 2, []
    fam = socket.AF_INET if qtype == 1 else socket.AF_INET6
    mine = [a for a in addrs if (":" in a) == (fam == socket.AF_INET6)][:DNS_MAX_ANSWERS]
    remember(name, mine)
    return 0, [socket.inet_pton(fam, a) for a in mine]


def dns_answer(query, allowed):
    """The reply to a DNS query: a listed host's addresses (A, AAAA), REFUSED for any other name; None to drop it."""
    q = dns_question(query)
    if q is None:
        return None
    qid, flags, name, qtype, qclass, question = q
    rcode, packed = _records(name, qtype) if name in allowed and qclass == 1 else (5, [])
    head = struct.pack("!HHHHHH", qid, 0x8080 | (flags & 0x0100) | rcode, 1, len(packed), 0, 0)
    return head + question + b"".join(struct.pack("!HHHIH", 0xC00C, qtype, 1, DNS_TTL, len(p)) + p for p in packed)


def serve_dns(sock, allowed):
    """Answer DNS queries on `sock` (UDP) until it is closed."""
    while True:
        try:
            query, peer = sock.recvfrom(1500)
        except OSError:
            return
        reply = dns_answer(query, allowed)
        if reply:
            try:
                sock.sendto(reply, peer)
            except OSError:
                pass  # the asker went away: the next query is answered as usual


def _start_dns(port, allowed):
    try:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", port))
        threading.Thread(target=serve_dns, args=(udp, allowed), daemon=True).start()
    except (OSError, RuntimeError) as e:
        say("no name service on 127.0.0.1:%d: %s" % (port, type(e).__name__))


def main(argv):
    """Listen on 127.0.0.1:<port> (the proxy on TCP, the name service on UDP) and serve until killed."""
    if len(argv) < 3 or not argv[1].isdecimal():
        sys.stderr.write(__doc__)
        return 2
    allowed = frozenset(h.lower() for h in argv[2:] if _HOST_RE.match(h.lower()))
    srv = socket.create_server(("127.0.0.1", int(argv[1])))
    _start_dns(int(argv[1]), allowed)
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    while True:
        conn, _peer = srv.accept()
        if not slots.acquire(blocking=False):
            conn.close()
            continue
        try:
            threading.Thread(target=handle, args=(conn, allowed, slots), daemon=True).start()
        except RuntimeError:
            # No thread to be had (the unit's task limit): this connection is closed, the proxy keeps serving.
            conn.close()
            slots.release()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
