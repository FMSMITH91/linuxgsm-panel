"""Part 35 of the unit suite: the debug report's accuracy fixes from the live report's triage (ws5).

Each check here fails on the tree before the fix, and names the line of the live report it holds:
* the email rule took systemd template units (user@1000.service in a cgroup path, getty@tty1) and
  npm package@version for addresses and printed [email];
* installer lines were redacted BEFORE their paths were normalised, so the data, helper and gamedig
  paths read '/[redacted]', a verified commit read 'verified commit [redacted]' and an address lost
  its class; the 'Installer said' block repeated key lines the tail already showed;
* the Privacy footer counted only the name and IP pass, never _redact's [email]/[redacted];
* Tailscale's health messages printed as a bare count, though the text was already read;
* a node whose key expiry is disabled read 'node key expiry not recorded';
* with nothing to verify, the CI gate line read 'ci_state=passing · target ?'; the offered commit
  printed as origin/<branch>'s tip; the announced-commit line could never say 'none';
* loops that sleep before their first pass read 'never completed a pass' at 15 s uptime (and a
  first pass long overdue read like one not due), and the host summary said 'not yet probed'
  with no reason;
* with trust_proxy off, a loopback account other than root sending X-Forwarded-For was refused but
  never counted, so 'Forwarding headers ignored, last hour: none' was not a reading.

And the review of those fixes: install.sh's hold messages ('pinned to, <pin>,', 'this checkout
(<sha>)', 'stays at <sha>:') printed [redacted] for the id; installer lines with a ctx got their URL
userinfo rule by its index in privacy._GENERIC; a health message's domain whose first label the name
pass had replaced ('[host-1].example.net') printed its registrable domain, while a file name
('/etc/resolv.conf') read as [domain]; and a self-hosted control server's generic first label
('login') was replaced across the whole report.

HOW IT RUNS. Every read is stubbed on the module that defines it, through part20's _patch and
_patched (undone at the end of each block); runtime_stats groups and auth's ignored-proxy record
are saved and restored. The privacy map is built in memory (part25's _ctx_with), so nothing is read
from the host's database. The loops are driven with a sleep that raises, and their first-pass
records are also gated by an AST walk of the loop files. Nothing is written outside memory.
"""
import ast as _ast35
import logging as _logging35
import pathlib as _pathlib35
import sys as _sys35
import time as _time35
import traceback as _tb35
from types import SimpleNamespace as _NS35

from flask import Flask as _Flask35

from unit.part01 import SO, check, config, eq
from unit.part20 import _patch, _patched
from unit.part25 import _ctx_with
from panel.core import runtime_stats as _rs35
from panel.ops import tailscale_integration as _ts35
import panel.ops.debug_report as _DR35
from panel.ops.debug_report import _src_tailscale as STS
from panel.ops.debug_report import assemble as AS
from panel.ops.debug_report import config_section as CS
from panel.ops.debug_report import hosts as HS
from panel.ops.debug_report import network as NW
from panel.ops.debug_report import privacy as PV
from panel.ops.debug_report import updates as UP
from panel.ops.debug_report import workers as WK
from panel.ops.debug_report._base import Ctx, Result
from panel.security import auth as _auth35

_REPO35 = _pathlib35.Path(__file__).resolve().parents[2]
_SHA35 = "8139d8bc4f0e11223344556677889900aabbccdd"
_PIN35 = "86843af0bbbb1122334455667788990011223344"


# ── 1. the email rule and systemd template units ───────────────────────────────────────────────
_UNITS35 = ("/user.slice/user-1000.slice/user@1000.service/app.slice/linuxgsm-panel.service",
            "Started getty@tty1.service - Getty on tty1.", "Started openvpn@server.service.",
            "Reached getty@tty1.target", "No matching version found for gamedig@5.3.3",
            "inflight@1.0.6: deprecated", "gamedig@5.0.0-beta.2",
            "dbus-:1.2-org.freedesktop.systemd1@0.service")
_ADDRS35 = (("someone@example.com", "[email]"), ("a.b@mail.example.services", "[email]"),
            ("bob@host.service.example.com", "[email]"), ("mail alice@example.com.", "mail [email]"),
            ("acct@203.0.113.5", "[email]"), ("a@b.service@c.com", "a@[email]"),
            ("x@1.service then bob@example.com", "x@1.service then [email]"))


def _p35_units():
    ctx, _st = _ctx_with()
    kept = {t: (SO._redact(t), PV.scrub(ctx, t)) for t in _UNITS35}
    check("email rule: a systemd template unit (user@1000.service in a cgroup path, getty@tty1, "
          "a trailing dot, .target) and a package@version are not addresses, in _redact and in "
          "the report's privacy pass",
          all(a == t and b == t for t, (a, b) in kept.items()),
          repr({t: v for t, v in kept.items() if v != (t, t)}))
    got = [SO._redact(t) for t, _w in _ADDRS35]
    eq("email rule: ...while an address still is, at a .services domain, a unit-looking label "
       "inside a domain, a dotted quad, and one glued after (or following) a kept unit",
       got, [w for _t, w in _ADDRS35])


# ── 2. installer lines: paths before _redact, the installer's own commit ids ───────────────────
def _installer_lines35(data):
    return {
        "backup": ("→ %s/.backups/20261003-084009" % data, "<data>/.backups/20261003-084009"),
        "helper": ("  helper installed at /usr/local/lib/linuxgsm-panel/panel-helper",
                   "helper installed at <panel-lib>/panel-helper"),
        "dbm": ("running /usr/local/lib/linuxgsm-panel/db_maintenance.py",
                "<panel-lib>/db_maintenance.py"),
        "gamedig": ("gamedig: /usr/local/lib/linuxgsm-panel/gamedig/current/node_modules/.bin/gamedig",
                    "<gamedig>/current/node_modules/.bin/gamedig"),
        "pin": ("  Updating to verified commit %s" % _SHA35, "Updating to verified commit 8139d8bc4f0e"),
        "stay": ("  Keeping %s: it is on main and already contains the verified commit %s"
                 % (_SHA35, _PIN35), "Keeping 8139d8bc4f0e: it is on main and already contains the "
                                     "verified commit 86843af0bbbb"),
        "ip": ("  Panel: https://9.9.9.9:5000 (and https://127.0.0.1:5000 here)",
               "https://[ip:public]:5000 (and https://127.0.0.1:5000 here)"),
    }


def _p35_installer_paths():
    ctx, _st = _ctx_with(("zephyrhost7731", "host", 1))
    data = "/home/zephyracct/linuxgsm-panel/data"           # the live per-user layout (31 chars)
    with _patched():
        _patch(config, "DATA_DIR", _pathlib35.Path(data))
        cases = _installer_lines35(data)
        got = {k: UP.clean_line(line, "canonical", ctx) for k, (line, _w) in cases.items()}
        secret = UP.clean_line("token %s/AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENG/bPxRfiCYEXAMPLEKEY"
                               % data, "canonical", ctx)
    bad = {k: got[k] for k, (_l, want) in cases.items() if want not in got[k]}
    check("installer lines: the data, helper and gamedig paths print as <data>, <panel-lib> and "
          "<gamedig>, a verified commit as 12 characters, an address by its class, loopback kept",
          not bad and not any("[redacted]" in v for v in got.values()), repr(bad or got))
    check("installer lines: ...and a slash-split secret right after <data>/ is still redacted "
          "(no hold on the path after a normalised token)",
          "AKIA" not in secret and "wJalr" not in secret and "[redacted]" in secret, secret)


def _p35_installer_musts():
    ctx, _st = _ctx_with(("zephyrhost7731", "host", 1))
    musts = {"b64": "key qZ3vT8rW1yX5uA9sD2fG7hJ4kL6mN0pQ end",
             "hex": "sha 0123456789abcdef0123456789abcdef01234567 elsewhere",
             "split": "x abcdefghijklmn-zephyrhost7731-opqrstuvwxyz0123456 y"}
    out = {k: UP.clean_line(v, "canonical", ctx) for k, v in musts.items()}
    check("installer lines: a 40-character token, a 40-hex value outside the installer's own "
          "messages, and a long token holding a known name are each one [redacted] (_redact runs "
          "before the name pass, so the name cannot split the token into short fragments)",
          all("[redacted]" in v for v in out.values()) and "abcdefghijklmn" not in out["split"]
          and "0123456789abcdef" not in out["hex"] and "qZ3vT8" not in out["b64"], repr(out))
    eq("installer lines: without the report's ctx the old reduction stands ([userinfo], [ip])",
       UP.clean_line("fetch https://bob:pw@example.org/x from 9.9.9.9"),
       "fetch https://[userinfo]@example.org/x from [ip]")


def _installer_ids35():
    """install.sh's hold messages (install.sh:727, 849, 850, 853), each naming a full commit id."""
    return {
        "sideways": ("[!] The commit this update is pinned to, %s, is on main's first-parent line, "
                     "but it neither contains this checkout (%s) nor is contained by it" % (_PIN35, _SHA35),
                     "pinned to, 86843af0bbbb, is on main's first-parent line, but it neither contains "
                     "this checkout (8139d8bc4f0e)"),
        "stays": ("[!] This checkout stays at %s: moving to the pin would drop commits it has." % _SHA35,
                  "This checkout stays at 8139d8bc4f0e: moving to the pin"),
        "hold": ("[!] This checkout stays at %s: the update does not fall back to main's tip, which "
                 "nothing verified." % _SHA35, "stays at 8139d8bc4f0e: the update does not fall back"),
        "unverified": ("[!] The commit this update is pinned to, %s, is not on main's first-parent "
                       "line here, so it is not verified." % _PIN35, "pinned to, 86843af0bbbb, is not on"),
        "error": ("     checkout (%s) is not on main to stay at. The update does not" % _SHA35,
                  "checkout (8139d8bc4f0e) is not on main to stay at"),
    }


def _p35_installer_ids():
    ctx, _st = _ctx_with()
    got = {k: UP.clean_line(line, "canonical", ctx) for k, (line, _w) in _installer_ids35().items()}
    bad = {k: got[k] for k, (_l, want) in _installer_ids35().items() if want not in got[k]}
    check("installer lines: every full commit id install.sh's hold messages print ('pinned to, "
          "<pin>,', 'this checkout (<sha>)', 'stays at <sha>:') is cut to 12 characters, never "
          "[redacted]", not bad and not any("[redacted]" in v for v in got.values()), repr(bad or got))


def _p35_userinfo_ctx():
    ctx, _st = _ctx_with()
    out = UP.clean_line("fetch https://bob:tok3n@github.com/x.git", "canonical", ctx)
    check("installer lines: with the report's ctx, URL userinfo is one [redacted] before _redact's "
          "email rule runs (never 'https://bob:[email]/'), so the user name does not print",
          "https://[redacted]@github.com/x.git" in out and "bob" not in out and "tok3n" not in out,
          out)


def _tail35(lines, ctx):
    upd = {"exists": True, "exit_code": 0, "lines": lines}
    res = Result()
    UP._tail_lines(res, upd, "canonical", ctx)
    text = "\n".join(res.lines)
    return text.split("```", 1)[0], text


def _p35_installer_said():
    ctx, _st = _ctx_with()
    pip = ["  Collecting package%02d" % i for i in range(30)]
    said, _text = _tail35(["  Updating to verified commit %s" % _SHA35] + pip
                          + ["[!] a late warning", "✓ Code updated (abc1234 → 8139d8b)"], ctx)
    check("installer said: a key line the printed tail already shows is not repeated above it; one "
          "pushed out of the tail is kept, and a warning is always kept",
          "Updating to verified commit 8139d8bc4f0e" in said and "[!] a late warning" in said
          and "Code updated" not in said, said)


# ── 3. the Privacy footer counts every replacement ─────────────────────────────────────────────
def _redacted_line35(ctx):
    return next((ln for ln in PV.footer(ctx) if ln.startswith("- **Redacted**")), "")


def _p35_footer_counts():
    ctx, _st = _ctx_with()
    text = ("unit user@1000.service; mail someone@example.com; token "
            "qZ3vT8rW1yX5uA9sD2fG7hJ4kL6mN0pQ; password=hunter2xyz; fetch https://bob:pw@example.org/x")
    out = PV.scrub(ctx, text)
    PV.scrub(ctx, text)                                   # the summary and the report each scrub
    PV.scrub(ctx, out)               # and scrubbed text is scrubbed again (installer lines, sections)
    red = _redacted_line35(ctx)
    pseud = next((ln for ln in PV.footer(ctx) if ln.startswith("- **Pseudonymised**")), "")
    check("privacy footer: _redact's replacements are counted under Redacted, as distinct values "
          "(a second pass, or one over the first's own markers, counts nothing again), never under "
          "Pseudonymised",
          all(w in red for w in ("1 email-shaped string;", "1 long token;", "1 key=value secret;",
                                 "1 URL credential or login link")) and "email" not in pseud, red)


def _p35_footer_installer():
    ctx, _st = _ctx_with()
    data = "/home/zephyracct/linuxgsm-panel/data"
    lines = ["  Updating to verified commit %s" % _SHA35, "→ %s/.backups/20261003-084009" % data,
             "  Panel: https://9.9.9.9:5000", "  key qZ3vT8rW1yX5uA9sD2fG7hJ4kL6mN0pQ"]
    with _patched():
        _patch(config, "DATA_DIR", _pathlib35.Path(data))
        _said, text = _tail35(lines, ctx)
    foot = "\n".join(PV.footer(ctx))
    check("privacy footer: installer lines through the updates section are counted too (the IP by "
          "class, the long token), and print the <data> path the footer promises",
          "1 IPs (1 public)" in foot and "1 long token" in foot and "<data>/.backups/" in text
          and "<gamedig>" in foot, foot + "\n" + text)


# ── 4. Tailscale: health messages, key expiry, the control host ─────────────────────────────────
_LONGX35 = "x " * 75


def _tinfo35(status=None, prefs=None, version="1.102.4"):
    ti = _ts35.TailscaleInfo(installed=True, running=True, backend_state="Running", version=version,
                             hostname="zephyrbox7731", dns_name="zephyrbox7731.tail7731cd.ts.net",
                             tailscale_ips=["100.77.35.1"])
    ti.status_json, ti.prefs_json = status, prefs
    return STS.as_dict(ti)


def _health_v35():
    health = ["Some peers are advertising routes but --accept-routes is false",
              "node zephyrbox7731 owned by alicezz7731@example.com",
              "likely intercepted connection; certificate is self-signed by CN=p,O=Zephyr Holdings",
              "connection to derp7731.zephyr-family.net failed:\n   dial tcp 9.9.9.9:443: timeout",
              _LONGX35 + "Alice Quokkason is logged out", "six", "seven"]
    status = {"BackendState": "Running", "Health": health,
              "Self": {"HostName": "zephyrbox7731", "InNetworkMap": True,
                       "KeyExpiry": "2099-01-01T00:00:00Z"},
              "User": {"1": {"LoginName": "alicezz7731@example.com",
                             "DisplayName": "Alice Quokkason"}}}
    return _tinfo35(status, {"OperatorUser": "nobody"})


def _p35_health():
    ctx, _st = _ctx_with()
    v = _health_v35()
    res = Result()
    with _patched():
        _patch(NW, "_load_cfg", lambda: ({"port": 5000}, True))
        NW._tailscale_lines(ctx, res, {}, ("ok", ("ok", v)))
    PV.map_tailscale(ctx, v)                 # what the assembler's finish() maps, then its pass
    final = PV.scrub(ctx, "\n".join(res.lines))
    _health_checks35(final, [ln for ln in res.lines if ln.startswith("  - health: ")], res)


def _health_checks35(final, shown, res):
    low = final.lower()
    check("tailscale health: each message prints on its own line under the count, plain text "
          "verbatim, with '+N more' past five",
          "health warnings 7" in final and len(shown) == 6 and shown[-1] == "  - health: +2 more"
          and "  - health: Some peers are advertising routes but --accept-routes is false" in final
          and not any("\n" in ln for ln in shown), final)
    check("tailscale health: ...pseudonymised: no node or login name, no self-hosted domain, no "
          "certificate issuer, an address by class, and a two-word display name at the cut never "
          "leaves a fragment",
          not any(w in low for w in ("zephyrbox", "alice", "quokkason", "zephyr-family", "holdings",
                                     "9.9.9.9")) and "[ip:public]" in final
          and "[domain]" in final, final)
    check("tailscale health: a non-empty list raises no finding (Health carries no severity)",
          not any("health" in f["text"].lower() for f in res.findings), repr(res.findings))


def _p35_health_domains():
    ctx, _st = _ctx_with(("zephyrhost7731", "host", 1))
    health = [("TLS handshake with zephyrhost7731.smithfam7731.net:443 failed: x509: certificate "
               "signed by unknown authority"),
              "dial tcp: lookup derp1.zephyrbox7731.quokkanet7731.org: no such host",
              ("Linux DNS config not ideal. /etc/resolv.conf overwritten. See "
               "https://tailscale.com/s/dns-fight")]
    v = _tinfo35({"BackendState": "Running", "Health": health,
                  "Self": {"HostName": "zephyrbox7731", "InNetworkMap": True}}, {})
    res = Result()
    with _patched():
        _patch(NW, "_load_cfg", lambda: ({"port": 5000}, True))
        NW._tailscale_lines(ctx, res, {}, ("ok", ("ok", v)))
    final = PV.scrub(ctx, "\n".join(res.lines))
    low = final.lower()
    check("tailscale health: a self-hosted domain whose first (or a middle) label the name pass "
          "already replaced is still [domain] ('[host-1].<domain>': a relay named after the panel "
          "host)",
          "smithfam7731" not in low and "quokkanet7731" not in low
          and "TLS handshake with [domain]:443 failed" in final
          and "lookup [domain]: no such host" in final, final)
    check("tailscale health: ...while a file path and Tailscale's own links print verbatim "
          "(/etc/resolv.conf, https://tailscale.com/s/dns-fight)",
          "  - health: Linux DNS config not ideal. /etc/resolv.conf overwritten. See "
          "https://tailscale.com/s/dns-fight" in final, final)


def _p35_health_footer():
    """The VPS proof of #393: the footer said 'Redacted: nothing' above both health markers."""
    ctx, _st = _ctx_with()
    health = [("Linux DNS config not ideal. /etc/resolv.conf overwritten. See "
               "https://tailscale.com/s/dns-fight"),
              ("TLS handshake with panel7731.corp7731.example:443 failed: likely intercepted "
               "connection; certificate is self-signed by Corp7731 Inspection CA"),
              "dial tcp: lookup derp1.relay7731.example: no such host"]
    v = _tinfo35({"BackendState": "Running", "Health": health,
                  "Self": {"HostName": "zephyrbox7731", "InNetworkMap": True}}, {})
    res = Result()
    with _patched():
        _patch(NW, "_load_cfg", lambda: ({"port": 5000}, True))
        NW._tailscale_lines(ctx, res, {}, ("ok", ("ok", v)))
    final = PV.scrub(ctx, "\n".join(res.lines))
    foot = next((ln for ln in PV.footer(ctx) if ln.startswith("- **Redacted**")), "")
    check("privacy footer: the Tailscale health text's own [domain] and [issuer withheld] are "
          "counted under Redacted, each distinct value once; it said 'nothing' above them",
          "self-signed by [issuer withheld]" in final and final.count("[domain]") == 2
          and foot.endswith("characters): 2 Tailscale health-message domains; 1 Tailscale "
                            "health-message certificate issuer."), repr((foot, final)))


# tailscaled's Tailscale SSH line from the test VPS's journal (the proof of #393), the account
# changed from root to one the report does not know, both addresses synthetic (100.64.0.x), and a
# second connection to a known host.
_SSH_LINE35 = ("Sep 26 19:28:03 h tailscaled[1010]: handling conn: 100.64.0.11:32914->"
               "quokka7731@100.64.0.10:22; ->root@100.64.0.10:22; "
               "->quokka7731@zephyrhost7731:22")


def _p35_account_at_address():
    """'name@<IPv4>' printed the name: the IP rule made it 'name@[ip:tailnet]' before _redact."""
    ctx, _st = _ctx_with(("zephyrhost7731", "host", 1))
    out = PV.scrub(ctx, _SSH_LINE35)
    later = PV.scrub(ctx, "a later section naming quokka7731 on its own")
    pseud = next((ln for ln in PV.footer(ctx) if ln.startswith("- **Pseudonymised**")), "")
    check("privacy: an account before an address (name@<IPv4>, already [ip:tailnet] when the email "
          "rule runs) or before a known host is pseudonymised as an OS account, the same token "
          "everywhere; root is kept, as everywhere in the report",
          "quokka7731" not in out + later
          and out.endswith("->[account-1]@[ip:tailnet]:22; ->root@[ip:tailnet]:22; "
                           "->[account-1]@[host-1]:22")
          and later == "a later section naming [account-1] on its own"
          and "1 OS or SSH account" in pseud, repr((out, later, pseud)))


# The name in plain text BEFORE its 'name@<IPv4>': the name pass had run when the account rule
# mapped it, so the plain one printed beside its own token and linked the two.
_SSH_TWO35 = ("Sep 26 19:28:01 h sshd[901]: Accepted publickey for quokka7731 from 100.64.0.11\n"
              "Sep 26 19:28:03 h tailscaled[1010]: handling conn: ->quokka7731@100.64.0.10:22")
_SECS35 = (("header", "Header", "header", "worker", "header"),
           ("brief", "Brief", "m", "worker", "summary"),
           ("logs", "Logs", "m", "worker", "full"))


def _p35_account_at_order():
    """Every mention of an account the pass maps from 'name@<address>' is its token, in order."""
    ctx, _st = _ctx_with()
    out = PV.scrub(ctx, _SSH_TWO35)
    check("privacy: an account mapped from 'name@<IPv4>' is its token in the SAME text's earlier "
          "plain mention too, not left beside its token",
          "quokka7731" not in out
          and "Accepted publickey for [account-1] from [ip:tailnet]\n" in out
          and out.endswith("handling conn: ->[account-1]@[ip:tailnet]:22"), out)
    ctx, _st = _ctx_with()
    out = PV.scrub(ctx, "mail quokka7731@corp7731.example; key abcdefghijkl-quokka7731-opqrstuvwx"
                        "yz0123 ->quokka7731@100.64.0.10:22")
    check("privacy: ...and those mentions are replaced AFTER the email and long-token rules, so an "
          "address or a long token holding the name is still redacted whole, not split around a "
          "token into a printed domain or printed fragments",
          out == "mail [email]; key [redacted] ->[account-1]@[ip:tailnet]:22", out)
    ctx, st = _ctx_with()
    st.ts_done = True                        # finish() reads no Tailscale status here
    results = {"header": ("ok", 0.01, Result(lines=["- **Generated**: now"])),
               "brief": ("ok", 0.01, Result(lines=["- quokka7731 signed in over Tailscale SSH"])),
               "logs": ("ok", 0.01,
                        Result(lines=["- handling conn: ->quokka7731@100.64.0.10:22"]))}
    with _patched():
        _patch(_DR35, "SECTIONS", _SECS35)
        _patch(AS, "_filename", lambda _ctx: "r.md")
        _patch(SO, "_github_issues_url", lambda: "https://example.invalid/issues/new")
        rep = AS.assemble(ctx, results)
    check("privacy: ...and in the summary, when only the full report holds 'name@<address>': the "
          "summary was scrubbed first, before the report's pass had mapped the account",
          "quokka7731" not in rep["summary"] + rep["report"] + rep["issue_body"]
          and "- [account-1] signed in over Tailscale SSH" in rep["summary"],
          repr((rep["summary"][-300:], rep["report"][-300:])))


def _p35_token_email():
    """A known name in an address: the name pass made it a token before _redact's email rule."""
    ctx, _st = _ctx_with(("quokka7731", "account", None), ("wombat7731", "user", 4),
                         ("zephyrhost7731", "host", 1))
    out = PV.scrub(ctx, "mail quokka7731@corp7731.example, wombat7731@mail.corp7731.example.; unit "
                        "quokka7731@1000.service; pkg quokka7731@5.3.3")
    foot = next((ln for ln in PV.footer(ctx) if ln.startswith("- **Redacted**")), "")
    check("privacy: an address whose local part is a known name (an OS account, a panel user) is "
          "[email], not '[account-1]@<its domain>' with the domain printed; a unit instance and a "
          "package@version after a known name are kept, as for any name; the footer counts both",
          out == "mail [email], [email]; unit [account-1]@1000.service; pkg [account-1]@5.3.3"
          and foot.endswith("characters): 2 email-shaped strings."), repr((out, foot)))
    alone = PV.scrub(ctx, "mail root@zephyrhost7731.other7731.example")
    out = PV.scrub(ctx, "quokka7731@zephyrhost7731.other7731.example; ssh ->quokka7731@zephyrhost"
                        "7731:22; https://bob:tok7731@zephyrhost7731.other7731.example/x")
    check("privacy: ...and so is one whose domain's first label is a known host's name ('root@"
          "[host-1].other.example' printed root and the domain), while a host with no domain after "
          "it is not an address, and URL userinfo's own [redacted] stands for no name",
          (alone, out) == ("mail [email]", "[email]; ssh ->[account-1]@[host-1]:22; https://"
                                           "[redacted]@[host-1].other7731.example/x"),
          repr((alone, out)))


def _p35_account_shape():
    """Only an account-shaped word before '@<address>' is taken for an account."""
    ctx, _st = _ctx_with()
    first = PV.scrub(ctx, "peer 2026@10.0.0.1 ok")
    later = PV.scrub(ctx, "Report generated 2026-10-03 13:00 UTC")
    ctx2, _st2 = _ctx_with(("alice", "account", None))
    glued = PV.scrub(ctx2, "alice.smith@100.64.0.10 alice_smith@100.64.0.11")
    after = PV.scrub(ctx2, "see .smith, _smith and smith")
    check("privacy: a word that cannot be an account name (a year before '@<address>') is not "
          "mapped as one, so every date in the report keeps its year; nor is a fragment glued to a "
          "token ('[account-1].smith@', '[account-1]_smith@')",
          (first, later, glued, after)
          == ("peer 2026@[ip:private] ok", "Report generated 2026-10-03 13:00 UTC",
              "[account-1].smith@[ip:tailnet] [account-1]_smith@[ip:tailnet]",
              "see .smith, _smith and smith"),
          repr((first, later, glued, after)))


def _p35_control_host():
    own = _tinfo35({"Self": {}}, {"ControlURL": "https://controlplane.tailscale.com"})
    hosted = _tinfo35({"Self": {}}, {"ControlURL": "https://hs.zephyr7731.example:443"})
    ctx, st = _ctx_with()
    PV._names_tailscale(hosted, st)
    out = PV.scrub(ctx, "dial hs.zephyr7731.example failed; controlplane.tailscale.com ok")
    check("tailscale: a self-hosted control server's host is mapped (it names the operator); "
          "Tailscale's own is not",
          own.get("control_host") is None and hosted.get("control_host") == "hs.zephyr7731.example"
          and "zephyr7731" not in out and "controlplane.tailscale.com ok" in out, out)
    ctx, st = _ctx_with()
    PV._names_tailscale(_tinfo35({"Self": {}}, {"ControlURL": "https://login.zephyr7731.example"}), st)
    out = PV.scrub(ctx, "Login throttle: 0 · last login 3 m ago; dial login.zephyr7731.example failed")
    check("tailscale: ...as its whole name only: a generic first label (https://login.<domain>) "
          "is not replaced across the report ('Login throttle', 'last login' survive)",
          out.startswith("Login throttle: 0 · last login 3 m ago; dial ") and "zephyr7731" not in out,
          out)


def _p35_key_expiry():
    shapes = {
        "disabled": ({"BackendState": "Running", "Self": {"InNetworkMap": True,
                                                          "Tags": ["tag:server"]}}, "1.102.4"),
        "needslogin": ({"BackendState": "NeedsLogin", "Self": {"OS": "linux", "Online": False}},
                       "1.102.4"),
        "old": ({"BackendState": "Running", "Self": {"InNetworkMap": True}}, "1.34.0"),
        "expires": ({"Self": {"InNetworkMap": True, "KeyExpiry": "2099-01-01T00:00:00Z"}},
                    "1.102.4"),
        "none": (None, "1.102.4"),
    }
    heads = {k: NW._ts_head(_tinfo35(s, None, ver)) for k, (s, ver) in shapes.items()}
    check("tailscale key expiry: a node in the network map with no KeyExpiry reads 'disabled' (a "
          "tagged node, or expiry turned off)",
          "node key expiry disabled (tagged node or expiry turned off)" in heads["disabled"],
          heads["disabled"])
    check("tailscale key expiry: ...never with no netmap (NeedsLogin builds Self without it), nor "
          "on a Tailscale before 1.36 (no such field); an expiry and no status as before",
          "unknown (not in the network map)" in heads["needslogin"]
          and "unknown (this Tailscale version does not report it)" in heads["old"]
          and "node key expires in" in heads["expires"]
          and "node key expiry not recorded" in heads["none"]
          and not any("disabled" in heads[k] for k in ("needslogin", "old", "expires", "none")),
          repr(heads))


# ── 5. updates: the CI gate line, the offered commit, the announced commit ──────────────────────
_TIP35 = "25dbe36" + "0" * 33


def _status35(data):
    res = Result()
    UP._status_lines(data, res)
    return "\n".join(res.lines)


def _p35_ci_gate():
    base = {"branch": "main", "current_sha": "abc1234", "fetched": True, "update_available": False}
    shapes = {
        "current": dict(base, remote_sha="abc1234", ci_state="passing", behind=0),
        "ahead": dict(base, current_sha="784988a", remote_sha="3af77a4", ci_state="passing", behind=0),
        "nofetch": {"git": True, "fetched": False, "update_available": False,
                    "current_sha": "abc1234", "branch": "main"},
        "tip": dict(base, remote_sha="3af77a4", ci_state="pending", behind=1, behind_tip=1,
                    target_sha=_TIP35),
        "offered": dict(base, update_available=True, remote_sha="25dbe36", ci_state="passing",
                        behind=2, behind_tip=3, newer_unverified=1, docs_only=False,
                        target_sha=_TIP35),
        "failing": dict(base, remote_sha="def5678", behind=3, behind_tip=3, ci_state="failing",
                        target_sha="d" * 40, docs_only=False),
    }
    t = {k: _status35(v) for k, v in shapes.items()}
    check("updates CI gate: not behind is 'not consulted', never 'ci_state=passing · target ?', and "
          "not 'the tip' (behind 0 covers a checkout ahead of origin too)",
          all("not consulted: HEAD is not behind origin/main, nothing newer to verify" in t[k]
              and "target ?" not in t[k] and "ci_state=" not in t[k] and "is the tip" not in t[k]
              for k in ("current", "ahead")), t["current"] + "\n" + t["ahead"])
    check("updates CI gate: a check that never got that far says so, not 'unverified tip ?'",
          "not consulted (the check did not get that far)" in t["nofetch"]
          and "?" not in t["nofetch"].split("**CI gate**", 1)[1], t["nofetch"])
    check("updates CI gate: an unverified tip is named as one, and a key the status lacks is n/a",
          "ci_state=pending · newest unverified tip 25dbe36 · newer_unverified n/a · docs_only: n/a"
          in t["tip"], t["tip"])
    check("updates CI gate: the offered commit is not printed as origin/main's tip while newer "
          "commits are still verifying",
          "origin/main 25dbe36" not in t["offered"]
          and "offered 25dbe36 (1 newer on origin/main, not yet verified)" in t["offered"]
          and "ci_state=passing · target 25dbe36 · newer_unverified 1 · docs_only: no" in t["offered"],
          t["offered"])
    check("updates CI gate: a gated status reads as before (ci_state, target, behind)",
          "ci_state=failing · newest unverified tip ddddddd" in t["failing"] and "behind 3" in t["failing"],
          t["failing"])


def _p35_announced():
    from panel.routes import os_updates as _osu35
    store = {}
    with _patched():
        _patch(config, "load_config", lambda: dict(store))
        _patch(_osu35, "load_config", lambda: dict(store))
        _patch(_osu35, "update_config", lambda m: m(store))
        unset = UP._announced()
        store["panel_update_announced"] = _TIP35
        full = UP._announced()
        _osu35._update_tick(None, {"update_available": False, "fetched": True, "behind": 0},
                            _TIP35)   # the writer: "" for none
        written = (store.get("panel_update_announced"), UP._announced())
        store["panel_update_announced"] = "garbage"
        bad = UP._announced()
        store["panel_update_announced"] = ""
        _patch(SO, "_update_cache", {"ts": _time35.time(), "data": {
            "update_available": False, "branch": "main", "current_sha": "abc1234",
            "remote_sha": "abc1234", "ci_state": "passing", "behind": 0}})
        _patch(SO, "_update_in_progress", lambda: False)
        res = Result()
        UP._cache_lines(res)
    eq("updates: the announced commit reads 'none' unset and once the update check wrote '' for "
       "it; a commit as 7; '?' only for a value that is not one",
       (unset, full, written, bad), ("none", "25dbe36", ("", "none"), "?"))
    check("updates: ...and the rendered line says so",
          "- **Last 'update available' notification**: none" in res.lines, repr(res.lines))


# ── 6. workers: a first pass not yet due, from the loop's own record ────────────────────────────
class _Stop35(Exception):
    """Raised by a fake sleep to end a loop at its first sleep."""


def _groups35(fn):
    saved = {g: _rs35._GROUPS.get(g) for g in ("heartbeat", "loop_start")}
    try:
        return fn()
    finally:
        for g, v in saved.items():
            if v is None:
                _rs35._GROUPS.pop(g, None)
            else:
                _rs35._GROUPS[g] = v


def _workers35():
    now = _time35.time()
    _rs35._GROUPS["heartbeat"] = {}
    _rs35._GROUPS["loop_start"] = {"monitor": (now, 60), "update-check": (now - 300, 30)}
    with _patched():
        _patch(WK, "threads_by_name", lambda: {})
        res = WK.section_workers(Ctx())
    lines = {ln.split(":", 1)[0][2:]: ln for ln in res.lines if ln.startswith("- ")}
    check("workers: a loop whose first pass is not due yet says so, with when (live: eight loops "
          "read 'never completed a pass' at 15 s uptime)",
          "first pass not due yet (due in" in lines.get("monitor", "")
          and "never completed" not in lines.get("monitor", ""), repr(lines.get("monitor")))
    check("workers: ...one whose first pass was due long ago says when it was due, not just the "
          "cadence; a loop with no delay reads as before",
          "the first was due 30 s after the loop started, 4 m ago" in lines.get("update-check", "")
          and "every 30 m" not in lines.get("update-check", "")
          and "never completed a pass since start (" in lines.get("player-counts", ""),
          repr((lines.get("update-check"), lines.get("player-counts"))))


def _hosts35():
    now = _time35.time()
    _rs35._GROUPS["heartbeat"] = {}
    _rs35._GROUPS["loop_start"] = {"monitor": (now, 60)}
    ctx = Ctx()
    ctx._memo["b4.host_cols"] = (True, [{"id": 1, "transport": "local"}])
    with _patched():
        _patch(HS, "monitor_map", lambda name: {})
        res = Result()
        HS._brief_hosts(ctx, res)
        _rs35._GROUPS["heartbeat"] = {"monitor": {"at": now, "cadence": 60, "passes": 1}}
        later = Result()
        HS._brief_hosts(ctx, later)
    check("hosts: 'not yet probed' says the monitor has completed no pass, and when its first is "
          "due; once the monitor has passed, a host added since needs no note",
          "1 not yet probed (the monitor has completed no pass yet: first pass due in" in res.lines[0]
          and later.lines[0].endswith("1 not yet probed"), repr((res.lines, later.lines)))


def _update_cold35():
    _rs35._GROUPS["loop_start"] = {"update-check": (_time35.time(), 30)}
    with _patched():
        _patch(SO, "_update_cache", {"ts": 0.0, "data": None})
        res = Result()
        UP._cache_lines(res)
    check("updates: a status not computed yet says when the update check's first pass is due, "
          "from its own record (no second copy of its 30 s delay)",
          "not computed since the panel started; update check: first pass due in" in res.lines[0]
          and "after boot" not in res.lines[0], repr(res.lines))


def _p35_workers():
    for fn in (_workers35, _hosts35, _update_cold35):
        _groups35(fn)


def _drive35(owner, fn):
    def _sleep(_s):
        raise _Stop35()
    _rs35._GROUPS["loop_start"] = {}
    with _patched():
        _patch(owner, "time", _NS35(time=_time35.time, monotonic=_time35.monotonic, sleep=_sleep))
        try:
            fn()
        except _Stop35:
            pass  # the stub ends the loop by raising this
    return dict(_rs35._GROUPS.get("loop_start") or {})


def _p35_loops_record():
    from panel.services import host_reboot as _hr35
    app_mod = _sys35.modules["app"]
    got = _groups35(lambda: (_drive35(app_mod, lambda: app_mod._monitor_watch(None)),
                             _drive35(_hr35, lambda: _hr35.reboot_when_empty_watch(None)),
                             _drive35(app_mod, lambda: app_mod._autoblock_watch(None)),
                             _drive35(_hr35, lambda: _hr35.host_reboot_worker(None))))
    check("loops: the monitor, reboot-when-empty, autoblock and host-reboot loops record their "
          "first pass's delay BEFORE they sleep",
          [{k: v[1] for k, v in g.items()} for g in got]
          == [{"monitor": 60}, {"reboot-when-empty": 60}, {"autoblock": 3600},
              {"host-reboot": 15}], repr(got))


# app.py and every module under panel/ (review 1107: a fixed list missed #483's wipe sweep in
# panel/routes/wipe_schedule.py). The same files part23's beat gate reads (review 1012d: _shared.py
# was left out here, so a loop there that slept before its first pass would have gone unread).
# panel/install/app.py is under panel/.
_LOOP_FILES35 = tuple(sorted(p.relative_to(_REPO35).as_posix()
                             for p in (_REPO35 / "panel").rglob("*.py")))
from unit.part23 import _LOOP_FILES23  # noqa: E402
check("loops: the first-pass gate reads every file part23's beat gate reads",
      set(_LOOP_FILES35) == set(_LOOP_FILES23), repr(sorted(set(_LOOP_FILES23) ^ set(_LOOP_FILES35))))


def _call_name35(node):
    if isinstance(node, _ast35.Expr) and isinstance(node.value, _ast35.Call):
        f = node.value.func
        return getattr(f, "attr", None) or getattr(f, "id", None)
    return None


def _branch_sleep35(stmt):
    """The sleep an if's or a for's body (or else) starts with, or None.

    Such a branch or loop may sleep before the first pass: `if x: time.sleep(30)` read as none
    (review 1017b). Otherwise it is work, as before.
    """
    return next((_s for _s in (_first_sleep35(stmt.body), _first_sleep35(stmt.orelse)) if _s is not None), None)


def _r32d_guard_only35(stmt):
    """Is `stmt` an if whose every branch, down its elif chain, ends by leaving or does nothing?

    Leaving is a return, break, continue or raise as the branch's LAST statement, so a guard that logs
    before it leaves, or an `if … elif …` chain of leaves, is still a guard (review 1022a: each read as
    work, and the sleep after it as no sleep before the first pass). Only an if is a guard.
    """
    return isinstance(stmt, _ast35.If) and _r34d_branch_leaves35(stmt.body) and _r34d_branch_leaves35(stmt.orelse)


def _r34d_branch_leaves35(body):
    """Does branch `body` end by leaving (return, break, continue, raise), or do nothing (empty, only pass)?"""
    if all(isinstance(_s, _ast35.Pass) for _s in body):
        return True
    if isinstance(body[-1], _ast35.If):         # an elif: each of its own branches must
        return _r32d_guard_only35(body[-1])
    return isinstance(body[-1], (_ast35.Return, _ast35.Break, _ast35.Continue, _ast35.Raise))


def _first_sleep35(body):
    """The delay node of the sleep a body starts with (or a while whose body does), or None.

    "Starts with" past any plain assignments and imports ahead of it (review 1011d): the first
    statement alone was read, so `last = None; time.sleep(30)` slept before its first pass unseen.
    """
    return _r35d_scan35(body)[0]


def _r35d_scan35(body):
    """(the delay node _first_sleep35 answers, whether the scan stopped: at that sleep or at work).

    Not stopped: `body` ran out holding only setup, so a try or with block that only sets up goes on to
    the statements after it (review 1022b: `try: interval = f() / except: interval = 60` then the sleep,
    and `with lock: if stop: return` then the sleep, read as work first, and asked for no record).
    """
    for stmt in body:
        _got = _r35d_stmt35(stmt)
        if _got[1]:
            return _got
    return None, False


def _r36d_if_for35(stmt):
    """_r35d_stmt35's answer for an if or for: its branch's sleep, or past it when it only leaves or sets up."""
    if _branch_sleep35(stmt) is not None:
        return _branch_sleep35(stmt), True
    _setup = not (_r35d_scan35(stmt.body)[1] or _r35d_scan35(stmt.orelse)[1])
    return None, not (_r32d_guard_only35(stmt) or _setup)


def _r35d_stmt35(stmt):
    """_r35d_scan35's answer for one statement: (delay, True) where the scan stops, (None, False) past it."""
    # The whole while body under the same rule, not its first statement alone: `while True: now
    # = x; time.sleep(30)` read as no sleep before the first pass (review 1011e). A while never
    # falls through to what follows it, so its body's answer is the answer.
    if isinstance(stmt, _ast35.While) and stmt.body:
        return _first_sleep35(stmt.body), True
    # A try or with block runs its body first: `while True: try: time.sleep(30)` sleeps before its
    # first pass as plainly (review 1012a: read as no sleep at all). A try's else and finally run
    # next, then the statements after it; its handlers only on a raise, which the first pass need not take.
    if isinstance(stmt, (_ast35.Try, _ast35.With)) and stmt.body:
        return _r35d_scan35(list(stmt.body) + list(getattr(stmt, "orelse", []))
                            + list(getattr(stmt, "finalbody", [])))
    if isinstance(stmt, (_ast35.If, _ast35.For)):
        # A guard that only leaves (`if stop.is_set(): return`) is not work: the scan goes on past
        # it (review 1017c lead: the sleep after such a guard read as no sleep at all). Nor is an if or
        # for whose every branch only sets up, as a try's (review 1022c: `if not interval: interval = 60`
        # before the sleep read as work, and the loop was asked for no record).
        return _r36d_if_for35(stmt)
    if _call_name35(stmt) == "sleep":
        return (stmt.value.args[0] if stmt.value.args else None), True
    # Setup: an assignment (augmented too), an import, a global or nonlocal declaration (review 1022c lead).
    return None, not isinstance(stmt, (_ast35.Assign, _ast35.AnnAssign, _ast35.AugAssign, _ast35.Import,
                                       _ast35.ImportFrom, _ast35.Global, _ast35.Nonlocal))


_r15d_fs_ctl35 = [_first_sleep35(_ast35.parse(_src35).body) is not None for _src35 in (
    "while True:\n    now = x\n    time.sleep(30)\n",
    "import time\nlast = None\nwhile True:\n    time.sleep(5)\n",
    "while True:\n    work()\n    time.sleep(30)\n",
    "while True:\n    try:\n        time.sleep(30)\n        work()\n    except Exception:\n        pass\n",
    "while True:\n    with lock:\n        n = 1\n        time.sleep(5)\n",
    "while True:\n    try:\n        _t0 = time.time()\n        work()\n        time.sleep(5)\n"
    "    except Exception:\n        pass\n",
    "while True:\n    if first:\n        time.sleep(30)\n    work()\n",
    "while True:\n    if x:\n        pass\n    else:\n        time.sleep(30)\n",
    "while True:\n    for _ in range(3):\n        time.sleep(1)\n",
    "while True:\n    if x:\n        work()\n        time.sleep(30)\n",
    "while True:\n    if stop.is_set():\n        return\n    time.sleep(60)\n",
    "while True:\n    if x:\n        work()\n    time.sleep(60)\n",
    "while True:\n    if stop.is_set():\n        _log.debug('stopping')\n        return\n    time.sleep(60)\n",
    "while True:\n    if a:\n        return\n    elif b:\n        continue\n    time.sleep(60)\n",
    "while True:\n    if a:\n        return\n    elif b:\n        work()\n    time.sleep(60)\n",
    "while True:\n    if a:\n        work()\n        pass\n    time.sleep(60)\n",
    # review 1022b: a try or with block holding only setup goes on to the sleep after it; one that works
    # does not (control).
    "while True:\n    try:\n        interval = _interval()\n    except Exception:\n        interval = 60\n"
    "    time.sleep(interval)\n",
    "while True:\n    with lock:\n        if stop:\n            return\n    time.sleep(5)\n",
    "while True:\n    try:\n        n = 1\n    finally:\n        done = True\n    time.sleep(5)\n",
    "while True:\n    try:\n        work()\n    except Exception:\n        pass\n    time.sleep(5)\n",
    "while True:\n    try:\n        n = 1\n    finally:\n        work()\n    time.sleep(5)\n",
    # review 1022c: an if or for whose branches only set up, an augmented assignment and a global declaration
    # go on to the sleep after them; an if with one branch that works does not (control).
    "while True:\n    if not interval:\n        interval = 60\n    time.sleep(interval)\n",
    "while True:\n    for k in d:\n        v = d[k]\n    time.sleep(5)\n",
    "while True:\n    n += 1\n    time.sleep(5)\n", "global _X\nwhile True:\n    time.sleep(30)\n",
    "while True:\n    if a:\n        n = 1\n    else:\n        work()\n    time.sleep(5)\n")]
check("beating loops: a sleep after setup assignments heads a while body too (and a try or with "
      "block's, or an if or for that starts with one, or one past a guard that leaves, logging first or "
      "down an elif chain, or past a try, with, if or for block that only sets up), and one after real work, an "
      "elif that works and falls through, or a try that works does not (control)",
      _r15d_fs_ctl35 == [True, True, False, True, True, False, True, True, True, False, True, False,
                         True, True, False, False, True, True, True, False, False, True, True, True, True, False],
      repr(_r15d_fs_ctl35))


def _loop_first_pass35(fn_node):
    """(records a first pass, problem or None) of one function that beats."""
    body = [s for s in fn_node.body if not (isinstance(s, _ast35.Expr)
                                            and isinstance(s.value, _ast35.Constant))]
    if _first_sleep35(body) is not None:
        return False, "sleeps before its first pass with no loop_started record"
    if _call_name35(body[0] if body else None) != "loop_started":
        return False, None
    delay = body[0].value.args[1]
    sleep = _first_sleep35(body[1:])
    if sleep is None or _ast35.dump(sleep) != _ast35.dump(delay):
        return True, "records a first-pass delay that is not the sleep that follows it"
    return True, None


def _calls35(node, names):
    """Does node call any of `names` (as a bare name or an attribute)?"""
    return any(isinstance(n, _ast35.Call) and (getattr(n.func, "attr", None) in names
                                               or getattr(n.func, "id", None) in names)
               for n in _ast35.walk(node))


def _beating_helpers35(files=None):
    """Functions that beat for a loop that calls them: backup_ticker's beat is in _backup_ticker_pass.

    From every file the gate reads, to a fixed point, so a helper's own caller counts too: read from
    routes/_shared.py alone, process.hub_lag_loop (whose beat is in lag_tick) went unread once the gate
    covered all of panel/ (review 1109 T78). `files` is (rel, source) pairs; the gate's own by default.
    """
    if files is None:
        files = [(rel, (_REPO35 / rel).read_text(encoding="utf-8")) for rel in _LOOP_FILES35]
    funcs = [n for _rel, src in files for n in _ast35.walk(_ast35.parse(src)) if isinstance(n, _ast35.FunctionDef)]
    found, more = set(), {"beat"}
    while more:
        found |= more - {"beat"}
        more = _r39d_callers35(funcs, found)
    return found


def _r39d_callers35(funcs, found):
    """The names of `funcs` not yet in `found` that call beat or any of `found`."""
    return {n.name for n in funcs if n.name not in found and _calls35(n, {"beat"} | found)}


def _p35_loops_gate():
    bad, recorded = [], 0
    beating = {"beat"} | _beating_helpers35()
    for rel in _LOOP_FILES35:
        tree = _ast35.parse((_REPO35 / rel).read_text(encoding="utf-8"))
        for node in _ast35.walk(tree):
            if not isinstance(node, _ast35.FunctionDef) or not _calls35(node, beating):
                continue
            got, problem = _loop_first_pass35(node)
            recorded += got
            if problem:
                bad.append("%s:%s %s" % (rel, node.name, problem))
    check("loops: every beating loop that sleeps before its first pass records that delay first, "
          "and the delay it records is the one it sleeps (all fifteen: host_reboot's restore loop "
          "is the ninth, the scheduled-wipe sweep the tenth, the hub-lag watch the eleventh, the "
          "recovery sweep of an interrupted game restore the twelfth, the nightly window's automatic updates the "
          "thirteenth, the backup upload part file sweep the fourteenth, the sweep of servers a wipe or an update "
          "left stopped the fifteenth)",
          not bad and recorded == 15, repr((bad, recorded)))
    _helpers = _beating_helpers35([("a.py", "def tick():\n    beat('x', 1)\n"),
                                   ("b.py", "def step():\n    tick()\n\ndef loop():\n    while True:\n"
                                            "        sleep(5)\n        step()\n\ndef idle():\n    work()\n")])
    check("loops: a helper that beats is found in any file the gate reads, and so is a helper that calls "
          "one, to any depth (control: one that calls neither is not)",
          _helpers == {"tick", "step", "loop"} and "hub_lag_loop" in _beating_helpers35(), repr(_helpers))
    _ctl = [_loop_first_pass35(_ast35.parse(_c).body[0])[1] for _c in (
        "def f():\n    last = None\n    time.sleep(30)\n    while True:\n        beat()\n",
        "def f():\n    while True:\n        time.sleep(5)\n        beat()\n")]
    check("loops: ...a sleep after setup assignments, or first in the loop, is read as a sleep "
          "before the first pass (control)", all(_ctl), repr(_ctl))


# ── 7. trust_proxy off: a refused loopback account is counted, the believed basis named ────────
class _Logged35(_logging35.Handler):
    def __init__(self):
        _logging35.Handler.__init__(self)
        self.got = []

    def emit(self, record):
        self.got.append(record.getMessage())


def _p35_trust_proxy():
    app = _Flask35("p35proxy")
    app.config["_TRUST_PROXY"] = False
    saved = dict(_auth35._ignored_proxy_warned)
    log, logger = _Logged35(), _logging35.getLogger("panel.app")
    was = (logger.disabled, logger.level)
    logger.disabled = False                  # an earlier part may leave it off (or above WARNING)
    logger.setLevel(_logging35.WARNING)
    logger.addHandler(log)
    env = {"REMOTE_ADDR": "127.0.0.1"}
    try:
        _auth35._ignored_proxy_warned.clear()
        with _patched():
            _patch(_auth35, "_loopback_peer_uid_memo", lambda: 1001)
            with app.test_request_context("/", headers={"X-Forwarded-For": "9.9.9.9"},
                                          environ_base=env):
                refused = _auth35._request_came_through_proxy("127.0.0.1")
            peers = CS._ignored_peers()
            _patch(_auth35, "_loopback_peer_uid_memo", lambda: 0)
            res = Result()
            with app.test_request_context("/", headers={"X-Forwarded-For": "9.9.9.9"},
                                          environ_base=env):
                believed = _auth35._request_came_through_proxy("127.0.0.1")
                NW._request_lines(res, app.config)
    finally:
        logger.removeHandler(log)
        logger.disabled, logger.level = was
        _auth35._ignored_proxy_warned.clear()
        _auth35._ignored_proxy_warned.update(saved)
    warned = [m for m in log.got if m.startswith("ignoring X-Forwarded-For")]
    check("trust_proxy off: a loopback account other than root sending X-Forwarded-For is refused "
          "AND counted, so 'Forwarding headers ignored' is a reading; its log line names no setting "
          "that does nothing without trust_proxy",
          refused is False and peers == {"loopback non-proxy account": 1} and len(warned) == 1
          and "trusted_prox" not in warned[0], repr((refused, peers, warned)))
    check("trust_proxy off: ...root's (tailscaled's) headers are believed, and the line names that "
          "basis rather than reading as a contradiction of 'trust_proxy: false'",
          believed is True and any("forwarded headers believed: yes (a root-owned loopback peer: "
                                   "tailscaled)" in ln for ln in res.lines), repr(res.lines))


for _fn35 in (_p35_units, _p35_installer_paths, _p35_installer_musts, _p35_installer_ids,
              _p35_userinfo_ctx, _p35_installer_said, _p35_footer_counts, _p35_footer_installer,
              _p35_health, _p35_health_domains, _p35_health_footer, _p35_account_at_address,
              _p35_account_at_order, _p35_token_email, _p35_account_shape,
              _p35_control_host,
              _p35_key_expiry,
              _p35_ci_gate, _p35_announced, _p35_workers, _p35_loops_record, _p35_loops_gate,
              _p35_trust_proxy):
    try:
        _fn35()
    except Exception as _e35:  # noqa: BLE001 - a harness failure must fail by name, not end the suite
        check("part35: %s ran to the end" % _fn35.__name__, False,
              "raised %s: %s @ %s" % (type(_e35).__name__, _e35, _tb35.format_exc()[-800:]))
