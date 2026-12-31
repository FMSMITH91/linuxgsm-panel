#!/usr/bin/env python3
"""Static lint of every data-action control in the templates.

base.html's dispatcher calls ``window[data-action](...data-args)``, resolving ``"@self"`` to the
clicked element. Two ways a button silently breaks, both invisible until someone clicks it:

  1. the handler doesn't exist  -> ``typeof fn !== 'function'`` -> the click does NOTHING;
  2. the handler takes a DOM-element param (btn/cb/el/...) but the button's data-args omit ``"@self"``
     -> the param is ``undefined`` and the handler throws on ``.innerHTML``/``.disabled`` before doing
     anything (exactly the "Send test" bug: data-args=["telegram"] for testChannel(channel, btn)).

This test fails on either across every template, so a mis-wired button can't ship. Static-only (no
browser); run directly:  python tests/template_actions_test.py
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# A suite past its time limit prints every thread's and greenlet's stack, then exits 124
# (tests/suite_deadline.py). Armed before anything that could block;
# tests/ is on the path only for the import.
sys.path.insert(0, str(ROOT / "tests"))
import suite_deadline as _suite_deadline  # noqa: E402
del sys.path[0]
_suite_deadline.arm(globals())
TEMPLATES = ROOT / "panel" / "templates"

# Param names that, by this codebase's convention, are a DOM element passed via "@self".
ELEMENT_PARAMS = {"btn", "cb", "el", "elem", "checkbox", "input", "button", "target", "chk", "node", "link"}
# DOM-node methods/props — used to confirm a param is really treated as an element.
_ELEM_MEMBER = (r"\.(innerHTML|outerHTML|disabled|checked|value|closest|classList|dataset|"
                r"getAttribute|setAttribute|removeAttribute|querySelector|querySelectorAll|"
                r"appendChild|focus|blur|remove|style|textContent|parentNode|children)\b")

results = []


def check(cond, name, detail=""):
    results.append((bool(cond), name, detail))


def skip(name, reason):
    """Record a check that did NOT run, as a SKIP — never as a pass.

    The JS-parse gate needs esprima, which is optional locally and installed in CI. Recording that
    as `check(True, "… (SKIPPED)")` printed PASS: a green line for a gate that parsed nothing, and
    the one time it mattered would be the time someone trusted it. Counted apart and printed
    loudly instead."""
    results.append((None, name, reason))


# base.html's dispatcher and most of its handlers now live in a cacheable static file rather than
# inline, so the handler definitions this test resolves against are in panel/static/js as well as in the
# templates. Both are searched; the filename is only ever used for reporting.
STATIC_JS = ROOT / "panel" / "static" / "js"
srcs = {p.name: p.read_text(encoding="utf-8") for p in sorted(TEMPLATES.glob("*.html"))}
srcs.update({p.name: p.read_text(encoding="utf-8") for p in sorted(STATIC_JS.glob("*.js"))})

# ── the sweeps have to find their subject ─────────────────────────────────────────────────────
# Almost every gate in this file is "no bad pattern anywhere in `srcs`". Fed an EMPTY srcs they
# all pass: `not []` is True, `x not in ""` is True, `all(... for x in [])` is True. Measured by
# forcing both globs to return nothing — the suite reported 95/100 and 97/100, i.e. only the few
# gates with their own positive control noticed. The trigger is not exotic: panel/templates/ or
# panel/static/js/ moving is exactly the kind of change the panel/routes split already made once.
#
# The counts are floors, not inventories — they exist to catch "the sweep found nothing", not to
# be maintained. tests/unit/part01._modpath does the same job by raising.
_n_tpl = sum(1 for n in srcs if n.endswith(".html"))
_n_js = sum(1 for n in srcs if n.endswith(".js"))
check(_n_tpl >= 20, "sweep: the panel/templates/ scan found files to read",
      "%d .html — every template gate below would pass vacuously" % _n_tpl)
check(_n_js >= 20, "sweep: the panel/static/js/ scan found files to read",
      "%d .js — every JS gate below would pass vacuously" % _n_js)

# ── 0. inline <script> blocks must still be JavaScript ────────────────────────────────────────
# Jinja strips {# … #} before the browser ever sees it, so a comment inside a <script> renders
# fine and looks harmless. Static analysers read the TEMPLATE, though, and to a JS parser "{#" is
# a private-field sigil: CodeQL raised two js/syntax-error alerts on exactly this. A whole file
# that fails to parse is a file nothing is checking, which is the real cost.
# Only script elements a JS parser actually reads: no src=, and either no type or a JS one.
# A <script type="application/json"> data island is not JavaScript — nothing parses it as JS,
# so Jinja inside it cannot produce the syntax error this check exists to prevent.
_INLINE_SCRIPT = re.compile(
    r"<script\b(?![^>]*\bsrc=)(?![^>]*\btype=\"(?:application|text)/(?!javascript)[\w.+-]+\")"
    r"[^>]*>(.*?)</script\b[^>]*>", re.S | re.I)   # <SCRIPT> and </script > end a script too
_jinja_in_js = []
for _name, _src in srcs.items():
    if not _name.endswith(".html"):
        continue
    for _m in _INLINE_SCRIPT.finditer(_src):
        for _c in re.finditer(r"\{#.*?#\}|\{%.*?%\}", _m.group(1), re.S):
            _line = _src[:_m.start(1) + _c.start()].count("\n") + 1
            _jinja_in_js.append("%s:%d %s" % (_name, _line, " ".join(_c.group(0).split())[:48]))
check(not _jinja_in_js,
      "templates: no Jinja statement/comment tags inside an inline <script> (they break JS parsers)",
      "; ".join(_jinja_in_js[:4]))

# ── 0a. every panel/static/js file must actually be JavaScript ──────────────────────────────────────
# Nothing here ever parsed the JS. Python tests render the pages but never execute a line of it,
# so a syntax error ships silently and the whole file is simply dead in the browser — which is
# exactly what happened: a trailing comment appended to a one-line if() swallowed the rest of the
# statement, dashboard.js stopped parsing, and 294 smoke checks stayed green.
try:
    import esprima
except ImportError:
    esprima = None
    skip("panel/static/js: every file parses as JavaScript", "esprima not installed (pip install esprima)")
if esprima:
    _broken = []
    for _p in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
        try:
            esprima.parseScript(_p.read_text(encoding="utf-8"))
        except Exception as _e:
            _broken.append("%s: %s" % (_p.name, _e))
    check(not _broken, "panel/static/js: every file parses as JavaScript", "; ".join(_broken[:3]))

# ── 0a-ii. ...and no regex literal in it contains a quote ─────────────────────────────────────
# Two tools read these files with a lexer that knows strings and comments but not regex literals:
# tools/i18n_scan.py (whose docstring relies on "none in this tree contains a quote") and Lizard,
# Codacy's complexity analyser. panel.js had two - /'/g in _da and /[&<>"']/g in the Ubuntu Pro
# card's escaper - and both tools read that quote as a string opening. The i18n gate went blind
# from _da onwards, and the "Sign out everywhere else" dialog carried two untranslated strings with
# it green; Lizard folded the next 325 lines into _da and never saw the Ubuntu Pro card at all.
# Write a quote in a pattern as \x27 / \x22: the same character to the regex engine.
if esprima:
    _quoted_re, _seen_hex_quote = [], False
    for _p in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
        try:
            _toks = esprima.tokenize(_p.read_text(encoding="utf-8"), {"loc": True})
        except Exception:        # not JavaScript at all: the parse gate above reports it by name
            continue
        for _t in _toks:
            if _t.type != "RegularExpression":
                continue
            if re.search(r"['\"`]", _t.value):
                _quoted_re.append("%s:%d %s" % (_p.name, _t.loc.start.line, _t.value))
            _seen_hex_quote = _seen_hex_quote or (_p.name == "panel.js" and "\\x27" in _t.value)
    # Positive control: the scan is reading regex tokens at all, including the rewritten one.
    check(_seen_hex_quote, "panel/static/js: the regex-literal scan sees panel.js's \\x27 pattern",
          "no RegularExpression token with \\x27 in panel.js - the check below judged nothing")
    check(not _quoted_re,
          "panel/static/js: no regex literal contains a quote (the i18n scan and Lizard misread it)",
          "; ".join(_quoted_re[:3]))

# ── Every swap of one region has to re-arm it the SAME way ────────────────────────────────────
# refreshSection(sel, afterName) replaces a region's innerHTML with freshly server-rendered markup.
# The elements inside are new objects, so anything bound to the old ones is gone; afterName is the
# hook that puts it back. Two call sites swapped #server-cards and only one named the hook, so
# which of the two fired decided whether a filter the user had typed kept applying and whether
# host-card dragging still worked. Nothing looked broken — the region re-rendered correctly.
#
# So: for any region that names a hook ANYWHERE, every call site must name it. Read from the AST
# and not from the text, because `refreshSection('#servers-list')` also appears in a COMMENT in
# manage_servers.js, and a regex over the source reports that as a second, non-existent bug.
if not esprima:
    skip("panel/static/js: every refreshSection of one region re-arms it the same way",
         "esprima not installed")
else:
    _rs = {}          # selector -> {afterName or None}
    _rs_where = {}    # selector -> [file:line]

    def _walk_calls(node, fname, out, where):
        if isinstance(node, dict):
            if node.get("type") == "CallExpression":
                _c = node.get("callee") or {}
                _name = (_c.get("name") if _c.get("type") == "Identifier"
                         else (_c.get("property") or {}).get("name"))
                if _name == "refreshSection":
                    _args = node.get("arguments") or []
                    _sel = (_args[0] or {}).get("value") if _args else None
                    _after = (_args[1] or {}).get("value") if len(_args) > 1 else None
                    if isinstance(_sel, str):
                        out.setdefault(_sel, set()).add(_after if isinstance(_after, str) else None)
                        where.setdefault(_sel, []).append(
                            "%s:%s" % (fname, ((node.get("loc") or {}).get("start") or {}).get("line")))
            for _v in node.values():
                _walk_calls(_v, fname, out, where)
        elif isinstance(node, list):
            for _v in node:
                _walk_calls(_v, fname, out, where)

    for _p in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
        try:
            _ast = esprima.parseScript(_p.read_text(encoding="utf-8"), {"loc": True}).toDict()
        except Exception:
            continue      # the parse gate above is what reports an unparseable file
        _walk_calls(_ast, _p.name, _rs, _rs_where)

    check(len(_rs) >= 4, "sweep: the refreshSection scan found call sites to check",
          "found %d" % len(_rs))
    _mixed = {k: sorted(x or "(no hook)" for x in v) for k, v in _rs.items() if len(v) > 1}
    check(not _mixed,
          "panel/static/js: every refreshSection of one region re-arms it the same way",
          "; ".join("%s %s at %s" % (k, v, _rs_where[k]) for k, v in sorted(_mixed.items())))

# ── a FAILED poll is not the answer "nothing is installing" ──────────────────────────────────
# install_progress.js polled /api/installs and, on any error, called stop() — which clears the
# interval. Nothing re-arms it: watchInstallsNow is called only from the servers_changed socket
# event and the install/retry form hooks, and servers_changed fires at the START and END of an
# install, never per step. So one dropped request ended progress for the rest of the page's life,
# and the bar stayed on screen showing the last step it received — a frozen reading presented as
# a live one, which is the worst of the three possible outcomes.
if not esprima:
    skip("install_progress: a failed poll does not stop the poller", "esprima not installed")
else:
    _ip_src = (ROOT / "panel" / "static" / "js" / "install_progress.js").read_text(encoding="utf-8")
    _ip_ast = esprima.parseScript(_ip_src, {"loc": True}).toDict()

    def _calls_named(node, name):
        found = []

        def walk(n):
            if isinstance(n, dict):
                if (n.get("type") == "CallExpression"
                        and (n.get("callee") or {}).get("type") == "Identifier"
                        and (n.get("callee") or {}).get("name") == name):
                    found.append(((n.get("loc") or {}).get("start") or {}).get("line"))
                for v in n.values():
                    walk(v)
            elif isinstance(n, list):
                for v in n:
                    walk(v)
        walk(node)
        return found

    _catch_stops, _catches = [], 0

    def _scan_catches(n):
        global _catches
        if isinstance(n, dict):
            if (n.get("type") == "CallExpression"
                    and (n.get("callee") or {}).get("type") == "MemberExpression"
                    and ((n.get("callee") or {}).get("property") or {}).get("name") == "catch"):
                _catches += 1
                for _a in (n.get("arguments") or []):
                    _catch_stops.extend(_calls_named(_a, "stop"))
            for v in n.values():
                _scan_catches(v)
        elif isinstance(n, list):
            for v in n:
                _scan_catches(v)

    _scan_catches(_ip_ast)
    check(_catches >= 2, "install_progress: the poll's error handlers were found",
          "found %d .catch handlers" % _catches)
    check(not _catch_stops,
          "install_progress: a failed poll does not stop the poller",
          "stop() is called from a .catch at line(s) %s — one dropped request then ends progress "
          "for the life of the page" % ", ".join(str(x) for x in _catch_stops))
    # ...and the frozen bar must say it is frozen, rather than looking like a live reading.
    check("markStale" in _ip_src and "ip-stale" in _ip_src,
          "install_progress: ...and a row it has stopped getting readings for is marked stale")
    _css = (ROOT / "panel" / "static" / "css" / "panel.css").read_text(encoding="utf-8")
    check(".ip-stale{" in _css,
          "install_progress: ...with a style, so 'stale' is visible and not just a class name")

# ── how an install ENDED: four answers, not "failed" and "everything else" ────────────────────
# settle() split endings into failed/interrupted and the rest, and showed the rest as a green
# "Installed" that removed itself after 8 s. A `done` job with warn=true (the game took a port
# another server uses; it installed but did not start) is shown nowhere else, so its caveat read
# as a success and vanished. `{"status":"none"}` and a non-2xx error body were "Installed" too.
# The classifier is DRIVEN here, through a small evaluator for pure functions over esprima's AST:
# there is no JS runtime on the runners, and a text search for 'warn' passed with it unread.
_JS_UNDEF = object()


class _JsReturn(Exception):
    pass


def _js_truthy(v):
    if v is _JS_UNDEF or v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v != ""
    return True


def _js_eval(n, env):
    """Evaluate the expression subset a pure classifier uses. Anything else raises, so a function
    that grows beyond it fails the gate loudly instead of being evaluated wrongly."""
    t = n.get("type")
    if t == "Literal":
        return n.get("value")
    if t == "Identifier":
        return env.get(n["name"], _JS_UNDEF)
    if t == "MemberExpression" and not n.get("computed"):
        o = _js_eval(n["object"], env)
        return o.get(n["property"]["name"], _JS_UNDEF) if isinstance(o, dict) else _JS_UNDEF
    if t == "UnaryExpression" and n.get("operator") == "!":
        return not _js_truthy(_js_eval(n["argument"], env))
    if t == "LogicalExpression":
        left = _js_eval(n["left"], env)
        if n["operator"] == "||":
            return left if _js_truthy(left) else _js_eval(n["right"], env)
        if n["operator"] == "&&":
            return _js_eval(n["right"], env) if _js_truthy(left) else left
    if t == "BinaryExpression" and n.get("operator") in ("===", "!=="):
        a, b = _js_eval(n["left"], env), _js_eval(n["right"], env)
        same = type(a) is type(b) and a == b
        return same if n["operator"] == "===" else not same
    if t == "ConditionalExpression":
        return _js_eval(n["consequent"] if _js_truthy(_js_eval(n["test"], env)) else n["alternate"],
                        env)
    raise ValueError("unsupported JS expression %s" % t)


def _js_run(stmts, env):
    for s in stmts:
        if s.get("type") == "ReturnStatement":
            raise _JsReturn(_js_eval(s["argument"], env) if s.get("argument") else _JS_UNDEF)
        if s.get("type") == "IfStatement":
            br = s["consequent"] if _js_truthy(_js_eval(s["test"], env)) else s.get("alternate")
            if br:
                _js_run(br["body"] if br.get("type") == "BlockStatement" else [br], env)
            continue
        raise ValueError("unsupported JS statement %s" % s.get("type"))


def _js_call(fn, *args):
    env = {p["name"]: a for p, a in zip(fn["params"], args)}
    try:
        _js_run(fn["body"]["body"], env)
    except _JsReturn as r:
        return r.args[0]
    return _JS_UNDEF


def _js_find_fn(tree, name):
    """The FunctionDeclaration called `name`, found anywhere in the tree."""
    hit = []

    def walk(n):
        if isinstance(n, dict):
            if n.get("type") == "FunctionDeclaration" and (n.get("id") or {}).get("name") == name:
                hit.append(n)
            for v in n.values():
                walk(v)
        elif isinstance(n, list):
            for v in n:
                walk(v)
    walk(tree)
    return hit[0] if hit else None


if not esprima:
    skip("install_progress: a finished install is classified four ways", "esprima not installed")
else:
    _ipo_ast = esprima.parseScript(
        (ROOT / "panel" / "static" / "js" / "install_progress.js").read_text(encoding="utf-8"),
        {"loc": True}).toDict()
    _ipo_fn = _js_find_fn(_ipo_ast, "outcome")
    _ipo_cases = [
        ((True, {"status": "done"}), "ok"),
        ((True, {"status": "done", "warn": True}), "warn"),
        ((True, {"status": "failed"}), "bad"),
        ((True, {"status": "interrupted"}), "bad"),
        ((True, {"status": "none"}), "unknown"),
        ((True, {"error": "Permission denied"}), "unknown"),
        ((False, {"status": "done"}), "unknown"),
    ]
    _ipo_wrong = []
    try:
        for _a, _want in _ipo_cases:
            _got = _js_call(_ipo_fn, *_a) if _ipo_fn else "<no outcome() function>"
            if _got != _want:
                _ipo_wrong.append("%r -> %r, want %r" % (_a, _got, _want))
    except ValueError as _e:
        _ipo_wrong.append(str(_e))
    check(not _ipo_wrong,
          "install_progress: a finished install is classified four ways — clean, caveat, failed, "
          "and no verdict",
          "; ".join(_ipo_wrong) + " — a done job's warning, or an answer that is not a job at all, "
          "is shown as a green 'Installed'")

    # SETTLED is data: which endings remove themselves, and in what colour.
    _ipo_settled = {}

    def _scan_settled(n):
        if isinstance(n, dict):
            if (n.get("type") == "VariableDeclarator" and (n.get("id") or {}).get("name") == "SETTLED"
                    and (n.get("init") or {}).get("type") == "ObjectExpression"):
                for _p in n["init"]["properties"]:
                    _k = _p["key"].get("name") or _p["key"].get("value")
                    _ipo_settled[_k] = {(_q["key"].get("name") or _q["key"].get("value")):
                                        _q["value"].get("value") for _q in _p["value"]["properties"]}
            for v in n.values():
                _scan_settled(v)
        elif isinstance(n, list):
            for v in n:
                _scan_settled(v)
    _scan_settled(_ipo_ast)
    _ipo_dropping = sorted(k for k, v in _ipo_settled.items() if v.get("drop"))
    check(set(_ipo_settled) >= {"ok", "warn", "bad"} and _ipo_dropping == ["ok"],
          "install_progress: only a clean install removes its own row",
          "endings %r; auto-removed: %r — a caveat that disappears after 8 s was never read"
          % (sorted(_ipo_settled), _ipo_dropping))
    check((_ipo_settled.get("warn") or {}).get("cls") == "text-warning"
          and (_ipo_settled.get("warn") or {}).get("dismiss") is True,
          "install_progress: ...and a caveat is shown as a warning that stays until dismissed",
          "warn renders as %r" % (_ipo_settled.get("warn"),))

    # ...and settle() actually uses them: the verdict comes from outcome(), and the only timer it
    # arms is the one SETTLED says to.
    _ipo_settle = _js_find_fn(_ipo_ast, "settle")
    _ipo_timers = []

    def _scan_timers(n):
        if isinstance(n, dict):
            if (n.get("type") == "CallExpression"
                    and (n.get("callee") or {}).get("name") == "setTimeout"):
                _d = (n.get("arguments") or [{}, {}])[1:2]
                _ipo_timers.append(((_d[0].get("property") or {}).get("name")) if _d else None)
            for v in n.values():
                _scan_timers(v)
        elif isinstance(n, list):
            for v in n:
                _scan_timers(v)
    if _ipo_settle:
        _scan_timers(_ipo_settle)
    check(_ipo_settle is not None and bool(_calls_named(_ipo_settle, "outcome"))
          and _ipo_timers and all(_t == "drop" for _t in _ipo_timers),
          "install_progress: settle() takes its verdict from outcome() and times out only what "
          "SETTLED says to",
          "settle found=%s, calls outcome=%s, setTimeout delays=%r"
          % (_ipo_settle is not None, bool(_ipo_settle and _calls_named(_ipo_settle, "outcome")),
             _ipo_timers))

    # ── a settled row is settled ONCE ─────────────────────────────────────────────────────────
    # The settled row keeps data-progress-for, and apply() settled every such row not in the live
    # list — so while any other install kept the timer alive, each 3 s poll fetched install-status
    # again for it (for a lost job, one more SSH probe of a host that may be down) and rewrote it.
    # And if that server went live again, fill() found the settled .ip-step, skipped building the
    # bar and threw on it, aborting apply() for every other job. Structural, from the AST: the
    # settle() call in apply() must sit under a test that reads data-settled, settle() must set
    # it, and dashRow() must clear a settled row before filling it.
    def _member_calls(node, method, first_literal):
        found = []

        def walk(n):
            if isinstance(n, dict):
                c = n.get("callee") or {}
                if (n.get("type") == "CallExpression" and c.get("type") == "MemberExpression"
                        and (c.get("property") or {}).get("name") == method
                        and (n.get("arguments") or [{}])[0].get("value") == first_literal):
                    found.append(((n.get("loc") or {}).get("start") or {}).get("line"))
                for v in n.values():
                    walk(v)
            elif isinstance(n, list):
                for v in n:
                    walk(v)
        walk(node)
        return found

    def _guarded_calls(node, name, tests=()):
        """(line, [enclosing if-tests]) for every call to `name` under `node`."""
        out = []
        if isinstance(node, dict):
            if (node.get("type") == "CallExpression"
                    and (node.get("callee") or {}).get("name") == name):
                out.append((((node.get("loc") or {}).get("start") or {}).get("line"), list(tests)))
            if node.get("type") == "IfStatement":
                out += _guarded_calls(node.get("test"), name, tests)
                out += _guarded_calls(node.get("consequent"), name, tests + (node.get("test"),))
                out += _guarded_calls(node.get("alternate"), name, tests)
            else:
                for v in node.values():
                    out += _guarded_calls(v, name, tests)
        elif isinstance(node, list):
            for v in node:
                out += _guarded_calls(v, name, tests)
        return out

    _ipa_apply = _js_find_fn(_ipo_ast, "apply")
    _ipa_calls = _guarded_calls(_ipa_apply, "settle") if _ipa_apply else []
    _ipa_unguarded = [ln for ln, tests in _ipa_calls
                      if not any(_member_calls(t, "hasAttribute", "data-settled") for t in tests)]
    check(bool(_ipa_calls) and not _ipa_unguarded,
          "install_progress: a row that has already settled is not settled again on every poll",
          "settle() calls in apply(): %r; not guarded by data-settled at line(s) %r"
          % ([ln for ln, _ in _ipa_calls], _ipa_unguarded))
    check(_ipo_settle is not None
          and bool(_member_calls(_ipo_settle, "setAttribute", "data-settled")),
          "install_progress: ...because settle() marks the row it has settled",
          "settle() never sets data-settled, so the guard above never holds")
    _ipa_dash = _js_find_fn(_ipo_ast, "dashRow")
    _ipa_clears = []

    def _scan_settled_branch(n):
        if isinstance(n, dict):
            if (n.get("type") == "IfStatement"
                    and _member_calls(n.get("test"), "hasAttribute", "data-settled")):
                def _cl(m):
                    if isinstance(m, dict):
                        if (m.get("type") == "AssignmentExpression"
                                and ((m.get("left") or {}).get("property") or {}).get("name")
                                == "textContent"
                                and (m.get("right") or {}).get("value") == ""):
                            _ipa_clears.append(True)
                        for v in m.values():
                            _cl(v)
                    elif isinstance(m, list):
                        for v in m:
                            _cl(v)
                _cl(n.get("consequent"))
            for v in n.values():
                _scan_settled_branch(v)
        elif isinstance(n, list):
            for v in n:
                _scan_settled_branch(v)
    if _ipa_dash:
        _scan_settled_branch(_ipa_dash)
    check(_ipa_dash is not None
          and bool(_member_calls(_ipa_dash, "removeAttribute", "data-settled")) and _ipa_clears,
          "install_progress: ...and a settled row that goes live again is rebuilt, not filled",
          "dashRow() fills a settled row as it stands: fill() finds its .ip-step, skips building "
          "the bar and throws on it")

    # ── "still trying" has to reach the Install page's boxes too ─────────────────────────────
    # markStale() selected only the dashboard's rows, so on Install a Server a dead poll left the
    # box showing its last step, percent and elapsed seconds, undimmed: the frozen-reading-as-live
    # defect the stale marking exists to prevent. The selector markStale() queries is resolved
    # from the AST (a literal, or the variable it names) and must cover both hosts.
    _ips_fn = _js_find_fn(_ipo_ast, "markStale")
    _ips_consts = {}

    def _scan_consts(n):
        if isinstance(n, dict):
            if (n.get("type") == "VariableDeclarator" and (n.get("init") or {}).get("type") == "Literal"
                    and isinstance(n["init"].get("value"), str)):
                _ips_consts[(n.get("id") or {}).get("name")] = n["init"]["value"]
            for v in n.values():
                _scan_consts(v)
        elif isinstance(n, list):
            for v in n:
                _scan_consts(v)
    _scan_consts(_ipo_ast)
    _ips_sel = []

    def _scan_qsa(n):
        if isinstance(n, dict):
            c = n.get("callee") or {}
            if (n.get("type") == "CallExpression"
                    and (c.get("property") or {}).get("name") == "querySelectorAll"):
                a = (n.get("arguments") or [{}])[0]
                _ips_sel.append(a.get("value") if a.get("type") == "Literal"
                                else _ips_consts.get(a.get("name"), ""))
            for v in n.values():
                _scan_qsa(v)
        elif isinstance(n, list):
            for v in n:
                _scan_qsa(v)
    if _ips_fn:
        _scan_qsa(_ips_fn)
    _ips_parts = [p.strip() for s in _ips_sel for p in (s or "").split(",")]
    check("#install-running [data-install-id]" in _ips_parts
          and any(p.startswith("tr[data-progress-for]") for p in _ips_parts),
          "install_progress: a stalled poll is marked on the Install page's boxes as well as the "
          "dashboard's rows",
          "markStale() queries %r — the Install page's progress stays frozen and undimmed"
          % (_ips_sel,))

# ── a filter that only runs on `change` does not run on the common setup ─────────────────────
# The install picker greys out the games LinuxGSM caps below the host's release, from the host
# selector's change event. With ONE host the select is rendered already selected and never fires
# one, so on the setup most panels have, nothing filtered anything: reported from the panel with
# a screenshot of a capped game listed and selectable after the feature shipped. Reproduced in a
# browser — disabled:false on all four, empty note — and fixed by calling it at load too.
#
# From the AST, because "filterGamesForHost" appears in this file's own comments.
if not esprima:
    skip("manage_servers: the game filter runs on page LOAD, not only on host change",
         "esprima not installed")
else:
    _ms_ast = esprima.parseScript(
        (ROOT / "panel" / "static" / "js" / "manage_servers.js").read_text(encoding="utf-8"),
        {"loc": True}).toDict()
    _dcl_bodies = []

    def _scan_dcl(n):
        if isinstance(n, dict):
            if (n.get("type") == "CallExpression"
                    and ((n.get("callee") or {}).get("property") or {}).get("name") == "addEventListener"
                    and (n.get("arguments") or [{}])[0].get("value") == "DOMContentLoaded"):
                _dcl_bodies.extend((n.get("arguments") or [])[1:2])
            for v in n.values():
                _scan_dcl(v)
        elif isinstance(n, list):
            for v in n:
                _scan_dcl(v)

    _scan_dcl(_ms_ast)
    check(bool(_dcl_bodies),
          "manage_servers: a DOMContentLoaded handler was found to check",
          "none — the check below would pass vacuously")
    _at_load = []
    for _b in _dcl_bodies:
        for _nm in ("filterGamesForHost", "hostChanged"):
            _at_load.extend(_calls_named(_b, _nm))
    check(bool(_at_load),
          "manage_servers: the game filter runs on page LOAD, not only on host change",
          "nothing calls filterGamesForHost/hostChanged at load — with a single host the select "
          "never fires `change`, so every capped game stays selectable")

    # ── ...and an answer about a host that is no longer selected is not applied ──────────────
    # /specs and /api/free-port probe the host over SSH on first use, so replies arrive in the
    # order the hosts answer. Each was applied on arrival: a slow 24.04 host's reply, landing after
    # the operator had switched to a 20.04 one, greyed out four games and blamed "this host".
    # From the AST: inside the fetch callbacks, filterGamesForHost applies only under a
    # _hostStillSelected test, and suggestFreePort bails on one before it touches the port field.
    def _cb_applies(n, tests=(), in_cb=False, out=None):
        out = [] if out is None else out
        if isinstance(n, dict):
            t = n.get("type")
            if t in ("FunctionExpression", "ArrowFunctionExpression"):
                for v in n.values():
                    _cb_applies(v, tests, True, out)
                return out
            if t == "IfStatement":
                _cb_applies(n.get("test"), tests, in_cb, out)
                _cb_applies(n.get("consequent"), tests + (n.get("test"),), in_cb, out)
                _cb_applies(n.get("alternate"), tests, in_cb, out)
                return out
            if (t == "CallExpression" and (n.get("callee") or {}).get("name") == "apply"
                    and in_cb):
                out.append(any(_calls_named(x, "_hostStillSelected") for x in tests))
            for v in n.values():
                _cb_applies(v, tests, in_cb, out)
        elif isinstance(n, list):
            for v in n:
                _cb_applies(v, tests, in_cb, out)
        return out
    _ms_fg = _js_find_fn(_ms_ast, "filterGamesForHost")
    _ms_fg_calls = _cb_applies(((_ms_fg or {}).get("body") or {}).get("body") or [])
    check(bool(_ms_fg_calls) and all(_ms_fg_calls),
          "manage_servers: a host's OS answer is applied only while that host is still selected",
          "callback apply() calls guarded: %r" % (_ms_fg_calls,))
    _ms_fp = _js_find_fn(_ms_ast, "suggestFreePort")
    _ms_fp_bail, _ms_fp_write = [], []

    def _scan_fp(n):
        if isinstance(n, dict):
            if (n.get("type") == "IfStatement" and _calls_named(n.get("test"), "_hostStillSelected")):
                c = n.get("consequent") or {}
                rets = c.get("body") if c.get("type") == "BlockStatement" else [c]
                if any((r or {}).get("type") == "ReturnStatement" for r in rets):
                    _ms_fp_bail.append(((n.get("loc") or {}).get("start") or {}).get("line"))
            if (n.get("type") == "AssignmentExpression"
                    and ((n.get("left") or {}).get("object") or {}).get("name") == "portEl"):
                _ms_fp_write.append(((n.get("loc") or {}).get("start") or {}).get("line"))
            for v in n.values():
                _scan_fp(v)
        elif isinstance(n, list):
            for v in n:
                _scan_fp(v)
    if _ms_fp:
        _scan_fp(_ms_fp)
    check(bool(_ms_fp_write) and bool(_ms_fp_bail) and min(_ms_fp_bail) < min(_ms_fp_write),
          "manage_servers: a free-port answer for another host never rewrites the port field",
          "host-still-selected bail at %r, port write at %r" % (_ms_fp_bail, _ms_fp_write))

# ── A form that appears AFTER page load carries no CSRF token ─────────────────────────────────
# panel.js gives every POST form a hidden csrf_token, once, on DOMContentLoaded, and wraps fetch()
# so every mutating fetch carries the header. A form submitted with form.submit() has neither:
# it is a native POST, so no wrapper runs, and form.submit() fires no 'submit' event either, so a
# delegated listener could not stand in. refreshSection() re-fetches the page and swaps a
# container's innerHTML — the SERVER's markup, without the field panel.js added to the live DOM.
#
# The host page's uninstall form sits in #host-servers-card and is submitted that way, and
# importExisting() refreshes exactly that card: after importing discovered servers, Uninstall
# posted with no token. Measured in a browser against the real panel.js — token present on load,
# null after the swap, present again after ensureCsrfFields().
if not esprima:
    # SKIPPED, not silently absent. These four sat inside `if esprima:` and simply stopped
    # existing without it: the tally is len(results), so the suite reported "95 / 95 checks
    # passed" with four CSRF gates gone and exited 0. A check that did not run has to appear in
    # the count as a check that did not run.
    for _n in ("panel.js exports ensureCsrfFields for markup that arrives after load",
               "panel.js: no page-wide token arming (an injected POST form got the token too)",
               "panel/static/js: a native form.submit() re-arms its CSRF token first",
               "panel/static/js: the submit()-site walk found call sites at all"):
        skip(_n, "esprima not installed (pip install esprima)")
if esprima:
    _csrf_js = (ROOT / "panel" / "static" / "js" / "panel.js").read_text(encoding="utf-8")
    check("window.ensureCsrfFields = function" in _csrf_js,
          "panel.js exports ensureCsrfFields for markup that arrives after load", "not exported")
    # Every POST form a template draws carries the token the server rendered (checked over the
    # templates in unit part294), so nothing walks the page giving forms a token: that walk, on load
    # and after every refreshSection swap, armed an injected <form> too. ensureCsrfFields takes the
    # one form a script is about to submit.
    _ecf = _csrf_js[_csrf_js.index("window.ensureCsrfFields = function"):]
    _ecf = _ecf[:_ecf.index("\n  };") + 5]
    check("querySelectorAll" not in _ecf and "form.tagName !== 'FORM'" in _ecf
          and "ensureCsrfFields(document)" not in _csrf_js and "ensureCsrfFields(cur)" not in _csrf_js,
          "panel.js: no page-wide token arming (an injected POST form got the token too)", _ecf[:300])

    # The general invariant, over the AST rather than the text: every CallExpression of the form
    # <x>.submit() must sit inside a function that also calls ensureCsrfFields. A native submit is
    # the one path the fetch wrapper cannot cover, and form.submit() fires no 'submit' event, so a
    # delegated listener could not stand in for it either.
    def _walk(node, fn_stack, hits):
        t = getattr(node, "type", None)
        pushed = False
        if t in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            fn_stack.append({"node": node, "submits": [], "armed": False})
            pushed = True
        if t == "CallExpression":
            callee = getattr(node, "callee", None)
            prop = getattr(getattr(callee, "property", None), "name", None)
            name = getattr(callee, "name", None) or getattr(
                getattr(callee, "property", None), "name", None)
            if prop == "submit":
                _submit_sites[0] += 1
                if fn_stack:
                    fn_stack[-1]["submits"].append(getattr(node.loc, "start", None))
            if name == "ensureCsrfFields":
                for fr in fn_stack:
                    fr["armed"] = True
        for k in list(getattr(node, "__dict__", {})):
            v = getattr(node, k)
            if isinstance(v, list):
                for e in v:
                    if hasattr(e, "type"):
                        _walk(e, fn_stack, hits)
            elif hasattr(v, "type"):
                _walk(v, fn_stack, hits)
        if pushed:
            fr = fn_stack.pop()
            if fr["submits"] and not fr["armed"]:
                hits.extend(fr["submits"])
        return hits

    _submit_sites = [0]

    def _csrf_submit_sites():
        return _submit_sites[0]

    _naked_submit = []
    for _p in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
        _text = _p.read_text(encoding="utf-8")
        if ".submit()" not in _text:
            continue
        for _loc in _walk(esprima.parseScript(_text, options={"loc": True}), [], []):
            _naked_submit.append("%s:%s" % (_p.name, getattr(_loc, "line", "?")))
    # The positive control: an AST walk that matches nothing passes vacuously.
    check(_csrf_submit_sites() > 0, "panel/static/js: the submit()-site walk found call sites at all",
          "found none, so the gate below proves nothing")
    check(not _naked_submit, "panel/static/js: a native form.submit() re-arms its CSRF token first",
          "form.submit() with no ensureCsrfFields in the same function at: %s" % _naked_submit[:4])

# ── data-no-i18n has to survive a JS write ────────────────────────────────────────────────────
# `walk()` consults the attribute only on the node it is ENTERED at, and the MutationObserver
# enters at the freshly added TEXT node (which has no attributes) or at an appended child — never
# at the guarded ancestor. `el.textContent = x` replaces the children with a brand-new Text node,
# so `<span data-no-i18n>` above it was never read: measured in a browser with LANG='es', a
# guarded span written with textContent 'Online' displayed 'En línea', indistinguishable from an
# unguarded one. Every template-side guard of that shape — #tag-list, #game-version,
# #acct-username, #eu-name — was decorative, and a username called Admin rendered as
# "Administrador".
#
# Structural, because this suite parses JavaScript and cannot execute it. Measured in a browser
# against the real i18n.js before and after: guarded text now stays 'Online' and 'Status' while an
# unguarded control still becomes 'Copias de seguridad'.
_i18n_src = (ROOT / "panel" / "static" / "js" / "i18n.js").read_text(encoding="utf-8")
check("function guardedAbove(" in _i18n_src and "el.parentNode" in _i18n_src,
      "i18n: there is a guardedAbove() that walks up the ancestors", "no ancestor check")
_obs = _i18n_src[_i18n_src.index("new MutationObserver"):]
_obs = _obs[:_obs.index(".observe(")]
_obs_walks = [ln for ln in _obs.splitlines() if "walk(" in ln]
check(bool(_obs_walks) and all("guardedAbove" in ln for ln in _obs_walks),
      "i18n: every walk() the observer starts is gated on guardedAbove first",
      "ungated: %s" % [ln.strip()[:60] for ln in _obs_walks if "guardedAbove" not in ln])
# Catalog lookups are own-property only. The catalog is an ordinary object, so window.I18N[key]
# "found" Object.prototype too, and a player named "constructor" was displayed as
# "function Object() { [native code] }" to anyone not reading English.
_i18n_code = re.sub(r"//[^\n]*", "", _i18n_src)          # comments name the old form
try:
    _i18n_lk = _i18n_code[_i18n_code.index("function i18nLookup("):]
    _i18n_lk = _i18n_lk[:_i18n_lk.index("\n}")]
except ValueError:          # no i18nLookup at all: fail the check below by name, not crash the suite
    _i18n_lk = ""
check("hasOwnProperty.call(" in _i18n_lk and "typeof c[key] === 'string'" in _i18n_lk,
      "i18n: i18nLookup() reads own string keys only", "it can return an inherited member")
check(_i18n_code.count("i18nLookup(") >= 4 and not re.search(r"I18N\s*\[", _i18n_code),
      "i18n: window.t, tText and tAttr all look keys up through it — no bare I18N[key] left",
      "a lookup still indexes the catalog directly")
# A value a SCRIPT changes after the first walk is translated too, and becomes the new English.
# The observer did not watch attributes, and tText/tAttr kept the first value they ever saw as the
# English for good: a poll-updated tooltip stayed English, the next setLang() re-walk wrote the
# translation of the STALE value over it, and an in-place nodeValue update was reverted to the old
# text. Measured in a browser against the old and new i18n.js (Spanish catalog): old — tooltip
# stays English then reverts to "not checked yet", nodeValue 'Reachable' shows 'En línea'; new —
# both translate, and survive setLang es->es and ->en.
try:
    _i18n_obs = _i18n_code[_i18n_code.index("new MutationObserver"):]
    _i18n_obs = _i18n_obs[:_i18n_obs.index("});", _i18n_obs.index(".observe(")) + 3]
except ValueError:
    _i18n_obs = ""
check("attributes:true" in _i18n_obs and "attributeFilter:ATTRS" in _i18n_obs
      and re.search(r"m\.type === 'attributes'.*?guardedAbove\(el\).*?tAttr\(el, m\.attributeName\)",
                    _i18n_obs, re.S) is not None,
      "i18n: the observer translates a title/placeholder/aria-label a script sets later (guard honoured)",
      "attribute changes are not observed, so JS-set tooltips stay English")
try:
    _i18n_tt = _i18n_code[_i18n_code.index("function tText("):_i18n_code.index("function tAttr(")]
    _i18n_ta = _i18n_code[_i18n_code.index("function tAttr("):_i18n_code.index("function guardedAbove(")]
except ValueError:
    _i18n_tt = _i18n_ta = ""
check("cur !== node.__i18nW" in _i18n_tt and "node.__i18nW = out" in _i18n_tt
      and "cur !== el[wk]" in _i18n_ta and "el[wk] = out" in _i18n_ta,
      "i18n: a value a script changed since the last translation is re-seeded as the English",
      "the first value ever seen stays the English, so setLang() writes a stale translation back")
# User-authored names rendered by the SERVER need the same guard: the walker swaps any text node
# that is a catalog key, so a group called "Admin" read "Administrador" beside an Edit box saying
# "Admin", and a member or host called "Test" read "Probar".
def _enclosing_tag(src, needle):
    """The opening tag of the element directly around each occurrence of `needle`."""
    out = []
    for _m in re.finditer(re.escape(needle), src):
        _lt = src.rindex("<", 0, _m.start())
        out.append(src[_lt:src.index(">", _lt) + 1])
    return out


_ug_missing = []
for _tpl, _expr in (("manage_groups.html", "{{ group.name }}</strong>"),
                    ("manage_groups.html", "{{ group.description }}</span>"),
                    ("manage_groups.html", "{{ u.username }}"),
                    ("manage_groups.html", "{{ g.name }}"),
                    ("base.html", "{{ current_user.display_name or current_user.username }}")):
    _tags = _enclosing_tag((TEMPLATES / _tpl).read_text(encoding="utf-8"), _expr)
    if not _tags or any("data-no-i18n" not in _t for _t in _tags):
        _ug_missing.append("%s %s -> %s" % (_tpl, _expr, _tags[:1]))
# A host's name goes through host_label (review 1015a), which guards a remote's own name and leaves
# only the panel host's fixed label to the translator; the guard is checked in the helper itself.
for _expr in ("{{ host_label(s) }}", "{{ host_label(r) }}"):
    if _expr not in (TEMPLATES / "manage_groups.html").read_text(encoding="utf-8"):
        _ug_missing.append("manage_groups.html %s -> missing" % _expr)
_hl_src = (ROOT / "panel" / "db" / "models.py").read_text(encoding="utf-8")
if 'Markup("<span data-host-name data-no-i18n>%s</span>")' not in _hl_src:
    _ug_missing.append("models.py _r21c_host_label: a remote's name is not guarded")
check(not _ug_missing,
      "i18n: user-authored names on the groups page and the sidebar user are marked do-not-translate",
      "unguarded: %s" % _ug_missing)
# ...and the same names on the users page and the audit log: a group called "Admin" or "Moderator"
# (the Quick-role presets' names) read "Administrador"/"Moderador" on /users, and a user or target
# called "Test" or "Server" was translated in the audit trail. The server-rendered console lines too:
# a game line that was exactly "Done" or "Saved" was shown as "Listo" or "Guardado".
_ug2_missing = []
for _tpl, _expr in (("manage_users.html", "{{ user.username }}</strong>"),
                    ("manage_users.html", "{{ user.display_name }}</td>"),
                    ("manage_users.html", "{{ g.name }}"),
                    ("logs.html", "{{ entry.username }}</td>"),
                    ("logs.html", "{{ entry.target }}</td>"),
                    ("server_detail.html", "{{ line }}</div>")):
    _src2 = (TEMPLATES / _tpl).read_text(encoding="utf-8")
    _tags = []
    for _m in re.finditer(re.escape(_expr), _src2):
        _lt = _src2.rindex("<", 0, _m.start())
        _tag = _src2[_lt:_src2.index(">", _lt) + 1]
        if _tag.startswith("<strong"):          # the username is bold inside its guarded cell
            _lt = _src2.rindex("<", 0, _lt)
            _tag = _src2[_lt:_src2.index(">", _lt) + 1]
        _tags.append(_tag)
    if not _tags or any("data-no-i18n" not in _t for _t in _tags):
        _ug2_missing.append("%s %s -> %s" % (_tpl, _expr, [_t for _t in _tags if "data-no-i18n" not in _t][:1] or "none"))
check(not _ug2_missing,
      "i18n: names on the users page and in the audit log, and the console's server-rendered lines, are "
      "marked do-not-translate", "unguarded: %s" % _ug2_missing)
# ...which only helps an element that CARRIES the guard. manage_users.js writes the username into
# #eu-name (the Edit dialog's title) and #cred-user (beside a one-time password that is shown once)
# and neither had it, so on a Spanish panel the account "Admin" was handed on as "Administrador".
_mu_tpl = (TEMPLATES / "manage_users.html").read_text(encoding="utf-8")
for _mu_id in ("eu-name", "cred-user"):
    _mu_tag = re.search(r'<[a-z]+[^>]*\bid="%s"[^>]*>' % _mu_id, _mu_tpl)
    check(_mu_tag is not None and "data-no-i18n" in _mu_tag.group(0),
          "i18n: #%s, which manage_users.js fills with a username, is marked do-not-translate" % _mu_id,
          "found %r" % (_mu_tag.group(0) if _mu_tag else None))

# ── the flash sweep must not close a standing warning ─────────────────────────────────────────
# chrome.js selected every `.alert-dismissible` in the document at T+6s, and nags.js gives the
# OS-updates banner that class to park its close button — so the panel's "System updates waiting /
# N security" warning erased itself six seconds after every page load, recorded no dismissal, and
# flickered back on the next visibility poll. A flash is a transient reply to something the user
# just did; a standing warning is not. Measured in a browser: banner still there, flash dismissed.
_chrome_src = (ROOT / "panel" / "static" / "js" / "chrome.js").read_text(encoding="utf-8")
check("'.flash-container .alert-dismissible'" in _chrome_src
      or '".flash-container .alert-dismissible"' in _chrome_src,
      "chrome: the 6s auto-dismiss is scoped to the flash container",
      "it still sweeps every .alert-dismissible on the page")

# ── the tag chips are repainted into an element that exists ───────────────────────────────────
# `msrv-tags-<id>` was the container on the deleted /servers/manage page, so the lookup had been
# returning null ever since: the row kept its old chips after a save, and the dashboard's tag
# FILTER reads its truth from those very chips, so filtering by a tag just added hid the server
# that now carries it.
_tags_src = (ROOT / "panel" / "static" / "js" / "server_tags.js").read_text(encoding="utf-8")
_dash_tpl = (ROOT / "panel" / "templates" / "dashboard.html").read_text(encoding="utf-8")
check("getElementById('srv-tags-' + serverId)" in _tags_src
      and "getElementById('msrv-tags-" not in _tags_src,
      "tags: the chip repaint targets the id the dashboard actually renders",
      "still looking up msrv-tags-<id>")
check('id="srv-tags-{{ srv.id }}"' in _dash_tpl,
      "tags: ...and the dashboard renders it", "no srv-tags-<id> container")
# ...and the repainted chip is the SAME chip: the dashboard's carries a bell-slash and a title for
# a tag that mutes alerts, and chip() built only name and colour, so every repaint (opening the
# dialog, even to cancel; saving) silently dropped the sign that the server's alerts are muted.
_chip_fn = _tags_src[_tags_src.index("function chip(tag)"):]
_chip_fn = _chip_fn[:_chip_fn.index("\n  }\n")]
check("el.textContent = tag.name" in _chip_fn,
      "tags: (control) the chip() slice is the chip builder", "sliced the wrong function")
check("bi bi-bell-slash" in _chip_fn and "Alerts are muted for this tag" in _chip_fn
      and "tagMuted(tag)" in _chip_fn and "TAGS[i].notify" in _tags_src,
      "tags: a repainted chip keeps the muted-alerts marker the dashboard renders",
      "chip() drops the bell-slash/title, so a repaint hides that alerts are muted")
# ...and each row's "N server(s)" is how many servers a Delete would strip the tag from. /api/tags
# filters server_ids to the viewer's own servers, so counting them showed a delegated admin
# "0 server(s)" on a tag other hosts' servers carry; server_count is the panel-wide total.
_rtl_fn = _tags_src[_tags_src.index("function renderTagList()"):]
_rtl_fn = re.sub(r"//[^\n]*", "", _rtl_fn[:_rtl_fn.index("\n  }\n")])
check("' server(s)'" in _rtl_fn,
      "tags: (control) the renderTagList() slice is the row renderer", "sliced the wrong function")
check("tag.server_count" in _rtl_fn and "(tag.server_ids || []).length + ' server(s)'" not in _rtl_fn,
      "tags: the tag list counts every server a Delete would touch, not only the viewer's",
      "renderTagList counts the filtered server_ids")

# ── a file called "Backups" must not be renamed by the translator ─────────────────────────────
# A directory can legitimately be called Backups, Console, Status or Log — all keys in
# panel/translations/*/ — and without a guard the browser renders the name of a directory that does not
# exist under that name, in the listing, the breadcrumb, the upload-destination label and the
# editor header. `backups/` is a standard LinuxGSM directory. The file already knew: _conflictNode
# guards the overwrite label for exactly this reason.
_sf_src = (ROOT / "panel" / "static" / "js" / "server_files.js").read_text(encoding="utf-8")
_sf_missing = []
for _label, _needle in (
        ("the row's name span", "class=\"fb-row-name\" data-no-i18n>'+esc(opts.name)"),
        ("each breadcrumb segment", "'+esc(acc)+'\" data-no-i18n>'+esc(p)+'"),
        ("the upload destination", "dest.setAttribute('data-no-i18n','')"),
        ("the editor header", "_ep.setAttribute('data-no-i18n','')")):
    if _needle not in _sf_src:
        _sf_missing.append(_label)
check(not _sf_missing, "files: every element holding a path segment is marked do-not-translate",
      "unguarded: %s" % _sf_missing)


# ── the file browser's toolbar fits a phone, and its path keeps a name's spaces ────────────────
# The path and the two upload buttons shared one flex row that could neither wrap nor shrink, and a
# folder name is one long word: at 375px inside "hang44-wwwwwwwwwwwwww" Upload folder ended at
# x=383, the page was 383px wide and panned sideways under the finger (measured in a real browser,
# as was the fix). Separately the path's segments collapsed spaces, so "a  b" read as "a b". What
# fixes both is CSS in server_files.html plus the toolbar's own classes, so that is what is read
# here; the real-browser measurement is in the PR. Each part is its own check, because each is
# needed: no wrap and the buttons cannot leave the path's row; no min-width:0 and neither the
# toolbar nor the path can be narrower than the longest name in it; no one-row toolbar from lg up
# and a deep path on a desktop pushes the buttons to a row of their own (a wrapping row breaks by
# the path's one-line width), where before the fix the path wrapped beside them.
def _css_decls(body):
    """Return {property: value} for the declarations in one rule's body, whitespace collapsed."""
    decls = {}
    for decl in body.split(";"):
        if ":" in decl:
            prop, val = decl.split(":", 1)
            decls[prop.strip().lower()] = " ".join(val.split())
    return decls


def _css_walk(css, outer, rules):
    """Add each rule in `css` to `rules`, keyed by `outer` (the enclosing blocks' preludes) + selector.

    A block whose body holds blocks of its own (@media, @supports, a nested rule) is walked with
    its prelude added to `outer`. The prelude is the text since the last rule or `;`-ended
    statement before the `{`, so an @import above a rule does not become part of its selector.
    """
    at = 0
    while css.find("{", at) >= 0:
        start = css.find("{", at)
        prelude = " ".join(css[at:start].rsplit(";", 1)[-1].split())
        depth, end = 1, start + 1
        while depth and end < len(css):
            depth += {"{": 1, "}": -1}.get(css[end], 0)
            end += 1
        body = css[start + 1:end - 1]
        if "{" in body:
            _css_walk(body, outer + prelude + " ", rules)
        else:
            for sel in prelude.split(","):
                rules.setdefault(outer + " ".join(sel.split()), {}).update(_css_decls(body))
        at = end


def _css_rules(html):
    """Selector -> {property: value} over every <style> block of `html`, with comments stripped.

    A rule naming several selectors gives each the same declarations, and a later rule wins per
    property. A rule inside a block is keyed with that block's prelude in front: `.x` inside
    `@media (min-width: 992px)` is "@media (min-width: 992px) .x". So a check of `.x` reads only
    the rule that applies at every width, and a rule moved into a media query reads as gone.
    """
    rules = {}
    for block in re.findall(r"<style\b[^>]*>(.*?)</style>", html, re.S):
        _css_walk(re.sub(r"/\*.*?\*/", "", block, flags=re.S), "", rules)
    return rules


_css_ctl = _css_rules("<style>@import url(x.css); .a { b: c } @media (min-width: 1px) { .a { b: d }"
                      " .e, .f { g: h } } .i{j:k}</style>")
check(_css_ctl == {".a": {"b": "c"}, "@media (min-width: 1px) .a": {"b": "d"},
                   "@media (min-width: 1px) .e": {"g": "h"}, "@media (min-width: 1px) .f": {"g": "h"},
                   ".i": {"j": "k"}},
      "files toolbar: (control) the CSS reader keys a rule inside @media by the media query, so a "
      "rule moved into one does not pass for a rule that always applies", repr(_css_ctl))
_sfh = srcs.get("server_files.html", "")
_sfh_css = _css_rules(_sfh)
_sfh_tb = re.search(r'<div class="([^"]*\bfb-toolbar\b[^"]*)">(.*?)\n    </div>', _sfh, re.S)
_sfh_up = re.search(r'<div class="([^"]*\bfb-upload\b[^"]*)">(.*?)\n      </div>', _sfh, re.S)
_sfh_tbc = _sfh_tb.group(1).split() if _sfh_tb else []
_sfh_upc = _sfh_up.group(1).split() if _sfh_up else []
check(_sfh_tb is not None and '<span id="breadcrumb"' in _sfh_tb.group(2),
      "files toolbar: (control) the toolbar holding the path is still there to check",
      "no <div class=\"... fb-toolbar\"> around #breadcrumb — re-point these gates at it")
check("flex-wrap" in _sfh_tbc,
      "files toolbar: it wraps, so the upload buttons drop below a long path instead of running "
      "off a phone's screen", "classes: %r" % _sfh_tbc)
check("flex-lg-nowrap" in _sfh_tbc,
      "files toolbar: from lg up it keeps one row, so a deep path wraps beside the upload buttons "
      "as it did before the fix instead of pushing them to a row of their own (flex-lg-nowrap)",
      "classes: %r" % _sfh_tbc)
_sfh_shrink = [s for s in (".fb-toolbar", "#breadcrumb")
               if _sfh_css.get(s, {}).get("min-width") != "0"]
check(not _sfh_shrink,
      "files toolbar: the toolbar and the path may shrink below their longest folder name "
      "(min-width: 0)", "a flex item never shrinks below its longest word without it: %r"
      % _sfh_shrink)
check(_sfh_up is not None and 'data-action="_clickUpload"' in _sfh_up.group(2)
      and 'data-action="_clickUploadDir"' in _sfh_up.group(2)
      and "flex-wrap" in _sfh_upc,
      "files toolbar: Upload and Upload folder are one group, so they move to their own row "
      "together", "group: %r" % _sfh_upc)
check("flex-lg-shrink-0" in _sfh_upc,
      "files toolbar: from lg up the button group keeps its width, so the path takes all the "
      "shrinking and Upload folder does not wrap under Upload (flex-lg-shrink-0)",
      "group: %r" % _sfh_upc)
_sfh_seg = _sfh_css.get("#breadcrumb a", {})
check(_sfh_seg.get("white-space") == "break-spaces",
      "files toolbar: a path segment keeps every space, one at the end too (white-space: "
      "break-spaces) — 'a  b' does not read as 'a b', nor ' x' as 'x'", repr(_sfh_seg))
_sfh_whole = {"max-width": "100%", "overflow-wrap": "anywhere"}
check(all(_sfh_seg.get(k) == v for k, v in _sfh_whole.items())
      and "text-overflow" not in _sfh_seg and _sfh_seg.get("overflow", "visible") == "visible",
      "files toolbar: a path segment too long for the card wraps inside its link and shows the "
      "whole name, instead of widening the page or ending in an ellipsis",
      "want %r and no overflow/text-overflow, have %r" % (_sfh_whole, _sfh_seg))
check(_sfh_seg.get("vertical-align") == "top"
      and _sfh_css.get("#breadcrumb", {}).get("line-height") == "1.5rem",
      "files toolbar: each path link is a 24px-tall target, level with the slashes beside it",
      "a 1.5rem line, and vertical-align:top for a wrapped name's first line; have %r / %r"
      % (_sfh_seg.get("vertical-align"), _sfh_css.get("#breadcrumb", {}).get("line-height")))
check(_sfh_seg.get("min-inline-size") == "1.5rem"
      and _sfh_seg.get("display") in ("inline-block", "inline-flex"),
      "files toolbar: each path link is at least 24px wide too, so a folder called 'a' or 'tf' "
      "is not a 7px target (min-inline-size: 1.5rem, on a box an inline <a> is not)",
      repr(_sfh_seg))
_sfh_dest = _sfh_css.get("#upload-dest", {})
check(_sfh_dest.get("white-space") == "break-spaces" and _sfh_dest.get("overflow-wrap") == "anywhere",
      "files toolbar: the drop overlay names the folder with its spaces too, and wraps a long "
      "name (#upload-dest: white-space: break-spaces; overflow-wrap: anywhere)", repr(_sfh_dest))
# A LinuxGSM setting's KEY is an identifier the operator types into the Raw tab, not prose: `port`
# is a catalog key (es: "puerto") and is in nearly every _default.cfg, so a Spanish operator saw a
# setting called "puerto" and could write puerto="27016", which LinuxGSM ignores. The input is
# guarded too — its placeholder is the setting's default VALUE.
_fh_at = _sf_src.find("function fieldHtml(")
_fh_body = _sf_src[_fh_at:_sf_src.find("\n}\n", _fh_at)] if _fh_at != -1 else ""
check("'<span class=\"fb-key\" data-no-i18n>'+esc(s.key)" in _fh_body
      and "form-control-sm\" data-no-i18n data-key=" in _fh_body,
      "files: a LinuxGSM setting's key (and its default placeholder) is never translated",
      "fieldHtml found=%r; the .fb-key span or the input lost data-no-i18n" % bool(_fh_body))

# ── the document-wide drop suppression must not take the textareas with it ────────────────────
# preventDefault() on a bubbled event still cancels the default action, so suppressing the
# browser's own file-drop handler document-wide also cancelled drops into this page's three
# textareas: dragging a selection into the raw config editor did nothing, on this page only.
check("closest('textarea, input" in _sf_src,
      "files: the drop suppression exempts form controls", "a drop into the editor is cancelled")

# ── 0b. the server tab bar is the SAME set of destinations on both pages ──────────────────────
# server_detail.html and server_files.html each render the tab strip, and server_files.html even
# documents the rule ("same set as the server detail page"). It drifted anyway: History was on the
# detail page only, so from Files & Config there was no way to reach it. Prose does not enforce
# itself, so compare the two.
def _tab_labels(src, nav_id):
    m = re.search(r'<ul[^>]*id="%s"[^>]*>(.*?)</ul>' % nav_id, src, re.S)
    if not m:
        return None
    out = []
    for li in re.findall(r"<li\b.*?</li>", m.group(1), re.S):
        if "toggleLayoutEdit" in li:
            continue      # a control, not a destination — the detail page alone can rearrange
        text = re.sub(r"<[^>]+>", "", li)
        text = re.sub(r"\s+", " ", text).replace("&amp;", "&").strip()
        if text:
            out.append(text)
    return out


_detail_tabs = _tab_labels(srcs.get("server_detail.html", ""), "sdtab-nav")
_files_tabs = _tab_labels(srcs.get("server_files.html", ""), "sftab-nav")
check(_detail_tabs and _files_tabs and _detail_tabs == _files_tabs,
      "templates: Files & Config offers the same server tabs, in the same order, as the detail page",
      "detail=%s files=%s" % (_detail_tabs, _files_tabs))

# ── 0c. confirmDialog's raw `body:` may only carry markup the panel itself wrote ───────────────
# The dialog has three body options: bodyText (assigned via textContent — safe for anything),
# bodyNode (a DOM node, appended), and body (interpolated straight into innerHTML). Only the last
# is an HTML sink, and it exists so a caller can bold a word. Today both callers escape their one
# dynamic value with escapeHtml(); this makes that a rule rather than a habit, because the day one
# does not is an XSS carrying the server's own data.
def _direct_body_args(src):
    """Every `body:` that is a DIRECT key of a confirmDialog({...}) call, with its expression.

    Walks brace/paren depth rather than pattern-matching: the onConfirm callbacks are full of
    fetch(..., {body: JSON.stringify(...)}), which is a different `body` entirely."""
    out = []
    for m in re.finditer(r"confirmDialog\s*\(\s*\{", src):
        i, depth, key_start = m.end(), 1, m.end()
        while i < len(src) and depth:
            ch = src[i]
            if ch in "\'\"":                       # skip over a string literal wholesale
                q, i = ch, i + 1
                while i < len(src) and src[i] != q:
                    i += 2 if src[i] == "\\" else 1
            elif ch in "{([":
                depth += 1
            elif ch in "})]":
                depth -= 1
                if not depth:
                    break
            elif ch == "," and depth == 1:
                key_start = i + 1
            elif depth == 1 and src.startswith("body", i) and re.match(r"body\s*:", src[i:]):
                if src[key_start:i].strip() in ("", ","):      # a key, not part of another word
                    j, d2 = i + src[i:].index(":") + 1, 0
                    val = []
                    while j < len(src):
                        c = src[j]
                        if c in "\'\"":
                            q = c; val.append(c); j += 1
                            while j < len(src) and src[j] != q:
                                val.append(src[j]); j += 2 if src[j] == "\\" else 1
                            val.append(q)
                        elif c in "{([":
                            d2 += 1; val.append(c)
                        elif c in "})]":
                            if d2 == 0:
                                break
                            d2 -= 1; val.append(c)
                        elif c == "," and d2 == 0:
                            break
                        else:
                            val.append(c)
                        j += 1
                    out.append((src[:i].count("\n") + 1, "".join(val).strip()))
            i += 1
    return out


_raw_body = []
for _name, _src in srcs.items():
    for _line, _expr in _direct_body_args(_src):
        # Strip the literal text so only the code skeleton is left.
        _bare = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "", _expr)
        # escapeHtml(x) is the sanctioned wrapper — remove the whole call, argument included. _esc
        # is server_detail.html's one-line alias for it. Named explicitly, so the allow-list stays a
        # short reviewable list rather than "anything that looks like a call".
        _bare = re.sub(r"(?:escapeHtml|_esc)\s*\((?:[^()]|\([^()]*\))*\)", "", _bare)
        # Only CONCATENATION injects. `body: body` hands over a string built (and escaped) above,
        # and `note ? … : …` is a truthiness test — neither puts the identifier into the markup.
        # `'<b>' + name` does, and that is the shape this looks for.
        _dyn = (re.findall(r"\+\s*([A-Za-z_$][\w$.]*)", _bare)
                + re.findall(r"([A-Za-z_$][\w$.]*)\s*\+", _bare))
        if _dyn:
            _raw_body.append("%s:%d %s" % (_name, _line, ", ".join(sorted(set(_dyn)))[:48]))
check(not _raw_body,
      "confirmDialog: a raw body: interpolates nothing but escapeHtml() output (bodyText is the safe one)",
      "; ".join(_raw_body[:3]))

# ── 0d. no NEW unescaped value may reach an HTML sink in panel/static/js ────────────────────────────
# Moving the page scripts out of the templates put 306KB of JavaScript in front of the analysers
# for the first time, and ~200 innerHTML findings appeared — on code that had not changed. Reading
# them found one that mattered: the map name, which the QUERIED GAME SERVER supplies, went into
# innerHTML raw on two pages. That is fixed; this stops the next one.
#
# Of 258 HTML sinks, 219 are provably static or escaped. The remainder are numbers from our own
# API and markup fragments composed a few lines above, which this cannot follow — so they are
# recorded in tests/html_sink_baseline.json by the NAMES they interpolate. A new unescaped value
# is a new name, and fails. Shrinking the baseline is always welcome; growing it needs a reason.
# tfHtml (i18n.js) escapes the translated sentence and every value — except one given as
# {html: …}, markup its caller built. So tfHtml counts as an escaper, and each {html: …} value is a
# sink of its own below: its parts must be escaped exactly as an innerHTML's would.
_ESCAPERS = ("escapeHtml", "_esc", "esc", "e", "tfHtml")
# tfHtml's raw-markup value under any spelling of its key: `html:`, `'html':` or `"html":` (i18n.js
# tests `'html' in v`, so all three are the same key; only the bare one was read, review 1012a).
# `+=` appends markup as much as `=` sets it (review 1015a: `el.innerHTML += '<li>' + d.name` was no
# sink at all). A `${…}` in a template literal is refused everywhere by _r20d_template_interps.
_SINK = re.compile(r"(\.innerHTML|\.outerHTML)\s*\+?=\s*|insertAdjacentHTML\s*\(|[{,]\s*['\"]?html['\"]?\s*:\s*")


# Keywords after which an expression starts: a `/` there opens a regex literal.
_R23D_OPERAND_KEYWORDS = frozenset(("return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
                                    "throw", "case", "do", "else", "yield", "await"))


def _r23d_operand_due(before):
    """Is an operand due after JS text `before` (its previous token; see _r23d_regex_end)?"""
    _t = before.rstrip()
    # A comment is not a token: the one before it decides (review 1016b: `= /* c */ /'/` divided, so
    # the regex's quote opened a string that hid what followed; review 1016c: so did `= // c` and a
    # regex on the next line).
    _prev = None
    while _prev != _t:
        _prev, _t = _t, _r26d_drop_line_comment(_t)
        while _t.endswith("*/") and "/*" in _t[:-2]:
            _t = _t[:_t.rindex("/*", 0, len(_t) - 2)].rstrip()
    if _t.endswith(("++", "--")):
        return False
    if _t.endswith(")"):
        # The `)` closing an if/while/for/with head is followed by a statement, not an operator
        # (review 1016b: `if (x) /'/.test(s)` divided).
        return _r25d_closes_head(_t)
    _word = re.search(r"(?<![\w$.])[A-Za-z_$][\w$]*$", _t)
    if _word:
        return _word.group(0) in _R23D_OPERAND_KEYWORDS
    return _t[-1:] in tuple("(,=:[!&|?{};+-*%<>~^") + ("",)


def _r25d_closes_head(text):
    """Does the `)` ending JS `text` close the head of an if, while, for or with?

    Read back from the end, stepping over each quoted string whole (review 1016c: a `)` inside
    one, `if (s == ')')`, was counted, so the head was not found and the regex after it divided).
    """
    _depth, _k = 0, len(text) - 1
    while _k >= 0:
        _c = text[_k]
        if _c in "'\"`":
            _k -= 1
            while _k >= 0 and not (text[_k] == _c and text[_k - 1:_k] != "\\"):
                _k -= 1
        else:
            _depth += {")": 1, "(": -1}.get(_c, 0)
            if _depth == 0:
                return bool(re.search(r"(?<![\w$.])(?:if|while|for|with)\s*$", text[:_k]))
        _k -= 1
    return False


def _r26d_drop_line_comment(text):
    """`text` without the `//` comment that ends its last line, if one does (a quote opens a string)."""
    _nl = text.rfind("\n") + 1
    _line, _q, _k = text[_nl:], None, 0
    while _k < len(_line):
        _c = _line[_k]
        if _q:
            _k += 1 if _c == "\\" else 0
            _q = None if _c == _q else _q
        elif _c in "'\"`":
            _q = _c
        elif _line.startswith("//", _k):
            return text[:_nl + _k].rstrip()
        _k += 1
    return text


# What the previous token is, read off a copy of the source in which every comment, string,
# template literal's text and regex literal is blanked: built FORWARD once per source, so a `//`
# in a block comment, in a template literal that began lines earlier, or in a regex's [class] is
# never taken for a line comment (review 1016e: reading only the last line before a `/` cut the
# text at those; it then ended in `:` or `[`, and the division after it read as a regex that
# swallowed the names up to the next `/`).
_R28D_NEUTRAL = {}


def _r28d_neutral(src):
    """`src`, the same length, with each comment, string, template text and regex literal blanked.

    A string or a regex reads as `0` (a value) followed by spaces, a comment as spaces, and a
    template literal's ${…} stays code.
    """
    if src not in _R28D_NEUTRAL:
        out, i, tpl, text = [], 0, [], False
        while i < len(src):
            i, text = _r28d_text_step(src, i, out, tpl) if text else _r28d_code_step(src, i, out, tpl)
        _R28D_NEUTRAL[src] = "".join(out)
    return _R28D_NEUTRAL[src]


def _r28d_text_step(src, i, out, tpl):
    """One step through a template literal's text at src[i]: (the next index, still in its text?)."""
    if src.startswith("${", i):
        out.append("${")
        tpl.append(0)
        return i + 2, False
    if src[i] == "\\":
        out.append(" " * len(src[i:i + 2]))
        return i + 2, True
    out.append(" ")
    return i + 1, src[i] != "`"


def _r28d_code_step(src, i, out, tpl):
    """One step through code at src[i]: (the next index, now in a template literal's text?)."""
    c, j = src[i], _r28d_span_end(src, i, out)
    if j is not None:
        out.append((" " if src.startswith(("//", "/*"), i) else "0") + " " * (j - i - 1))
        return j, False
    if c == "`":
        out.append("0")
        return i + 1, True
    if tpl and c == "}" and tpl[-1] == 0:
        tpl.pop()
        out.append(" ")
        return i + 1, True
    if tpl and c in "{}":
        tpl[-1] += 1 if c == "{" else -1
    out.append(c)
    return i + 1, False


def _r28d_text_end(src, i):
    """The index past the comment or the '…'/"…" string opened at src[i] (or at its line's end)."""
    if src[i] != "/":
        _j = i + 1
        while _j < len(src) and src[_j] not in (src[i], "\n"):
            _j += 2 if src[_j] == "\\" else 1
        return min(_j + 1, len(src))
    _j = src.find("\n" if src[i + 1] == "/" else "*/", i + 2)
    return len(src) if _j < 0 else _j + (0 if src[i + 1] == "/" else 2)


def _r28d_span_end(src, i, out):
    """The index past a comment, a '…' or "…" string, or a regex literal opened at src[i], else None."""
    if src.startswith(("//", "/*"), i) or src[i] in "'\"":
        return _r28d_text_end(src, i)
    if src[i] == "/" and _r23d_operand_due("".join(out[-200:])):
        return _r28d_regex_close(src, i)
    return None


def _r23d_regex_end(src, i):
    """The index past a regex literal opened by the `/` at src[i], or None when a `/` there divides.

    A regex opens where an operand is due, read by the previous token: an operator, an opening
    bracket, `,`, `;`, an expression keyword, or nothing; not a name, a value, a closing bracket or
    a postfix ++/-- (review 1015d: `/'/g` in a sink's expression opened a "string" at its quote,
    which swallowed the names after it, the one direction this gate must never fail in).
    """
    if not _r23d_operand_due(_r28d_neutral(src)[max(0, i - 200):i]):  # the previous token is all that is read
        return None
    return _r28d_regex_close(src, i)


def _r28d_regex_close(src, i):
    """The index past the regex literal whose opening `/` is src[i], or None when its line ends first."""
    _j, _cls = i + 1, False
    while _j < len(src) and src[_j] != "\n":
        if src[_j] == "\\":
            _j += 2
            continue
        if src[_j] == "/" and not _cls:
            return _j + 1
        _cls = (_cls or src[_j] == "[") and src[_j] != "]"
        _j += 1
    return None


def _js_expr_at(src, i):
    """One JS expression from i, stopping at a statement end outside any bracket or string."""
    out, depth = [], 0
    while i < len(src):
        c = src[i]
        _rx = _r23d_regex_end(src, i) if c == "/" and src[i:i + 2] not in ("//", "/*") else None
        if _rx is not None:
            out.append("/r/")       # a regex literal is neither a string nor a name
            i = _rx
            continue
        # Comments are SKIPPED, not read. A trailing `// …` on a sink line is prose, and prose
        # contains semicolons and apostrophes — which this loop would otherwise treat as "the
        # statement ended" and "a string opened". Both make the scanned expression SHORTER, i.e.
        # fewer interpolated names flagged, which is the one direction a gate must never fail in.
        # Demonstrated while annotating tailscale.js: a `// nosemgrep - …; the latency is Number()`
        # cut the line-77 expression off at the semicolon and its signature silently lost two names.
        if src[i:i + 2] == "//":
            i = src.find("\n", i)
            if i == -1:
                break
            continue
        if src[i:i + 2] == "/*":
            j = src.find("*/", i + 2)
            i = len(src) if j == -1 else j + 2
            continue
        if c in "'\"`":
            q = c; out.append(c); i += 1
            while i < len(src) and src[i] != q:
                out.append(src[i]); i += 2 if src[i] == "\\" else 1
            out.append(q)
        elif c in "([{":
            depth += 1; out.append(c)
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1; out.append(c)
        elif c == ";" and depth == 0:
            break
        else:
            out.append(c)
        i += 1
    return "".join(out)


# A regex literal in a sink's expression is skipped, a division is not (control, review 1015d).
_r23d_rx_ctl = [_js_expr_at(_x, 0) for _x in (
    "s.replace(/'/g, '') + d.name; x", "i++ / 2 + d.name + '</b>'; x", "a / b + d.name; x",
    "(function(){ return /'/.test(s) })() ? '' : d.name; x",
    # After a block comment, and after an if's head (review 1016b).
    "/* c */ /'/.test(s) ? '' : d.name; x", "(function(){ if (x) /'/.test(s) })() ? '' : d.name; x",
    # After a `)` inside a string in an if's head, and after a line comment (review 1016c).
    "(function(){ if (s == ')') /'/.test(s) })() ? '' : d.name; x", "// c\n /'/.test(s) ? '' : d.name; x",
    # A `//` that is no comment, before a division: in a block comment, in a template literal that
    # began on an earlier line, and in a regex's class (review 1016e).
    "a /* see http://x */ / d.name / 2; x", "`<a href=\"\nhttps://x/\">` + n / d.name / 2; x",
    "s.match(/[//]/) ? a / d.name / 2 : 0; x")]
# Exact: a quote opened at the regex runs to the end of the text, which still holds d.name and
# hides it as string text, so "d.name in it" could not fail.
check(_r23d_rx_ctl == ["s.replace(/r/g, '') + d.name", "i++ / 2 + d.name + '</b>'", "a / b + d.name",
                       "(function(){ return /r/.test(s) })() ? '' : d.name",
                       " /r/.test(s) ? '' : d.name", "(function(){ if (x) /r/.test(s) })() ? '' : d.name",
                       "(function(){ if (s == ')') /r/.test(s) })() ? '' : d.name", "\n /r/.test(s) ? '' : d.name",
                       "a  / d.name / 2", "`<a href=\"\nhttps://x/\">` + n / d.name / 2",
                       "s.match(/r/) ? a / d.name / 2 : 0"],
      "sinks: a regex literal's quote in a sink's expression does not hide the names after it (control)",
      repr(_r23d_rx_ctl))


_ESC_ALIAS_FN = (r"function\s+([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{\s*"
                 r"return\s+(?:window\.)?(?:%s)\s*\(\s*\2\s*\)\s*;?\s*\}")
_ESC_ALIAS_VAR = r"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:window\.)?(?:%s)\s*;"


def _escapers_in(src):
    """_ESCAPERS plus this file's own one-line pass-through aliases.

    `function tsEsc(s){ return window.escapeHtml(s); }` is an escaper by any reading, but the scan
    below only knew the names in _ESCAPERS — so the moment the Tailscale pages' scripts moved out
    of a <script> block and into panel/static/js, four provably-escaped sinks read as unescaped and
    wanted twelve baseline entries. Detecting the alias keeps the baseline a reviewable list.

    Deliberately exact: same single parameter, handed straight back out, nothing else in the body.
    Anything that transforms its argument is not a pass-through and does not count."""
    names = set(_ESCAPERS)
    for _ in range(3):                      # aliases of aliases; `var escA = esc` is one already
        alt = "|".join(re.escape(n) for n in sorted(names))
        grew = False
        for pat in (_ESC_ALIAS_FN % alt, _ESC_ALIAS_VAR % alt):
            for m in re.finditer(pat, src):
                if m.group(1) not in names:
                    names.add(m.group(1))
                    grew = True
        if not grew:
            break
    return tuple(sorted(names))


# A string literal (kept) or a comment (dropped), whichever starts first.
_R20D_STR_OR_COMMENT = re.compile(r"""('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`)|//[^\n]*|/\*.*?\*/""",
                                  re.S)


def _r20d_drop_comments(expr):
    """`expr` with its comments dropped, never a `//` inside a string literal.

    A plain `//…` strip cut every `'<a href="https://…' + x.name` at the URL's `//`, and the value
    after it left the gate (review 1013a).
    """
    return _R20D_STR_OR_COMMENT.sub(lambda m: m.group(1) or "", expr)


def _r16d_direct_sigs(_src):
    """The unescaped-value signatures of the expressions sitting directly at one script's sinks."""
    _sigs = set()
    for _m in _SINK.finditer(_src):
        _expr = _js_expr_at(_src, _m.end())
        # Drop comments first: a trailing "// nosemgrep" would otherwise read as an interpolation.
        _expr_nc = _r20d_drop_comments(_expr)
        _bare = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`", "", _expr_nc)
        for _fn in _escapers_in(_src):
            _bare = re.sub(r"\b%s\s*\((?:[^()]|\([^()]*\))*\)" % _fn, "", _bare)
        # The \(* / \)* matter: `'…' + (d.url || '') + '…'` is the single most common way a value
        # is interpolated here, and without them the identifier is never adjacent to the `+` —
        # the whole expression reads as "nothing dynamic". That blind spot hid a real unescaped
        # remote-host value (s.tailscale_ip, manage_remotes.js) through a review that was
        # explicitly looking for it. Cheap to allow; it costs some ternary CONDITIONS showing up
        # as names, which is the safe direction for a gate that only has to notice a NEW one.
        _dyn = sorted(set(re.findall(r"\+\s*\(*\s*([A-Za-z_$][\w$.]*)", _bare)
                          + re.findall(r"([A-Za-z_$][\w$.]*)\s*\)*\s*\+", _bare)))
        if _dyn:
            _sigs.add(",".join(_dyn))
    return _sigs


_found = {}
for _p in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
    _sigs_d = _r16d_direct_sigs(_p.read_text(encoding="utf-8"))
    if _sigs_d:
        _found.setdefault(_p.name, set()).update(_sigs_d)

# ── 0d-ii. ...including markup ACCUMULATED into a variable first ───────────────────────────────
# The scan above only reads the expression sitting directly at a sink. That is a real blind spot,
# and it hid a real bug: manage_remotes.js builds `html` across a dozen `html += '<…>' + value`
# lines and then hands it to setModalBody(), which does `el.innerHTML = html`. At the sink the
# expression is the bare identifier `html` — nothing dynamic, nothing to report — so four
# remote-host-controlled values (tailscale_ip, dns_name, old_host, new_host) walked straight past
# the gate that exists to catch exactly them.
#
# This does the one extra hop, and ONLY for the shape that shipped that bug:
#
#   1. find the variables handed to a sink as a bare name — `x.innerHTML = name`,
#      `insertAdjacentHTML(…, name)`, or a call to a helper that assigns its own parameter to
#      innerHTML (setModalBody is the one here; detected, not hardcoded);
#   2. of those, keep the ones BUILT BY APPENDING MARKUP (`name += '…<tag…'`) — that is what makes
#      the variable an HTML buffer rather than a coincidence of naming;
#   3. report a dynamic value only where it is interpolated DIRECTLY ADJACENT to a markup literal,
#      which is the thing that actually injects.
#
# Deliberately narrow. A wider version (any `+` anywhere in any statement building any sink-bound
# name) was tried first and produced a long tail of false positives — reused local names across
# functions, ternary CONDITIONS, helpers that escape internally — which would have had to be
# absorbed into the baseline, and a baseline that large stops being a reviewable list of
# exceptions. Catching the shipped bug shape with no noise beats catching everything with 8.
# Deliberately NOT anchored to the start of a statement. The line that shipped the bug is
#   `if (status.tailscale_ip) html += '<code>' + status.tailscale_ip + '</code>';`
# — the append sits after an `if (…)`, so a start-of-line anchor misses it entirely. Precision
# comes from the `_bound` filter below (the name must actually reach a sink), not from position.
_ACCUM_MARKUP = re.compile(r"""\b([A-Za-z_$][\w$]*)\s*\+=""")

# A dynamic name interpolated straight onto a markup literal: `'…<b>' + value` / `value + '</b>…'`.
# The trailing (?!\s*\?) matters: in `'<td>' + (g.protected ? '<button…' : '<button…')` the name
# is the ternary's CONDITION — it decides which literal is used, it is never itself interpolated.
_ADJACENT = (r"""'[^'\n]*<[A-Za-z/][^'\n]*'\s*\+\s*\(*\s*([A-Za-z_$][\w$.]*)(?![\w$.])(?!\s*\?)""",
             r"""([A-Za-z_$][\w$.]*)\s*\)*\s*\+\s*'[^'\n]*<[A-Za-z/][^'\n]*'""")


def _html_sink_helpers(src):
    """Function names whose single parameter is assigned to .innerHTML/.outerHTML inside them."""
    out = set()
    for name, params, body in _fn_bodies(src):
        param = params.strip()
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", param):
            continue
        if re.search(r"\.(?:inner|outer)HTML\s*=\s*%s\b" % re.escape(param), body):
            out.add(name)
    return out


def _sink_bound_names(src, helpers):
    """Identifiers handed to an HTML sink as a bare name — the ones worth tracing back."""
    names = set()
    # The name is the whole right-hand side, or the left operand of `||` / `?`: the statement may end
    # without a `;` (ASI) or fall back to a placeholder (`el.innerHTML = html || '<i>none</i>'`), and
    # only `x.innerHTML = name;` was traced, so markup `+=`-built into either reached the sink unseen
    # (review 1012c).
    for m in re.finditer(r"\.(?:inner|outer)HTML\s*=\s*([A-Za-z_$][\w$]*)\s*(?=;|\|\||\?|//|$)", src, re.M):
        names.add(m.group(1))
    for m in re.finditer(r"insertAdjacentHTML\s*\([^,]+,\s*([A-Za-z_$][\w$]*)\s*\)", src):
        names.add(m.group(1))
    # ...and every bare name anywhere in a sink's expression, past its escapers and string literals
    # (review 1012d): a buffer concatenated at the sink (`el.innerHTML = head + rows + '</table>'`,
    # panel.js) or in a ternary's arm (`fg.innerHTML = n ? gh : '<i>none</i>'`) was not traced, and
    # only the name next to `=` was. Only `+=` buffers matter to Case B, so a name that is not one
    # (a condition, a one-shot local) costs nothing.
    for m in re.finditer(r"\.(?:inner|outer)HTML\s*\+?=|insertAdjacentHTML\s*\([^,]+,", src):
        names |= _r19d_bare_names(_strip_neutral(_js_expr_at(src, m.end()), helpers))
    for fn in helpers:
        for m in re.finditer(r"\b%s\s*\(\s*([A-Za-z_$][\w$]*)\s*\)" % re.escape(fn), src):
            names.add(m.group(1))
    # A buffer handed to tfHtml's `{html: …}`: the scan strips the whole tfHtml call as an escaper,
    # and each `{html: …}` value is a sink of its own, so a bare-name one was traced by nothing and
    # a raw value accumulated into it reached innerHTML unseen (review 1011e).
    for m in re.finditer(r"[{,]\s*['\"]?html['\"]?\s*:\s*([A-Za-z_$][\w$]*)\s*[,}]", src):
        names.add(m.group(1))
    # ...and the shorthand `{html}`, which hands it the variable named html (review 1012a).
    if re.search(r"[{,]\s*html\s*[,}]", src):
        names.add("html")
    return names


def _r19d_bare_names(expr):
    """The identifiers an expression reads by bare name: not a property (`.x`), outside its strings."""
    _code = re.sub(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`(?:[^`\\]|\\.)*`", "''", expr)
    return set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)", _code))


# Calls that neutralise their argument for the context they land in: the escapers, plus
# encodeURIComponent (a URL-context escaper, and the only thing in an href here) and the byte/date
# formatters, which return digits and units from a number.
# NOT String(): it is a cast, not an escaper — String('<img>') is still '<img>'. Number/parseInt/
# parseFloat are here because they can only ever produce digits, '.', '-', 'e', NaN or Infinity.
_NEUTRAL = _ESCAPERS + ("tsEsc", "specEsc", "escA", "_da", "Number", "parseInt",
                        "parseFloat", "encodeURIComponent", "bkFmtBytes", "bkFmt", "bkAgo",
                        "fmtBytes", "plTime")
# Panel-authored globals rendered into the page by base.html — the mount prefix, the CSRF token,
# the current language, the ids of the thing being viewed. Not request input, and interpolated
# into nearly every URL the JS builds.
_PANEL_GLOBALS = {"MOUNT", "CSRF", "LANG", "I18N", "LOCAL_HOST_ID", "REMOTE_ID", "SERVER_ID",
                  "SERVER_NAME", "IS_LOCAL"}


def _strip_neutral(expr, extra=()):
    """`expr` with every neutralising call replaced by a blank literal."""
    out = _r20d_drop_comments(expr)
    for fn in tuple(_NEUTRAL) + tuple(extra):
        out = re.sub(r"\b%s\s*\((?:[^()]|\([^()]*\))*\)" % fn, "''", out)
    return out


_FN_HEAD = re.compile(r"function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{")


def _fn_bodies(src):
    """(name, params, body) for every `function name(...) {…}`, bodies brace-balanced.

    A lazy brace-to-newline-brace pattern looks equivalent and is not: re.finditer is
    non-overlapping, so one long
    function whose body has no closing brace in column 0 until much later swallows every definition
    after it. That silently hid protoBadge and cronLastRun from the helper detection below."""
    for m in _FN_HEAD.finditer(src):
        i, depth = m.end(), 1
        while i < len(src) and depth:
            c = src[i]
            if c in "'\"`":
                q, i = c, i + 1
                while i < len(src) and src[i] != q:
                    i += 2 if src[i] == "\\" else 1
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        yield m.group(1), m.group(2), src[m.end():i - 1]


def _safe_markup_helpers(src):
    """Local functions whose every `return` is a string built without an unescaped dynamic value.

    Two shapes, both common here and both safe to call from inside markup:
      * markup fragments — `protoBadge(p)` returns one of four static badges, `blockBadge(c)`
        escapes its argument on the one path that interpolates it, `cronLastRun(j)` formats a date;
      * plain values — `fileIcon(name)` maps a filename to a fixed Bootstrap icon class and never
        puts the name in its output at all.

    The second kind has no '<' in it, which is why "returns markup" was the wrong test: it left
    `'<i class="bi '+fileIcon(e.name)+'">'` reading as an unescaped e.name."""
    out = set()
    for name, _params, body in _fn_bodies(src):
        # Each whole return expression, read as the sinks are: `[^\n;]+` stopped at a `;` inside a
        # string literal (review 1013a).
        # A `return` inside a comment or a string is not one (review 1015a: `// return the '<b>'
        # marker` added a quoted "return expression" and could class a raw helper as safe): found
        # in a copy with strings and comments blanked to their length, read from the original.
        # Blanked to NULs, not spaces: `\s+` after `return` would run on through blank spaces.
        _blank = _R20D_STR_OR_COMMENT.sub(lambda m: "\0" * len(m.group(0)), body)
        rets = [_js_expr_at(body, m.end()) for m in re.finditer(r"\breturn\s+", _blank)]
        if any("'" in r or '"' in r for r in rets) and not any(_r20d_adjacent(r) for r in rets):
            out.add(name)
    return out


def _r20d_adjacent(expr):
    """The dynamic values `expr` puts beside markup (_ADJACENT), comments and escaped values aside."""
    return {d for pat in _ADJACENT for d in re.findall(pat, _strip_neutral(expr))}


def _safe_locals(src):
    """Locals that hold markup which is already safe, to a fixed point.

    Two kinds, and both are used constantly in this codebase:
      * escaper output — `var safe = escapeHtml(name)`;
      * a markup FRAGMENT built from literals and other safe locals — `var kind = cond ? '<span
        class="badge">daily</span>' : '<span class="badge">manual</span>'`.

    Without this the scan reports the safe variable exactly as if it were the raw value. Iterated
    rather than done in one pass because fragments nest: server_files.js builds `actions` out of
    `runBtn`, which is itself literal-only."""
    safe = set()
    for fn in _ESCAPERS + ("tsEsc", "specEsc", "escA"):
        for m in re.finditer(
                r"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*%s\s*\(" % re.escape(fn), src):
            safe.add(m.group(1))
    decls = [(m.group(1), _js_expr_at(src, m.end()))
             for m in re.finditer(r"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*", src)]
    for _ in range(6):                      # a fixed point; 6 is far more nesting than exists here
        grew = False
        for name, expr in decls:
            if name in safe:
                continue
            clean = _strip_neutral(expr)
            dyn = {d for pat in _ADJACENT for d in re.findall(pat, clean)}
            # Also anything concatenated with a safe fragment, not just with a literal.
            if dyn - safe:
                continue
            if "<" in expr:                 # it is markup, and nothing unescaped reaches it
                safe.add(name)
                grew = True
        if not grew:
            break
    return safe


def _r15d_sink_sigs(_src):
    """The unescaped-value signatures one script's HTML sinks hold (Cases A and B below)."""
    _helpers = _safe_markup_helpers(_src)
    _safe = _safe_locals(_src)
    return _r15d_case_a(_src, _helpers, _safe) | _r15d_case_b(_src, _helpers, _safe)


def _r15d_case_a(_src, _helpers, _safe):
    """Case A of the scan: markup handed straight to a sink helper."""
    _sigs = set()
    # Case A: the markup is passed straight to a sink helper as an EXPRESSION, not via a
    # variable — `setModalBody('<p>Old host: <code>' + data.old_host + '</code>' + …)`. The bare-name
    # scan above cannot see this one, and it is where two of the four shipped values lived.
    for _fn in sorted(_html_sink_helpers(_src)):
        for _m in re.finditer(r"\b%s\s*\(" % re.escape(_fn), _src):
            _expr = _js_expr_at(_src, _m.end())
            if not re.search(r"'[^'\n]*<[A-Za-z/]", _expr):
                continue
            _clean = _strip_neutral(_expr, _helpers)
            _dyn = sorted({d for pat in _ADJACENT for d in re.findall(pat, _clean)}
                          - set(_safe) - _PANEL_GLOBALS)
            if _dyn:
                _sigs.add(",".join(_dyn))
    return _sigs


def _r15d_case_b(_src, _helpers, _safe):
    """Case B of the scan: markup accumulated into a buffer that reaches a sink."""
    _sigs = set()
    _bound = _sink_bound_names(_src, _html_sink_helpers(_src))
    # Case B: the markup is accumulated into a variable that later reaches a sink.
    for _m in _ACCUM_MARKUP.finditer(_src):
        _name = _m.group(1)
        if _name not in _bound:
            continue                     # not an HTML buffer that reaches a sink
        _expr = _js_expr_at(_src, _m.end())
        _clean = _strip_neutral(_expr, _helpers)
        _pats = _ADJACENT + (r"\+\s*\(*\s*([A-Za-z_$][\w$.]*)(?![\w$.])(?!\s*\?)",
                             r"([A-Za-z_$][\w$.]*)\s*\)*\s*\+")
        _dyn = sorted({d for pat in _pats for d in re.findall(pat, _clean)}
                      - set(_safe) - _PANEL_GLOBALS)
        if _dyn:
            _sigs.add(",".join(_dyn))
    return _sigs


for _p in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
    _sigs_p = _r15d_sink_sigs(_p.read_text(encoding="utf-8"))
    if _sigs_p:
        _found.setdefault(_p.name, set()).update(_sigs_p)

# The {html: buf} shape, planted (control): a raw value accumulated into a buffer that reaches
# innerHTML only through tfHtml's {html: …} is named, as it is when the buffer is assigned directly.
_r15d_sink_ctl = {
    "{html: buf}": _r15d_sink_sigs(
        "function zz(x, el) {\n  var buf = '';\n  buf += '<b>' + x.name + '</b>';\n"
        "  el.innerHTML = tfHtml('Hello {v}', {v: {html: buf}});\n}\n"),
    "innerHTML = buf": _r15d_sink_sigs(
        "function zz(x, el) {\n  var buf = '';\n  buf += '<b>' + x.name + '</b>';\n"
        "  el.innerHTML = buf;\n}\n"),
    "{'html': raw}": _r16d_direct_sigs(
        "function zz(x, el) {\n  el.innerHTML = tfHtml('Hi {v}', {v: {'html': '<b>' + x.name + '</b>'}});\n}\n"),
    '{"html": raw}': _r16d_direct_sigs(
        "function zz(x, el) {\n  el.innerHTML = tfHtml('Hi {v}', {v: {\"html\": '<b>' + x.name + '</b>'}});\n}\n"),
    "{html} shorthand": _r15d_sink_sigs(
        "function zz(x, el) {\n  var html = '';\n  html += '<b>' + x.name + '</b>';\n"
        "  el.innerHTML = tfHtml('Hi {v}', {v: {html}});\n}\n"),
    # Review 1012c: a sink statement with no `;`, and the `|| '<placeholder>'` fallback.
    "innerHTML = buf (no ;)": _r15d_sink_sigs(
        "function zz(x, el) {\n  var buf = '';\n  buf += '<b>' + x.name + '</b>';\n"
        "  el.innerHTML = buf\n}\n"),
    "innerHTML = buf || placeholder": _r15d_sink_sigs(
        "function zz(x, el) {\n  var buf = '';\n  buf += '<b>' + x.name + '</b>';\n"
        "  el.innerHTML = buf || '<i>none</i>';\n}\n"),
    # Review 1012d: a buffer concatenated at the sink, and one in a ternary's arm.
    "innerHTML = head + buf + markup": _r15d_sink_sigs(
        "function zz(x, el) {\n  var buf = '';\n  buf += '<b>' + x.name + '</b>';\n"
        "  var head = '<p>';\n  el.innerHTML = head + buf + '</b>';\n}\n"),
    "innerHTML = cond ? buf : placeholder": _r15d_sink_sigs(
        "function zz(x, el, n) {\n  var buf = '';\n  buf += '<b>' + x.name + '</b>';\n"
        "  el.innerHTML = n ? buf : '<i>none</i>';\n}\n"),
    # Review 1013a: a `//` inside a string literal (any URL) is not a comment, at a sink, in a
    # buffer, or in a local that would otherwise read as safe markup.
    "innerHTML = URL + raw": _r16d_direct_sigs(
        "function zz(x, el) {\n  el.innerHTML = '<a href=\"https://h/' + x.name + '\">';\n}\n"),
    "buf += URL + raw": _r15d_sink_sigs(
        "function zz(x, el) {\n  var buf = '';\n  buf += '<a href=\"https://h/' + x.name + '\">';\n"
        "  el.innerHTML = buf;\n}\n"),
    "a URL local in a buffer": _r15d_sink_sigs(
        "function zz(x, el) {\n  var buf = '';\n  var link = '<a href=\"https://h/' + x.name + '\">';\n"
        "  buf += '<p>' + link;\n  el.innerHTML = buf;\n}\n"),
    # ...and a helper's return read whole: a `;` inside its string made it read as safe markup.
    "a helper returning raw after a ';' in a string": _r15d_sink_sigs(
        "function lk(x) {\n  return '<a title=\"a;b\">' + x.name;\n}\n"
        "function zz(x, el) {\n  var buf = '';\n  buf += '<p>' + lk(x);\n  el.innerHTML = buf;\n}\n"),
    # Review 1015a: markup appended at the sink with `+=`.
    "innerHTML += raw": _r16d_direct_sigs(
        "function zz(x, el) {\n  el.innerHTML += '<li>' + x.name + '</li>';\n}\n"),
    "outerHTML+=raw": _r16d_direct_sigs("function zz(x, el) {\n  el.outerHTML+='<b>' + x.name;\n}\n"),
}
# (the URL local is named by the local that holds the raw value, as any unsafe local is)
_r20d_ctl_names = {"a URL local in a buffer": "link", "a helper returning raw after a ';' in a string": "lk"}
check(all(_r20d_ctl_names.get(_k, "x.name") in _v for _k, _v in _r15d_sink_ctl.items()),
      "panel/static/js: ...a markup buffer handed to tfHtml's {html: …}, or assigned to innerHTML with no `;`, "
      "behind a `||` fallback, concatenated or in a ternary's arm, is traced like one assigned to "
      "innerHTML (control)", repr(_r15d_sink_ctl))
# A `return` in a comment or a string is not the helper's return (review 1015a).
_r21d_safe_ctl = (_safe_markup_helpers("function lk(x) {\n  // return the '<b>' marker\n  return x.name;\n}\n"),
                  _safe_markup_helpers("function lk(x) {\n  var s = 'return \"<b>\"';\n  return x.name;\n}\n"),
                  _safe_markup_helpers("function ok(x) {\n  // the badge\n  return '<b>on</b>';\n}\n"))
check(_r21d_safe_ctl == (set(), set(), {"ok"}),
      "panel/static/js: ...a helper is safe markup by its own returns, not by a `return` in a comment or a "
      "string (control)", repr(_r21d_safe_ctl))

# Every scanner in this file reads a value as interpolated only through `+` (review 1013a): a
# template literal's `${x.name}` was deleted with its backticks, so `el.innerHTML = `<b>${x.name}</b>``
# and a `${}` confirmDialog body passed every XSS gate here. None exists in the tree, so the
# scanners' assumption is enforced instead of taught a second syntax: no `${…}` in a template
# literal, in any page script or template.
_R21D_SCRIPT = re.compile(r"(<script\b[^>]*>)(.*?)(</script[^>]*>)", re.S | re.I)


def _r21d_html_for_scan(src):
    """A template with its prose made inert for the string/comment reader, at the same offsets.

    Outside <script> blocks an apostrophe ("don't") opened a `'…'` match and a URL's `//` a comment,
    either of which could swallow a backtick on the same line (review 1015a). There, every character
    but a backtick, `$`, braces, a word character and a newline is blanked; scripts are kept whole.
    """
    out, last = [], 0
    for m in _R21D_SCRIPT.finditer(src):
        out.append(re.sub(r"[^\w`${}\n]", " ", src[last:m.start(2)]))
        out.append(m.group(2))
        last = m.end(2)
    out.append(re.sub(r"[^\w`${}\n]", " ", src[last:]))
    return "".join(out)


def _r20d_template_interps(src):
    """Line numbers of each template literal holding a `${…}`, outside comments and other strings."""
    out = []
    for m in _R20D_STR_OR_COMMENT.finditer(src):
        if m.group(1) and m.group(1).startswith("`") and "${" in m.group(1):
            out.append(src[:m.start()].count("\n") + 1)
    return out


_r20d_tl = ["%s:%d" % (_n, _ln) for _n, _s in srcs.items()
            for _ln in _r20d_template_interps(_r21d_html_for_scan(_s) if _n.endswith(".html") else _s)]
_r20d_tl_ctl = [_r20d_template_interps(_c) for _c in (
    "el.innerHTML = `<b>${x.name}</b>`;", "confirmDialog({body: `<b>${name}</b>`});",
    "// `${not code}`\nvar a = '`${x}`', b = `plain`;",
    _r21d_html_for_scan("<p>Don't</p><button onclick=\"go(`${x}`)\">'</button>"),
    _r21d_html_for_scan("<a href=\"https://h/\">x</a><b onclick=\"f(`${y}`)\"></b>"),
    _r21d_html_for_scan("<p>it's</p><script>var a = 'don`t ${x}';</script>"))]
check(not _r20d_tl and _r20d_tl_ctl == [[1], [1], [], [1], [1], []],
      "panel/static/js and templates: no template literal interpolates a value (`${…}`), which no XSS gate "
      "here reads (with its control)", "; ".join(_r20d_tl[:4]) or repr(_r20d_tl_ctl))

_baseline = json.loads((ROOT / "tests" / "html_sink_baseline.json").read_text(encoding="utf-8"))
_new = sorted("%s: %s" % (f, sig) for f, sigs in _found.items()
              for sig in sigs if sig not in _baseline.get(f, []))
check(not _new,
      "panel/static/js: no NEW unescaped value reaches innerHTML (wrap it in escapeHtml, or explain it "
      "in tests/html_sink_baseline.json)",
      "; ".join(_new[:3]))
# ...and no allowance outlives the sink it was for: an entry left behind after its code was fixed
# kept pre-approving the same names going raw into innerHTML in that file later, unseen.
_stale = sorted("%s: %s" % (f, sig) for f, sigs in _baseline.items()
                for sig in sigs if sig not in _found.get(f, set()))
check(bool(_found) and not _stale,
      "tests/html_sink_baseline.json: every allowance still matches an unescaped sink (drop the "
      "ones that do not)",
      "; ".join(_stale[:4]) or "the scanner found no sinks at all")

# ── 0d-bis. the console line renderer builds NODES, never markup ──────────────────────────────
# The scanner above only claims a sink whose expression contains markup (a `'…<tag` literal) or an
# accumulated HTML buffer. `span.innerHTML = text` has neither, so it sails straight through — and
# that is the single most dangerous shape in this file. A console line is the GAME's output: player
# names and chat arrive in it verbatim, so it is attacker-authored end to end, with no markup
# literal anywhere for the other gate to notice.
#
# It used to be one `div.textContent = line`, which made the question moot. Rendering ANSI colour
# means splitting the line into runs and building a <span> per run, and the tempting way to write
# that is a string of spans — which would be an XSS hole with a player name as the payload. So the
# two functions that put console text into the DOM are gated directly: no HTML sink, and the run
# must be written with textContent. (Verified by mutation: swapping textContent for innerHTML in
# _ansiRun passed every other suite.)
def _js_function_body(src, name):
    """The body of `function name(...) { ... }`, by brace matching."""
    m = re.search(r"\bfunction\s+%s\s*\([^)]*\)\s*\{" % re.escape(name), src)
    if not m:
        return None
    i, depth = m.end() - 1, 0
    for j in range(m.end() - 1, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i + 1:j]
    return None


_sd_js = (ROOT / "panel" / "static" / "js" / "server_detail.js").read_text(encoding="utf-8")
for _fn in ("_ansiRun", "renderAnsi"):
    _body = _js_function_body(_sd_js, _fn)
    # Vacuity guard: a renamed function would make every check below pass by finding nothing.
    check(_body is not None and len(_body) > 80,
          "console render: %s() was found in server_detail.js" % _fn,
          "extractor got %r — the checks below would prove nothing" % (_body or "")[:60])
    check(not _SINK.search(_body or ""),
          "console render: %s() uses no HTML sink (a player name would be the payload)" % _fn,
          "found an innerHTML/outerHTML/insertAdjacentHTML in it")
check(".textContent = text" in (_js_function_body(_sd_js, "_ansiRun") or ""),
      "console render: _ansiRun writes its run with textContent",
      "it no longer assigns textContent — the run is reaching the DOM some other way")
# renderAnsi APPENDS; assigning el.textContent replaces every child the line already has — which
# is how the timestamp gutter came to vanish from every line without colour (the majority of real
# console output), while the coloured ones kept theirs and made it look like a colour bug.
check(not re.search(r"\bel\.textContent\s*=", _js_function_body(_sd_js, "renderAnsi") or ""),
      "console render: renderAnsi appends to the line, never replaces its contents",
      "it assigns el.textContent, which wipes the timestamp gutter put there before it")


# ── 0d-bis. the console's scrollback must not re-append the log after an update + start ─────
# The page keeps its own copy of the log (_consoleLines) and stitches each /api/console window
# onto it by matching that copy's newest lines against the window. Any line the copy holds that
# the FILE does not (the panel's "[panel] update …" markers), any line that differs by a space,
# and any gap the poller left makes the match miss — and a miss appends the WHOLE window again,
# beneath the live output. Reported as "after I update then start the server the live console
# stops responding till I load more of the old log"; measured on the test VPS at +82, +29 and
# +33 repeated lines on three consecutive polls with the websocket connected throughout.
def _js_code_only(body):
    """`body` with // comments removed, so an explanation of a fix cannot satisfy its own gate."""
    return re.sub(r"(?m)(^|[^:'\"\\])//.*$", r"\1", body or "")


def _js_block_after(src, anchor):
    """The brace-matched block that opens at the first `{` after `anchor`, or None."""
    i = src.find(anchor)
    if i < 0:
        return None
    j = src.index("{", i)
    depth = 0
    for k in range(j, len(src)):
        depth += {"{": 1, "}": -1}.get(src[k], 0)
        if depth == 0:
            return src[j + 1:k]
    return None


_co_handler = _js_code_only(_js_block_after(_sd_js, "socket.on('console_output', function(data)"))
check(len(_co_handler) > 200 and "_appendConsoleRows(" in _co_handler,
      "console stitch: (setup) found the socket handler that renders console output",
      "extractor got %r" % _co_handler[:80])
check(re.search(r"var fromLog = Array\.isArray\(data\.rows\) && !data\.panel;", _co_handler)
      and re.search(r"if \(fromLog && data\.rows\.length\)", _co_handler)
      and "appendConsole(data.data, data.ts, fromLog)" in _co_handler,
      "console stitch: a push that is not from the log is rendered but not tracked",
      "panel/system pushes reach _consoleLines, and the next poll's overlap match cannot find them")
check("if (track !== false) _consoleLines = _consoleLines.concat(lines);"
      in _js_code_only(_js_function_body(_sd_js, "_appendConsole")),
      "console stitch: _appendConsole leaves untracked lines out of the overlap copy",
      "every rendered line is still concatenated onto _consoleLines")
_rc_body = _js_code_only(_js_function_body(_sd_js, "refreshConsole"))
_rc_delta = _js_block_after(_rc_body, "} else if (!socket.connected || catchUp)") or ""
check("_newConsoleRows(" in _rc_delta and _rc_body.count("_newConsoleRows(") == 1,
      "console stitch: the poll appends a delta ONLY while the socket is down (or to catch up)",
      "a poll delta is appended with the websocket live — a missed overlap re-appends the window")
# ...and a RE-connect catches up once from the log. The poller forgets a console nobody watches,
# so a socket that dropped for a moment rejoins at "now", and what was written in the gap is only
# in the file.
_cn_handler = _js_code_only(_js_block_after(_sd_js, "socket.on('connect', function()"))
check(re.search(r"if \(_socketEverConnected\) refreshConsole\(false, null, true\);", _cn_handler)
      and "_socketEverConnected = true;" in _cn_handler,
      "console stitch: a reconnect catches up the gap from the log",
      "a socket that dropped and rejoined silently loses whatever was written while it was down")
_lm_body = _js_code_only(_js_function_body(_sd_js, "loadMoreConsole"))
check(0 <= _lm_body.find("data.readable === false") < _lm_body.find("consoleEl.innerHTML = ''"),
      "console stitch: Load older does not wipe the scrollback for a log it could not read",
      "it empties the console (the only copy of what was pushed) before checking readable")
check("_renderPanelLines(" in _lm_body,
      "console stitch: Load older puts the panel's own lines back after rebuilding",
      "an update's output is lost for good the first time Load older is pressed")
check("a.trim() === b.trim()" in _js_code_only(_js_function_body(_sd_js, "_sameLine"))
      and "_sameLine(" in _js_code_only(_js_function_body(_sd_js, "_eqRange"))
      and "_sameLine(incoming[k], lastHave)" in _js_code_only(_js_function_body(_sd_js,
                                                                                 "_newConsoleLines")),
      "console stitch: the overlap match ignores surrounding whitespace",
      "an exact compare turns one trailing space into 'no overlap' and a whole re-appended window")

# ── 0d-ter. three promises that moved into helpers when their functions were split ───────────
# Lizard's complexity findings split confirmDialog, pollStats and the Ubuntu Pro card's render into
# helpers. Each carried one rule its comments state and nothing here enforced — mutation runs
# showed a helper could drop it with every suite green:
#   * a confirm dialog's bodyText is TEXT: _cdFillBody writes it with textContent, never as markup,
#     which is what makes it the safe option for a caller holding untrusted text;
#   * a stat tile the user has hidden is simply absent, so _setStatText checks the element before
#     writing to it - unguarded, the first hidden tile threw and stopped the rest of the handler;
#   * the attached Ubuntu Pro card puts payload fields into markup only through e().
_pj_js = (ROOT / "panel" / "static" / "js" / "panel.js").read_text(encoding="utf-8")
_cdfb = _js_code_only(_js_function_body(_pj_js, "_cdFillBody") or "")
check(len(_cdfb) > 100 and "opts.bodyNode" in _cdfb,
      "helpers: confirmDialog's _cdFillBody was found to check",
      "extractor got %r - the check below would prove nothing" % _cdfb[:60])
check("_cb.textContent = opts.bodyText" in _cdfb and not _SINK.search(_cdfb),
      "confirmDialog: bodyText is written as text, never through an HTML sink",
      "_cdFillBody no longer assigns bodyText by textContent, or reaches innerHTML")
_sst = _js_code_only(_js_function_body(_sd_js, "_setStatText") or "")
check(re.search(r"if\s*\(\s*el\s*\)\s*el\.textContent\s*=\s*value", _sst) is not None,
      "server page: a stat tile is written only when it exists (the Controls panel can be hidden)",
      "_setStatText writes to an element it did not check: %r" % _sst[:120])
check(re.search(r"getElementById\('stat-[\w-]+'\)\s*\.textContent", _js_code_only(_sd_js)) is None,
      "server page: ...and no tile is written around it, straight off getElementById",
      "a stat tile is dereferenced unguarded again")
_ra = _js_code_only(_js_function_body(_pj_js, "renderAttached") or "")
_ra_bare = re.sub(r"\be\s*\((?:[^()]|\([^()]*\))*\)", "", _ra)
_ra_bare = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "", _ra_bare)
_ra_raw = sorted(set(re.findall(r"\+\s*([ds]\.[\w.]+)(?!\s*\?)", _ra_bare)
                     + re.findall(r"([ds]\.[\w.]+)\s*\+", _ra_bare)))
check(len(_ra) > 200 and "d.services" in _ra,
      "ubuntu pro card: renderAttached was found to check",
      "extractor got %r - the check below would prove nothing" % _ra[:60])
check(not _ra_raw,
      "ubuntu pro card: the attached card interpolates payload fields only through e()",
      "raw payload values in the markup: %s" % _ra_raw)

# ── 0e. no template renders the same id= twice ────────────────────────────────────────────────
# getElementById returns the FIRST match, so a duplicate id does not fail loudly — it silently
# points every handler at the wrong element. remote_manage.html carried id="diag-repair-btn" on
# BOTH the panel-file restore button and the database repair button, inside the same
# {% if remote.is_local %} block, so checkDbHealth() hid the file-restore button, repairDb()
# relabelled it, and the real "Repair database" button could never be shown at all.
#
# Ids in MUTUALLY EXCLUSIVE Jinja branches are fine and common here (the local-host and remote-host
# variants of the SSH panel use the same ids on purpose), so a flat count over-reports. Track the
# branch path instead: two occurrences collide only when one's branch path is a prefix of the
# other's — i.e. they can both be rendered by the same request.
_ID_ATTR = re.compile(r'\sid="([A-Za-z][\w:.-]*)"')
_JINJA_TAG = re.compile(r"\{%-?\s*(if|elif|else|endif|for|endfor)\b")


def _branch_paths(src):
    """(id, branch-path) for every id= in `src`, where the path identifies the Jinja arm it sits in.

    A new arm at the same depth gets a fresh serial, so `if`-arm 1 and `else`-arm 2 differ at that
    position and can never both render; nesting deeper appends, so an outer arm is a PREFIX of the
    arms inside it — which is exactly the "can both render" relation."""
    out, stack, serial = [], [], [0]
    pos = 0
    for m in _JINJA_TAG.finditer(src):
        for im in _ID_ATTR.finditer(src, pos, m.start()):
            out.append((im.group(1), tuple(stack)))
        kw = m.group(1)
        if kw in ("if", "for"):
            serial.append(0)
            stack.append((len(stack), serial[-1]))
        elif kw in ("elif", "else"):
            if stack:
                serial[-1] += 1
                stack[-1] = (len(stack) - 1, serial[-1])
        elif kw in ("endif", "endfor"):
            if stack:
                stack.pop()
            if len(serial) > 1:
                serial.pop()
        pos = m.end()
    for im in _ID_ATTR.finditer(src, pos):
        out.append((im.group(1), tuple(stack)))
    return out


# Ids that only ever exist inside an inline <script> are built at RUNTIME, and which of them is
# in the DOM is decided by JavaScript control flow this gate cannot model — setup_tailscale.html
# emits id="ts-out" in three branches of one function, each of which returns. Blank the script
# bodies out (keeping the byte count, so offsets and the Jinja scan stay aligned) and judge only
# the markup the template actually renders.
_SCRIPT_BODY = re.compile(r"(<script\b[^>]*>)(.*?)(</script\b[^>]*>)", re.S | re.I)


def _without_scripts(src):
    return _SCRIPT_BODY.sub(lambda m: m.group(1) + (" " * len(m.group(2))) + m.group(3), src)


_dupe_ids = []
for _tpl in sorted(TEMPLATES.glob("*.html")):
    _seen = {}
    for _id, _path in _branch_paths(_without_scripts(_tpl.read_text(encoding="utf-8"))):
        for _other in _seen.get(_id, []):
            # Both can render iff neither branch path excludes the other.
            _n = min(len(_other), len(_path))
            if _other[:_n] == _path[:_n]:
                _dupe_ids.append("%s: id=%s" % (_tpl.name, _id))
                break
        _seen.setdefault(_id, []).append(_path)
check(not _dupe_ids,
      "templates: no id= is rendered twice in the same page (getElementById takes the first)",
      "; ".join(sorted(set(_dupe_ids))[:5]))

# ── 0f. no JS dereferences an element id that no template renders ─────────────────────────────
# getElementById returns NULL for an id that is not on the page, and `null.value = ''` throws —
# which kills the rest of the handler silently. Removing the password field from the Edit User
# form left manage_users.js still clearing it by id, so opening the edit dialog threw before it
# reached `.show()` and the pencil icon simply did nothing. No test noticed: the route was fine,
# the template was fine, and the two were only wrong about each other.
#
# Deliberately narrow: only the UNGUARDED form, `getElementById('x').something`. The guarded
# `var el = getElementById('x'); if (el) …` is how a script written for several pages checks
# whether it is on the right one — manage_remotes.js does exactly that for four ids belonging to
# a page that no longer has them. Dead, but it cannot crash, and flagging it would push people to
# delete a null check rather than a stale id.
_TPL_IDS = set()
for _tpl in sorted((ROOT / "panel" / "templates").glob("*.html")):
    _TPL_IDS |= set(re.findall(r'\sid="([A-Za-z][\w:.-]*)"', _tpl.read_text(encoding="utf-8")))
_JS_MADE_IDS = set()
for _js in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
    _jsrc = _js.read_text(encoding="utf-8")
    _JS_MADE_IDS |= set(re.findall(r"""\.id\s*=\s*['"]([A-Za-z][\w:.-]*)['"]""", _jsrc))
    _JS_MADE_IDS |= set(re.findall(r"""id=["']([A-Za-z][\w:.-]*)["']""", _jsrc))
_KNOWN_IDS = _TPL_IDS | _JS_MADE_IDS
_DEREF_ID = re.compile(
    r"""(?:getElementById\(\s*['"]|querySelector\(\s*['"]#)([A-Za-z][\w:.-]*)['"]\s*\)\s*[.\[]""")
_dangling = []
for _js in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
    for _id in sorted(set(_DEREF_ID.findall(_js.read_text(encoding="utf-8")))):
        if _id not in _KNOWN_IDS:
            _dangling.append("%s: #%s" % (_js.name, _id))
check(not _dangling,
      "panel/static/js: no unguarded getElementById()/querySelector('#id') names an id no template renders",
      "; ".join(_dangling[:5]))

# ── 0g. every Bootstrap toggle points at something that exists ────────────────────────────────
# data-bs-target="#x" with no #x on the page is the other way a button does nothing: Bootstrap
# finds no element, opens no modal, and raises nothing. Same failure the user sees — a click that
# goes nowhere — from the opposite direction to the dangling-id check above.
_bad_targets = []
for _tpl in sorted((ROOT / "panel" / "templates").glob("*.html")):
    _src = _tpl.read_text(encoding="utf-8")
    for _m in re.finditer(r'data-bs-target="#([A-Za-z][\w:.-]*)"', _src):
        if _m.group(1) not in _KNOWN_IDS:
            _bad_targets.append("%s: #%s" % (_tpl.name, _m.group(1)))
check(not _bad_targets,
      "templates: every data-bs-target names an element that exists",
      "; ".join(_bad_targets[:5]))

# ── 0h. nothing the Content-Security-Policy silently kills ────────────────────────────────────
# script-src is a per-request nonce (+ 'strict-dynamic'), with NO 'unsafe-inline'. Two things therefore do
# not run, and neither reports anything a user would see:
#
#   * an inline handler — onclick="foo()". A nonce does not help; inline handlers need
#     'unsafe-inline' specifically. THE bug: the GMod "Apply mounts" button carried an inline
#     onclick and clicking it did nothing (the Settings accent-colour picker's oninput too).
#   * a <script> block with no nonce="{{ csp_nonce }}" — the browser refuses to execute it, so
#     every handler and poller it defines is simply absent.
#
# Both are what a person writes by habit, both look completely normal in review, and both fail
# silently at runtime. The codebase is clean of both today (0 inline handlers, 39/39 scripts
# nonce'd), which is what makes this a gate rather than a baseline.
# Any on<event>, not a list of the common ones: an inline onmouseenter or onpointerdown is just as dead.
_ON_ATTR = re.compile(r"""\son[a-z]+\s*=\s*["']""")
check([bool(_ON_ATTR.search(_t)) for _t in ('<a onpointerdown="go()">', "<b onmouseenter='x()'>",
                                           "el.onclick = fn;", '<i data-online="1">')]
      == [True, True, False, False],
      "CSP: the inline-handler scan matches any on<event> attribute, and not a property assignment", "")
_csp_dead = []
for _tpl in sorted((ROOT / "panel" / "templates").glob("*.html")):
    _src = _tpl.read_text(encoding="utf-8")
    for _m in _ON_ATTR.finditer(_src):
        _csp_dead.append("%s:%d inline %s" % (_tpl.name, _src[:_m.start()].count("\n") + 1,
                                              _m.group(0).strip()))
# `el.onclick = fn` is a PROPERTY assignment and runs fine — the regex needs whitespace before
# `on`, and a property access has a dot there, so those are not matched. Only the attribute shape
# inside JS-built markup is.
for _js in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
    _src = _js.read_text(encoding="utf-8")
    for _m in _ON_ATTR.finditer(_src):
        _csp_dead.append("%s:%d inline %s" % (_js.name, _src[:_m.start()].count("\n") + 1,
                                              _m.group(0).strip()))
check(not _csp_dead,
      "CSP: no inline on*= handler anywhere (the policy blocks them; the click does nothing)",
      "; ".join(_csp_dead[:5]))

_SCRIPT_TAG = re.compile(r"<script\b[^>]*>", re.I)
_unnonced = []
for _tpl in sorted((ROOT / "panel" / "templates").glob("*.html")):
    _src = _tpl.read_text(encoding="utf-8")
    for _m in _SCRIPT_TAG.finditer(_src):
        if "nonce=" not in _m.group(0):
            _unnonced.append("%s:%d %s" % (_tpl.name, _src[:_m.start()].count("\n") + 1,
                                           " ".join(_m.group(0).split())[:70]))
check(not _unnonced,
      "CSP: every <script> in a template carries the nonce (without it the browser refuses it)",
      "; ".join(_unnonced[:5]))

# ── 0i. every in-page fetch goes through the mount prefix ─────────────────────────────────────
# The panel can be served under a sub-path (Tailscale Serve at /lgsm), and window.MOUNT carries it.
# A fetch written as '/api/...' instead of MOUNT + '/api/...' hits the site ROOT — a different
# application — so the call 404s and whatever it fed shows nothing. It works perfectly on a direct
# bind, which is where it gets written and reviewed, and only breaks for mount-prefixed installs.
# 132 call sites use MOUNT today and none skip it.
_ABS_FETCH = re.compile(r"""fetch\(\s*['"]/""")
_unmounted = []
for _f in sorted((ROOT / "panel" / "static" / "js").glob("*.js")) + sorted((ROOT / "panel" / "templates").glob("*.html")):
    _src = _f.read_text(encoding="utf-8")
    for _m in _ABS_FETCH.finditer(_src):
        _unmounted.append("%s:%d" % (_f.name, _src[:_m.start()].count("\n") + 1))
check(not _unmounted,
      "every fetch() uses window.MOUNT, not a root-absolute path (breaks a sub-path install)",
      "; ".join(_unmounted[:5]))

# ── 0j. what the dispatcher can call: the names a script puts on `window` ────────────────────
# panel.js's _actionFn calls a data-action only when it is an OWN property of window. A script puts
# a name there three ways: a top-level `function x()`, a top-level `var x`, or `window.x = ...`.
# A function local to an IIFE (every newer feature script is wrapped in one), or a top-level
# `let`/`const`, is not on window, so a button naming it does nothing. Read off esprima's AST;
# the regexes below still give each handler's params and body.
def _r41t_walk(node, visit):
    if isinstance(node, dict):
        visit(node)
        for _v in node.values():
            _r41t_walk(_v, visit)
    elif isinstance(node, list):
        for _v in node:
            _r41t_walk(_v, visit)


def _r41t_window_names(ast):
    """The names a parsed script makes own properties of window."""
    out = set()
    for _st in ast["body"]:
        if _st["type"] == "FunctionDeclaration":
            out.add(_st["id"]["name"])
        elif _st["type"] == "VariableDeclaration" and _st["kind"] == "var":
            out |= {_d["id"]["name"] for _d in _st["declarations"] if _d["id"]["type"] == "Identifier"}

    def _visit(n):
        _nm = _r41t_window_member(n.get("left")) if n.get("type") == "AssignmentExpression" else None
        if _nm:
            out.add(_nm)
    _r41t_walk(ast, _visit)
    return out


def _r41t_window_member(left):
    """The name `window.x = ...` or `window['x'] = ...` assigns, or None."""
    _obj = (left or {}).get("object") or {}
    if (left or {}).get("type") != "MemberExpression" or _obj.get("name") != "window":
        return None
    _pr = left["property"]
    if not left["computed"]:
        return _pr["name"] if _pr["type"] == "Identifier" else None
    return _pr["value"] if _pr["type"] == "Literal" and isinstance(_pr.get("value"), str) else None


def _r41t_set_action_arg(n):
    """The value `x.setAttribute('data-action', <value>)` sets, or None."""
    if n.get("type") != "CallExpression" or n["callee"].get("type") != "MemberExpression":
        return None
    _args = n["arguments"]
    if n["callee"]["property"].get("name") != "setAttribute" or len(_args) != 2:
        return None
    return _args[1] if _args[0].get("value") == "data-action" else None


def _r41t_dataset_action_value(n):
    """The value `x.dataset.action = <value>` assigns, or None."""
    if n.get("type") != "AssignmentExpression" or n["left"].get("type") != "MemberExpression":
        return None
    _l = n["left"]
    if _l["property"].get("name") != "action" or _l["object"].get("type") != "MemberExpression":
        return None
    return n["right"] if _l["object"]["property"].get("name") == "dataset" else None


def _r41t_built_actions(ast):
    """String actions passed to a local builder whose parameter becomes a data-action.

    `function button(label, action) { b.setAttribute('data-action', action); }` + `button(x, 'go')`.
    """
    builders, found = {}, set()

    def _target(n):        # the node a data-action is set from, or None
        return _r41t_set_action_arg(n) or _r41t_dataset_action_value(n)

    def _fn(n):
        if n.get("type") != "FunctionDeclaration":
            return
        _params = [_q.get("name") for _q in n["params"]]
        _hits = []
        _r41t_walk(n["body"], lambda m: _hits.append(_target(m)))
        for _t in _hits:
            if _t and _t.get("type") == "Identifier" and _t["name"] in _params:
                builders[n["id"]["name"]] = _params.index(_t["name"])

    def _call(n):
        if n.get("type") == "CallExpression" and n["callee"].get("type") == "Identifier" \
                and n["callee"]["name"] in builders:
            _args = n["arguments"]
            _k = builders[n["callee"]["name"]]
            if _k < len(_args) and _args[_k].get("type") == "Literal" and isinstance(_args[_k].get("value"), str):
                found.add(_args[_k]["value"])
    _r41t_walk(ast, _fn)
    _r41t_walk(ast, _call)
    return found


_r41t_script = re.compile(r"<script\b([^>]*)>(.*?)</script\b[^>]*>", re.S | re.I)
_r41t_win_by_js = {}            # js file -> names it puts on window
_r41t_win, _r41t_unparsed = set(), []
if esprima:
    for _p in sorted(STATIC_JS.glob("*.js")):
        _r41t_win_by_js[_p.name] = _r41t_window_names(esprima.parseScript(_p.read_text(encoding="utf-8")).toDict())
        _r41t_win |= _r41t_win_by_js[_p.name]
    for _p in sorted(TEMPLATES.glob("*.html")):
        for _m in _r41t_script.finditer(_p.read_text(encoding="utf-8")):
            _ty = re.search(r"""\btype\s*=\s*["']([^"']+)""", _m.group(1))
            if "src=" in _m.group(1) or (_ty and "javascript" not in _ty.group(1)):
                continue            # an external file (read above), or JSON data
            _body = re.sub(r"\{\{.*?\}\}", "0", _m.group(2), flags=re.S)
            _body = re.sub(r"\{%.*?%\}|\{#.*?#\}", "", _body, flags=re.S)
            try:
                _r41t_win |= _r41t_window_names(esprima.parseScript(_body).toDict())
            except Exception as _e:
                _r41t_unparsed.append("%s: %s" % (_p.name, _e))
    check(not _r41t_unparsed, "js: every inline template script parses, so its window names are read",
          "; ".join(_r41t_unparsed[:3]))
    _r41t_plant = esprima.parseScript(
        "(function () { function localOnly() {} window.onWin = function () {}; window['inBrackets'] = 1; })();"
        "var topVar = 1; let topLet = 2; const topConst = () => 0; function topFn() {}").toDict()
    check(_r41t_window_names(_r41t_plant) == {"onWin", "inBrackets", "topVar", "topFn"},
          "js: a handler counts as defined only when it is on window (an IIFE-local function or a "
          "let/const does not)", repr(sorted(_r41t_window_names(_r41t_plant))))
    _r41t_plant = esprima.parseScript(
        "(function () { function mk(label, act) { var b = 0; b.setAttribute('data-action', act); return b; }"
        " function mk2(act) { el.dataset.action = act; } function other(act) { b.setAttribute('title', act); }"
        " mk('x', 'viaParam'); mk2('viaDataset'); other('notAnAction'); mk('y', someVar); })();").toDict()
    check(_r41t_built_actions(_r41t_plant) == {"viaParam", "viaDataset"},
          "js: an action passed to a local button builder is read at its call site",
          repr(sorted(_r41t_built_actions(_r41t_plant))))

# ── 1. gather every global function definition: name -> (params, body) ──
_DEFS = [
    re.compile(r"function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{"),
    re.compile(r"(?:window\.)?([A-Za-z_$][\w$]*)\s*=\s*function\s*\(([^)]*)\)\s*\{"),
    re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\(([^)]*)\)\s*=>"),
]
defs = {}
for src in srcs.values():
    for pat in _DEFS:
        for m in pat.finditer(src):
            name = m.group(1)
            params = [p.strip().split("=")[0].strip() for p in m.group(2).split(",") if p.strip()]
            defs.setdefault(name, (params, src[m.end():m.end() + 3000]))
# Only a name on window is reachable (0j); without esprima, the regex scan is the fallback.
defined = _r41t_win if esprima else set(defs)

# Actions a template wires up with its OWN delegated listener (closest('[data-action="x"]'))
# instead of the global window[name] dispatcher — those don't need a global function.
_DELEGATED = re.compile(r"""\[data-action=["']([A-Za-z_$][\w$]*)["']\]""")
delegated = {m.group(1) for src in srcs.values() for m in _DELEGATED.finditer(src)}
handled = defined | delegated

# ── 2. gather every data-action usage: (name, parsed_args_or_None, where) ──
_STATIC = re.compile(r'data-action="([A-Za-z_$][\w$]*)"([^>]*)')
_DATA_ARGS = re.compile(r"data-args='(\[.*?\])'")
_DA = re.compile(r"_da\(\s*'([A-Za-z_$][\w$]*)'\s*(?:,\s*(\[[^\]]*\]))?\s*\)")
uses = []


def _is_real_attr(src, start):
    """True when this data-action match is a real HTML attribute — not a `[data-action=...]` selector
    string, and not inside a // comment (both appear in the templates' inline JS)."""
    if start > 0 and src[start - 1] == "[":
        return False
    line_start = src.rfind("\n", 0, start) + 1
    return "//" not in src[line_start:start]


def _parse_args(raw):
    """Best-effort JSON parse of a simple args array; None if it holds JS expressions we can't
    statically resolve (those still get the handler-exists check, just not the @self check)."""
    if raw is None:
        return None
    try:
        return json.loads(raw.replace("&#39;", "'").replace("'", '"'))
    except (ValueError, TypeError):
        return None


for fname, src in srcs.items():
    for m in _STATIC.finditer(src):
        if not _is_real_attr(src, m.start()):
            continue
        am = _DATA_ARGS.search(m.group(2))
        uses.append((m.group(1), _parse_args(am.group(1) if am else None), fname))
    for m in _DA.finditer(src):
        uses.append((m.group(1), _parse_args(m.group(2)), fname))

# ── Check 1: every referenced handler is actually defined (or template-delegated) ──
missing = sorted({n for n, _, _ in uses if n not in handled})
check(not missing, "every data-action handler is defined",
      "undefined handler(s): %s" % ", ".join(missing))

# ── Check 2: a handler's DOM-element param is passed "@self" ──
mismatches = []
for name, args, where in uses:
    if name not in defs or args is None:
        continue
    params, body = defs[name]
    for i, p in enumerate(params):
        if p not in ELEMENT_PARAMS:
            continue
        if not re.search(r"\b" + re.escape(p) + _ELEM_MEMBER, body):
            continue   # the param isn't actually used as a DOM node here
        got = args[i] if i < len(args) else "<missing>"
        if got != "@self":
            mismatches.append("%s (%s): element arg '%s' (position %d) must be \"@self\", got %r"
                              % (name, where, p, i, got))
check(not mismatches, "element-arg handlers receive @self", "; ".join(mismatches))

# ── Check 3: no page script is loaded BEFORE panel.js ──────────────────────────────────────────
# base.html renders {% block content %} at line ~300 and loads panel.js at ~324, so a <script src>
# placed inside a page's content block executes FIRST — before panel.js has defined window.toast,
# escapeHtml, confirmDialog, pollWhenVisible and the rest.
#
# This is not theoretical. manage_remotes.html loaded its script that way, and the top-level
# `pollWhenVisible(...)` call at manage_remotes.js:95 threw ReferenceError during evaluation. Every
# top-level STATEMENT after it was skipped — including the delegated click handler that wires the
# Tailscale check / bootstrap / install and Delete-remote buttons. Those four controls silently did
# nothing on /remotes. (Function DECLARATIONS are hoisted, so the page looked fine and the console
# showed one error most people would scroll past.)
#
# Page scripts belong in {% block scripts %}, which base.html renders after panel.js.
_early = []
for _tpl in sorted(TEMPLATES.glob("*.html")):
    if _tpl.name == "base.html":
        continue                     # base owns the ordering; it is the thing being ordered around
    _src = _tpl.read_text(encoding="utf-8")
    if "{% block content %}" not in _src:
        continue
    _seg = _src[_src.index("{% block content %}"):]
    _cut = _seg.find("{% block scripts %}")
    if _cut != -1:
        _seg = _seg[:_cut]           # only what precedes the scripts block can be early
    for _m in re.finditer(r"<script[^>]*\ssrc=", _seg):
        _ln = _src[:_src.index("{% block content %}") + _m.start()].count("\n") + 1
        _early.append("%s:%d" % (_tpl.name, _ln))
check(not _early, "no page loads a script before panel.js (must use {% block scripts %})",
      "; ".join(_early))

# ── the host tile carries two values and must be sized so they fit on one line ───────────
# Every other dashboard tile shows ONE number; #host-summary shows "52.6% · 14.6%". Measured, it
# did not fit at either width: 181px needed against 132px at 375px, and 220px against 143px at
# 1280px where five tiles share the row. It broke after the separator, leaving a dangling "·" and
# a card taller than the four beside it. Dropping the decimals does not fix it (173px at 1280px)
# — it is a width problem.
#
# Two rules carry the fix and BOTH must stay: mobile gives the tile the whole row (it already sits
# alone there in the default order) so the number keeps full size, and ≥768px shrinks the number,
# with a line-height that keeps the card the same height as its neighbours.
_tile_css = (ROOT / "panel" / "static" / "css" / "panel.css").read_text(encoding="utf-8")
# Matched on the PROPERTY, not one spelling of it. This was `width: 100%` and is now
# `flex: 0 0 100%; max-width: 100%` — a full-row tile either way, but a literal-string gate failed
# the refactor while the thing it protects still held. Accept either, and require a 100% so a rule
# that merely mentions the selector cannot pass.
_host_tile_rule = re.search(
    r'#dash-tiles\s*>?\s*\.col\[data-panel="host"\]\s*\{([^}]*)\}', _tile_css)
check(bool(_host_tile_rule) and "100%" in _host_tile_rule.group(1),
      "dashboard: the host tile takes the full row on mobile",
      "without it the two values wrap mid-number in a half-width tile")
check(re.search(r"#host-summary\s*\{[^}]*font-size[^}]*line-height", _tile_css, re.S) is not None,
      "dashboard: the host tile's value is sized to fit, with the card height preserved",
      "#host-summary needs BOTH a smaller font-size (to fit five-across) and a line-height "
      "(or the smaller number leaves this card shorter than the others)")

# ── the sticky Actions column must take its colour FROM the row, not a fixed value ────────
# On mobile the Actions column is position:sticky so the controls stay reachable while the table
# scrolls sideways. A sticky cell is lifted out of the row's paint order, so it needs an opaque
# background of its own and cannot inherit one — and it was given a hardcoded var(--bg-card).
#
# That is the CARD's colour, not the ROW's: Bootstrap paints cells --bs-table-bg (#212529), which
# is LIGHTER than the card (#111827). So on every row the highlight visibly stopped where the
# Actions column began. Reported from a phone as "the gray doesn't go all the way across".
#
# The fix is to read Bootstrap's own variables, so the column tracks the row through hover and
# striping without this file knowing what those states look like. Anything hardcoded here is the
# bug coming back, so the gate is "derives from the table variables", not "is some colour".
_css = (ROOT / "panel" / "static" / "css" / "panel.css").read_text(encoding="utf-8")
_m = re.search(r"\.table-responsive\s+\.table\s+th\.col-actions\s*,\s*"
               r"\.table-responsive\s+\.table\s+td\.col-actions\s*\{(.*?)\}", _css, re.S)
check(_m is not None, "mobile: the sticky Actions column rule is still there to check",
      "the .col-actions sticky block was renamed — re-point this gate at it")
if _m:
    # Strip /* ... */ as a BLOCK, not per line. The rule's own comment names the variables it
    # uses, and a per-line strip left those words in — so the gate read its own explanation as the
    # declaration and passed with the hardcoded colour restored. Verified by mutation after fixing.
    _code = re.sub(r"/\*.*?\*/", "", _m.group(1), flags=re.S)
    check("var(--bs-table-bg)" in _code and "var(--bs-table-accent-bg)" in _code
          and "--bg-card" not in _code,
          "mobile: the sticky Actions column paints the ROW's background, not a fixed colour",
          "it must use var(--bs-table-bg) + var(--bs-table-accent-bg) so it tracks the row; "
          "a hardcoded colour leaves the column a different shade from the row it sits in")

    # ── ...and it must not be WIDER than the row it is pinned over ────────────────────────────
    # Sticky + opaque means this column is painted ON TOP of the cells it scrolls over, so its
    # width is how much of the row it hides. Seven buttons at 33px made it 270px of a 341px
    # viewport: measured at 375px in a rendered panel, elementFromPoint over the server name
    # returned the Start button and 31px of the row was readable. "CS2 Public" showed as "CS2 Pub".
    #
    # The fix is a bounded width that makes the buttons wrap instead of pushing sideways — 190px
    # is the measured point where seven fall into two rows (160px takes three and grows the row
    # from 80px to 115px). Both halves are needed: a width with no wrap just clips, and a wrap
    # with no width lets the column keep its full 270px. So gate both.
    _w = re.search(r"(?:^|\s)width:\s*(\d+)px", _code)
    check(_w is not None and int(_w.group(1)) <= 200,
          "mobile: the sticky Actions column has a bounded width",
          "it is %s — unbounded, it grows with every button added and is painted over the name, "
          "status, players and address of the row it is pinned to"
          % (_w.group(0).strip() if _w else "not set at all"))
    check(re.search(r"white-space:\s*normal\s*!important", _code) is not None,
          "mobile: ...and its buttons WRAP rather than widening it",
          "without white-space:normal the width above just clips the buttons; it needs "
          "!important because the cell carries Bootstrap's .text-nowrap utility, which is itself "
          "!important")
    # The identity column needs a floor, or the table's auto layout leaves it at the 62px that
    # wrapped "CS2 Public" onto two lines even once the Actions column stopped covering it.
    # By its class (review 1012b): :nth-child(2) was the hidden Type column for a viewer with no
    # checkbox column.
    _idcol = re.search(r"\.table-responsive\s+\.table\.dash-srv-table\s+\.dash-col-name\s*\{(.*?)\}", _css, re.S)
    _idcode = re.sub(r"/\*.*?\*/", "", _idcol.group(1), flags=re.S) if _idcol else ""
    _idw = re.search(r"min-width:\s*(\d+)px", _idcode)
    check(_idw is not None and int(_idw.group(1)) >= 100,
          "mobile: the server-name column has a width floor",
          "the column that says which server the row IS gets whatever the auto layout leaves it "
          "— 62px, measured — unless it is given a floor")

# ── every asset_url()/static file a template names must actually exist ─────────────────────────
# A <script src> pointing at a file that is not there fails SILENTLY: the browser logs one 404 and
# the page renders perfectly, minus every behaviour that script was carrying. No route test, no
# template test and no render notices, because each side is individually fine.
#
# This became a live risk when the pages' inline <script> blocks moved into panel/static/js: a rename or
# a dropped file is now a dead page rather than a syntax error. asset_url() also content-hashes
# what it finds, so a missing file loses the cache-busting query too.
_missing = []
for _tpl in sorted(TEMPLATES.rglob("*.html")):
    _src = _tpl.read_text(encoding="utf-8")
    for _m in re.finditer(r"(?:asset_url|url_for)\s*\(\s*(?:'static'\s*,\s*filename\s*=\s*)?"
                          r"['\"]([^'\"]+)['\"]", _src):
        _rel = _m.group(1)
        if "{" in _rel or not re.search(r"\.(js|css)$", _rel):
            continue                     # a Jinja-built path, or not an asset this can resolve
        if not (ROOT / "panel" / "static" / _rel).is_file():
            _missing.append("%s -> panel/static/%s" % (_tpl.name, _rel))
check(not _missing, "every js/css asset a template names exists in panel/static/", "; ".join(_missing))

# ── upload drop zone: the browser's own drop handler must stay suppressed ─────────────────────
# THE bug this guards: anything dropped on a page that has not called preventDefault() on dragover
# is handled by the BROWSER, which navigates the tab to the dropped file. The drop target used to
# be the file-list panel alone — a few centimetres tall when the listing is short — so a near miss
# opened the file in a new tab and the panel looked like it did not support drag and drop at all.
# It was reported as "on linux i cant drag and drop my files into the file browser", and the Linux
# part was a red herring: it behaves the same everywhere.
#
# Static, because the real proof is a browser dropping a real folder, and there is no JS test
# runner here. This only refuses the specific silent regression: losing the document-level
# suppression, or shrinking the target back to the list.
_sf = (STATIC_JS / "server_files.js").read_text(encoding="utf-8")
# Scope the assertions to the drop-wiring block. `document.addEventListener` appears elsewhere in
# this file, so a whole-file substring test passed even with the suppression deleted — it has to be
# THIS block that registers it.
_dropwire = ""
_dw_start = _sf.find("// Drag & drop upload")
if _dw_start != -1:
    _dw_end = _sf.find("\n})();", _dw_start)
    _dropwire = _sf[_dw_start:_dw_end if _dw_end != -1 else len(_sf)]
check(bool(_dropwire), "uploads: the drag & drop wiring block is still identifiable",
      "the '// Drag & drop upload' block is gone or was renamed")
check("document.addEventListener" in _dropwire and "dragover" in _dropwire,
      "uploads: the page suppresses the browser's default drop (a near miss must not navigate)",
      "the drop wiring no longer registers a DOCUMENT-level dragover/drop handler")
check("getElementById('file-browser')" in _dropwire,
      "uploads: the drop target is the whole File Browser card, not just the file list",
      "the drop wiring no longer resolves #file-browser")
# readEntries() returns at most 100 children per call and ends with an empty batch, so it has to be
# called in a loop. Reading once truncates any real addon tree to its first 100 files, silently.
check(_sf.count("readEntries") >= 1 and "kids = kids.concat" in _sf,
      "uploads: directory reads loop until the batch is empty (readEntries caps at 100)",
      "the recursive folder walk no longer accumulates batches")
# confirmDialog REMOVES its overlay before calling onConfirm, so any state the dialog collected has
# to be read out of the node the caller passed as bodyNode — a document-wide query matches nothing
# by then and silently reads as "unticked". Both upload dialogs got this wrong: the per-file
# "Replace existing file?" ticks never replaced anything, and neither did the folder dialog's
# "Replace files that already exist". Reported as "i check overwrite files...it doesnt overrite
# them". The tags dialog in manage_servers.html had it right all along (body.querySelectorAll).
for _bad, _what in (("document.querySelectorAll('[data-ovw]')", "per-file conflict state"),
                    ("getElementById('fb-ovw-all')", "folder replace-all state")):
    check(_bad not in _sf,
          "uploads: %s comes from the dialog node, not the document" % _what,
          "confirmDialog has already removed the overlay when onConfirm runs, so %r finds nothing "
          "and every tick is silently discarded" % _bad)
check("webkitGetAsEntry" in _sf and "webkitRelativePath" in _sf,
      "uploads: folders arrive by both routes — dropped (webkitGetAsEntry) and picked (webkitRelativePath)",
      "one of the two folder-upload paths is gone")

# ── an upload goes to the folder it was dropped into, not wherever the user browsed since ──────
# _doUpload built every file's destination from the live global curDir as each file was dispatched
# (four at a time), and browse() reassigns curDir on any click. Clicking into another folder mid-
# batch sent the rest of the files THERE, carrying the overwrite ticks granted for the original
# folder, and the status line named the new folder. The base is now captured once by whoever starts
# the upload and passed down. Read from the AST: comments in this file name curDir freely.
if not esprima:
    skip("uploads: every file of a batch goes to the folder the upload started in",
         "esprima not installed")
else:
    _sfa = esprima.parseScript(_sf, {"loc": True}).toDict()

    def _sfa_walk(n, fn, parents=()):
        if isinstance(n, dict):
            fn(n, parents)
            for _v in n.values():
                _sfa_walk(_v, fn, parents + (n,))
        elif isinstance(n, list):
            for _v in n:
                _sfa_walk(_v, fn, parents)

    def _sfa_fn(name):
        for _n in _sfa["body"]:
            if _n.get("type") == "FunctionDeclaration" and (_n.get("id") or {}).get("name") == name:
                return _n
        return None

    def _sfa_idents(node, name):
        """(node, parents) for every Identifier `name` under `node`."""
        _out = []
        _sfa_walk(node, lambda n, p: _out.append((n, p))
                  if n.get("type") == "Identifier" and n.get("name") == name else None)
        return _out

    for _fname in ("_doUpload", "_conflictNode"):
        _fnode = _sfa_fn(_fname)
        check(_fnode is not None, "uploads: %s() was found in server_files.js" % _fname,
              "renamed? the check below would pass by finding nothing")
        # browse(curDir) at the end is the one legitimate read: it refreshes the folder the user
        # is looking at NOW, which is the point.
        _reads = [(_n, _p) for _n, _p in (_sfa_idents(_fnode, "curDir") if _fnode else [])
                  if not (_p and _p[-1].get("type") == "CallExpression"
                          and (_p[-1].get("callee") or {}).get("name") == "browse")]
        check(not _reads,
              "uploads: %s() never reads the live curDir (it is handed the base)" % _fname,
              "curDir read at line(s) %s — the user can browse elsewhere while a batch runs"
              % [(_n.get("loc") or {}).get("start", {}).get("line") for _n, _ in _reads])

    # uploadFiles/uploadEntries read curDir ONLY as the default for a base nobody passed.
    for _fname in ("uploadFiles", "uploadEntries"):
        _fnode = _sfa_fn(_fname)
        _bad = []
        for _n, _p in (_sfa_idents(_fnode, "curDir") if _fnode else []):
            _par = _p[-1] if _p else {}
            if not (_par.get("type") == "AssignmentExpression" and _par.get("right") is _n
                    and (_par.get("left") or {}).get("name") == "base"):
                _bad.append((_n.get("loc") or {}).get("start", {}).get("line"))
        check(_fnode is not None and not _bad,
              "uploads: %s() reads curDir only to default an unpassed base" % _fname,
              "found=%r, other curDir reads at line(s) %s" % (_fnode is not None, _bad))

    # ...and every call hands the base on. Only the two synchronous <input> handlers may leave it
    # to the default, because they run in the same tick as the user's choice.
    _sfa_calls = []

    def _sfa_call(n, p):
        _c = n.get("callee") or {}
        if n.get("type") == "CallExpression" and _c.get("type") == "Identifier" \
                and _c.get("name") in ("_doUpload", "_conflictNode", "uploadFiles", "uploadEntries"):
            _encl = [x for x in p if x.get("type") == "FunctionDeclaration"]
            _sfa_calls.append((_c["name"], len(n.get("arguments") or []),
                               (_encl[0].get("id") or {}).get("name") if _encl else None,
                               (n.get("loc") or {}).get("start", {}).get("line")))
    _sfa_walk(_sfa, _sfa_call)
    _want_args = {"_doUpload": 3, "_conflictNode": 3, "uploadFiles": 2, "uploadEntries": 2}
    _unpassed = [c for c in _sfa_calls
                 if c[1] < _want_args[c[0]] and c[2] not in ("doUpload", "doUploadDir")]
    check(len(_sfa_calls) >= 8, "uploads: the call scan found the upload call sites",
          "found %d: %r" % (len(_sfa_calls), _sfa_calls))
    check(not _unpassed, "uploads: every upload call passes the folder it started in",
          "calls without a base: %r" % (_unpassed,))

    # ── browse() commits curDir only for the latest request that succeeded ────────────────────
    # It set curDir BEFORE the fetch. A folder that failed to open left the breadcrumb and
    # #upload-dest on the old folder while uploads went to the new one, and a late response for
    # folder A built its rows (delete paths included) from curDir after the user had moved to B.
    _br = _sfa_fn("browse")
    check(_br is not None, "browse: browse() was found in server_files.js", "renamed?")
    _br_assign, _br_reads = [], []
    for _n, _p in (_sfa_idents(_br, "curDir") if _br else []):
        _par = _p[-1] if _p else {}
        if _par.get("type") == "AssignmentExpression" and _par.get("left") is _n:
            _br_assign.append(any(x.get("type") in ("FunctionExpression", "ArrowFunctionExpression")
                                  for x in _p))
        else:
            _br_reads.append((_n.get("loc") or {}).get("start", {}).get("line"))
    check(_br_assign and all(_br_assign),
          "browse: curDir is assigned inside the response handler, not before the fetch",
          "assignments nested-in-callback: %r" % (_br_assign,))
    check(not _br_reads,
          "browse: rows and the '..' link are built from the requested path, not the global",
          "curDir read at line(s) %s" % _br_reads)
    _br_guard = []
    _sfa_walk(_br or {}, lambda n, p: _br_guard.append(1)
              if n.get("type") == "BinaryExpression" and n.get("operator") in ("!==", "!=")
              and "_browseSeq" in (((n.get("left") or {}).get("name"), (n.get("right") or {}).get("name")))
              and any(x.get("type") in ("FunctionExpression", "ArrowFunctionExpression") for x in p)
              else None)
    check(bool(_br_guard), "browse: a response that is no longer the latest request is dropped",
          "no _browseSeq comparison in the response handler")

    # ── a file called `constructor` is not a clash, and an unticked box is not an overwrite ────
    # byName and ovw were plain {} objects, so byName['constructor'] and ovw['toString'] found the
    # inherited Object.prototype members: a bogus conflict, and overwrite=1 sent for a box the
    # user had unticked. Both maps are prototype-free, and _doUpload reads ovw through _ownKey.
    _map_inits = {}

    def _sfa_decl(n, p):
        if n.get("type") == "VariableDeclarator" and (n.get("id") or {}).get("name") in ("byName", "ovw"):
            _i = n.get("init") or {}
            _c = _i.get("callee") or {}
            _map_inits.setdefault(n["id"]["name"], []).append(
                _i.get("type") == "CallExpression"
                and (_c.get("object") or {}).get("name") == "Object"
                and (_c.get("property") or {}).get("name") == "create"
                and [(a.get("type"), a.get("raw")) for a in (_i.get("arguments") or [])]
                == [("Literal", "null")])
    _sfa_walk(_sfa, _sfa_decl)
    check(sorted(_map_inits) == ["byName", "ovw"] and all(all(v) for v in _map_inits.values()),
          "uploads: the existing-name and overwrite maps have no prototype (Object.create(null))",
          "initialisers: %r" % (_map_inits,))
    _du = _sfa_fn("_doUpload")
    _ovw_idx = []
    _sfa_walk(_du or {}, lambda n, p: _ovw_idx.append((n.get("loc") or {}).get("start", {}).get("line"))
              if n.get("type") == "MemberExpression" and n.get("computed")
              and (n.get("object") or {}).get("name") == "ovw" else None)
    _ok_fn = _sfa_fn("_ownKey")
    _ok_hop = []
    _sfa_walk(_ok_fn or {}, lambda n, p: _ok_hop.append(1)
              if n.get("type") == "MemberExpression"
              and (n.get("property") or {}).get("name") == "hasOwnProperty" else None)
    check(_du is not None and not _ovw_idx and bool(_ok_hop),
          "uploads: _doUpload asks _ownKey (hasOwnProperty) whether a name was ticked, never ovw[name]",
          "ovw[...] at line(s) %s; _ownKey uses hasOwnProperty=%r" % (_ovw_idx, bool(_ok_hop)))

    # ── the cron explainer agrees with cron about weekday 7 and about '*/n' ───────────────────
    # parseField folded 7 to 0 on the range ENDS before checking a<=b, so the valid '1-7' and
    # '5-7' became 1-0 and 5-0 ("Invalid or out-of-range dow field") and '0-7' became Sunday
    # alone. And domStar/dowStar compared the whole field with '*', so '0 5 */2 * 1' previewed
    # "every other day OR Monday" where cron (DOM_STAR is set when the field STARTS with '*')
    # runs it on days that are both.
    def _sfa_any_fn(name):
        _hit = []
        _sfa_walk(_sfa, lambda n, p: _hit.append(n) if n.get("type") == "FunctionDeclaration"
                  and (n.get("id") or {}).get("name") == name else None)
        return _hit[0] if _hit else None
    _pf, _az, _nr = _sfa_any_fn("parseField"), _sfa_any_fn("analyze"), _sfa_any_fn("nextRuns")
    check(_pf is not None and _az is not None and _nr is not None,
          "cron explainer: parseField/analyze/nextRuns were found", "renamed?")
    _pre_fold = []
    _sfa_walk(_pf or {}, lambda n, p: _pre_fold.append((n.get("loc") or {}).get("start", {}).get("line"))
              if n.get("type") == "AssignmentExpression"
              and (n.get("left") or {}).get("name") in ("a", "b")
              and (n.get("right") or {}).get("type") == "Literal" else None)
    _dow_hi = []
    _sfa_walk(_az or {}, lambda n, p: _dow_hi.append([a.get("value") for a in n["arguments"][1:3]])
              if n.get("type") == "CallExpression" and (n.get("callee") or {}).get("name") == "parseField"
              and (n["arguments"][-1] or {}).get("name") == "NM_DOW" else None)
    check(not _pre_fold and _dow_hi == [[0, 7]],
          "cron explainer: weekday 7 is accepted as a range end and folded to Sunday after expansion",
          "range ends folded at line(s) %s; dow parsed with lo/hi %r" % (_pre_fold, _dow_hi))
    _star = []

    def _sfa_star(n, p):
        _l = n.get("left") or {}
        if n.get("type") == "AssignmentExpression" and (_l.get("property") or {}).get("name") in ("domStar", "dowStar"):
            _r = n.get("right") or {}
            _star.append(((_r.get("left") or {}).get("callee") or {}).get("property", {}).get("name"))
    _sfa_walk(_az or {}, _sfa_star)
    _and_rule = []
    _sfa_walk(_nr or {}, lambda n, p: _and_rule.append(1)
              if n.get("type") == "ConditionalExpression"
              and (n.get("test") or {}).get("operator") == "||"
              and (n.get("consequent") or {}).get("operator") == "&&"
              and (n.get("alternate") or {}).get("operator") == "||" else None)
    check(_star == ["charAt", "charAt"] and bool(_and_rule),
          "cron explainer: a day field starting with '*' (so '*/2') uses cron's AND day rule",
          "star tests %r; AND-when-either-starred rule found=%r" % (_star, bool(_and_rule)))
    # ...and the sentence says the same: '0 5 1 * 1' ran on day 1 OR on Mondays while the text
    # read "on day-of-month 1 and on Monday". The connector is chosen by the same two flags.
    _ds = _sfa_any_fn("describe")
    _conn = []

    def _sfa_conn(n, p):
        if n.get("type") == "ConditionalExpression":
            _vals = sorted(str((x or {}).get("raw")) for x in (n.get("consequent"), n.get("alternate")))
            if _vals == ["'and on {days}'", "'or on {days}'"]:
                _names = []
                _sfa_walk(n.get("test") or {}, lambda m, q: _names.append((m.get("property") or {}).get("name"))
                          if m.get("type") == "MemberExpression" else None)
                _conn.append(sorted(x for x in _names if x))
    _sfa_walk(_ds or {}, _sfa_conn)
    check(_ds is not None and _conn == [["domStar", "dowStar"]],
          "cron explainer: two restricted day fields read 'or on', a '*'-led one 'and on'",
          "and/or connector chosen on %r in describe()" % (_conn,))

# ── dashboard: destructive actions must confirm, as the detail page has always done ────────────
# Restart and Stop disconnect players. The server detail page confirms them; the dashboard did not,
# which is the dangerous direction for the inconsistency to point — the dashboard is where the rows
# sit side by side and you click fastest. Reported as "on the game server page ... restart ... showed
# me a confirm box ... on the overall gameservers dashboard ... there was no confirm box". Stop had
# none either, and bulk restart skipped it while bulk stop did not.
def _window_r12d(text, first, last):
    """Return `text` from `first` up to `last`; "" when either marker is missing or out of order.

    A plain slice between two find()s ran to the END of the file when `last` was renamed (-1), so
    the `in` checks below could pass on text that lies past the function they mean.
    """
    i = text.find(first)
    j = text.find(last, i + 1) if i >= 0 else -1
    return text[i:j] if 0 <= i < j else ""


_dash = (STATIC_JS / "dashboard.js").read_text(encoding="utf-8")
_da = _window_r12d(_dash, "function doAction(", "function _runAction(")
check(bool(_da) and "confirmDialog" in _da and "'restart'" in _da and "'stop'" in _da,
      "dashboard: per-row restart/stop ask before firing",
      "doAction no longer confirms — a row click would stop a populated server with no prompt")
check("_runAction" in _dash and _dash.count("function _runAction(") == 1,
      "dashboard: the unconfirmed request path is reachable only through doAction",
      "_runAction is missing or duplicated")
# The function's own body, not the file's tail from it: the tail held whatever followed bulkAction,
# so a confirmDialog written after it would have satisfied this check (review 1011d).
_bulk = _js_function_body(_dash, "bulkAction") or ""
check("action === 'restart'" in _bulk and "confirmDialog" in _bulk,
      "dashboard: bulk restart confirms too (bulk stop always did)",
      "bulk restart no longer joins stop/update in the confirm branch")

# ── console scrollback: three separate limits used to throw history away ───────────────────────
# Reported as "the console sometimes clears out a lot of the old console". There were three causes,
# and fixing any one alone would not have been noticeable: the API only tailed 100 lines, the poll
# REBUILT the console from that window every time (innerHTML = ''), and the websocket handler —
# the path that actually runs on a busy server — carried its own 500-line cap and its own
# rendering. Both append paths share one buffer and one cap now.
_sd = (STATIC_JS / "server_detail.js").read_text(encoding="utf-8")
check("consoleEl.children.length > 500" not in _sd and "> 500" not in _sd,
      "console: the websocket path no longer caps the scrollback at 500 lines",
      "a second, smaller cap is back in server_detail.js — it silently truncates the history")
check("_appendConsole" in _sd and _sd.count("function _appendConsole(") == 1,
      "console: one append path, so the buffer and the DOM cannot drift",
      "_appendConsole is missing or duplicated")
# refreshConsole DOES wipe once, deliberately: the first poll adopts its (deeper) window in place
# of the server-rendered seed. What must not come back is wiping on EVERY poll, so the assertion is
# that the steady-state path goes through the overlap check and that the wipe stays behind the
# one-shot primed flag.
_rc = _window_r12d(_sd, "function refreshConsole(", "function loadMoreConsole(")
check("_newConsoleRows(_consoleLines, rows)" in _rc and "_consolePrimed" in _rc,
      "console: a poll appends what is new instead of rebuilding from its window",
      "refreshConsole no longer diffs against the scrollback — it is back to wiping every poll")

# ── the shared control bar must not assume the detail page's globals ──────────────────────────
# server_actions.js is loaded by BOTH the server detail page and Files & Config, but pollStats is
# defined only in server_detail.js — which Files & Config does not load. `setTimeout(pollStats, …)`
# evaluates the identifier immediately, so on that page a successful restart threw ReferenceError
# inside the .then, the trailing .catch reported it as "Action failed — connection error", and the
# operator saw a success toast and a failure toast for one restart that had actually worked.
_sa_js = (STATIC_JS / "server_actions.js").read_text(encoding="utf-8")
check("typeof pollStats === 'function'" in _sa_js,
      "control bar: pollStats is guarded, since Files & Config never loads it",
      "server_actions.js references pollStats unguarded again — a successful action on Files & "
      "Config will throw and be reported as a connection error")
# The structural half. A trailing .catch also catches whatever the SUCCESS handler threw, which is
# what let a missing function masquerade as a network failure. The connection-error toast belongs
# to .then's second argument, where only upstream failures reach it.
check(".catch(() => toast('Action failed" not in _sa_js and ".catch(()=>toast('Action failed" not in _sa_js,
      "control bar: a handler bug cannot be reported as a connection error",
      "the connection-error toast is back in a trailing .catch, so any bug in the success handler "
      "will tell the operator their action failed when it succeeded")
# The pending banner's "do it now" follows the QUEUED action's permission. showPendingBanner()
# switches the action without a reload (this viewer queued a stop or a restart from the players
# dialog), and it used to leave the button as the page rendered it: a stop-only member whose page
# loaded clean got no button, a restart-only one kept one relabelled "Stop now" that the endpoint
# refuses. The template renders it for either permission (the smoke suite checks those values);
# the switch must pick per action from the banner's data-can-* flags. Comments stripped, since
# they name the very identifiers this looks for.
_spb = _js_function_body(_sa_js, "showPendingBanner")
_spb_code = re.sub(r"//[^\n]*", "", _spb or "")
check(_spb is not None and "dataset.canStop" in _spb_code and "dataset.canRestart" in _spb_code
      and "'rpb-do'" in _spb_code and "'rpb-now'" in _spb_code and "'rpb-auto'" in _spb_code
      and _spb_code.count(".toggle('d-none'") >= 3,
      "pending banner: switching the queued action re-decides 'do it now' from its permission",
      "showPendingBanner no longer shows/hides the button and its clause per data-can-stop / "
      "data-can-restart — a queued stop keeps whatever the page rendered for a restart")
_sd_tpl = (ROOT / "panel" / "templates" / "server_detail.html").read_text(encoding="utf-8")
check(all(('id="%s"' % _i) in _sd_tpl for _i in ("rpb-do", "rpb-now", "rpb-auto"))
      and "data-can-stop=" in _sd_tpl and "data-can-restart=" in _sd_tpl,
      "pending banner: every element and flag showPendingBanner reads is in the template",
      "an id or data-can-* flag the banner switch reads is gone from server_detail.html")

# ── console: select-all is scoped, and the log is downloadable ────────────────────────────────
# Ctrl+A in the console used to select the WHOLE PAGE, because the console is a plain <div> and the
# browser hands select-all to the document. Reported as "i try to do ctrl + a in the console it
# tries to copy the entire page when i just want to copy the console". Scoping it needs BOTH parts:
# the element has to be focusable for a keydown handler to reach it at all.
# Scoped to the select-all block: "tabindex" appears elsewhere in this file, so a whole-file
# substring test passed even with the console's own setAttribute deleted.
_sa = _window_r12d(_sd, "// Ctrl/Cmd+A inside the console", "function clearConsole(")
check(bool(_sa) and "setAttribute('tabindex'" in _sa and "selectNodeContents" in _sa,
      "console: Ctrl+A is scoped to the console (focusable element + its own handler)",
      "the console is no longer focusable or no longer scopes the selection — Ctrl+A will take "
      "the whole page again")
check("metaKey" in _sd,
      "console: ...on a Mac too (Cmd+A, not just Ctrl+A)",
      "only ctrlKey is handled, so Cmd+A still selects the page on macOS")
# api_console answers an unreachable host with an empty list. Priming on that blanks the
# server-rendered console the moment you open the page of a server that is down.
check("!_consolePrimed && lines.length" in _sd,
      "console: an empty response does not wipe the server-rendered console",
      "the first-poll prime no longer checks it got any lines")
_sdh = (TEMPLATES / "server_detail.html").read_text(encoding="utf-8")
check("server_file_download" in _sdh and "console_log_rel" in _sdh,
      "console: the log download reuses the file browser's download route",
      "the console log download button is gone, or no longer points at the shared route")

# ── editor line numbers: the two halves must stay metrically identical ────────────────────────
# The gutter is a separate element beside the textarea, so alignment depends entirely on both
# having the same font, size and line-height — and on the textarea not soft-wrapping, since a
# wrapped line occupies several rows and every number below it drifts. Both facts are easy to
# break from a distance (a tweak to one selector, or dropping wrap="off"), and the failure is
# visual and gradual rather than an error.
_sfh = (TEMPLATES / "server_files.html").read_text(encoding="utf-8")
check(".editor-wrap #editor, .editor-gutter" in _sfh,
      "editor: the gutter and the textarea take their metrics from ONE shared rule",
      "they are styled separately now, so the line numbers will drift from their lines")
check('wrap="off"' in _sfh,
      "editor: the textarea does not soft-wrap, so one line is one row",
      'wrap="off" is gone — a wrapped long line pushes every number below it out of alignment')
check("translateY" in _sf and "g.scrollTop = ta.scrollTop" not in _sf,
      "editor: the gutter is translated, not scrolled",
      "scrolling the gutter clamps at its own maximum, which is a line short of the textarea's "
      "whenever a horizontal scrollbar is present")

# ── a password field must not be capped in the markup ────────────────────────────────────────
# The panel deliberately has no practical maximum password length: hash_password() is Argon2id,
# which takes any length (its only bound is 1 MiB, above what a form can send), and
# password_problem() sets no upper bound.
# A `maxlength` on the input undoes all of that from the one place no test would look — the browser
# silently stops accepting keystrokes, so a passphrase is truncated before it is ever submitted and
# the person ends up with a different password than the one they typed. Worse on a CHANGE form:
# they set a truncated password, and the manager that stored the full one can no longer sign in.
#
# Every `type="password"` input in every template, including ones added later.
_PW_INPUT = re.compile(r'<input\b[^>]*\btype="password"[^>]*>', re.I)
_pw_capped = []
_pw_seen = 0
for _tpl in sorted(TEMPLATES.glob("*.html")):
    for _tag in _PW_INPUT.findall(_tpl.read_text(encoding="utf-8")):
        _pw_seen += 1
        if re.search(r'\bmaxlength\s*=', _tag, re.I):
            _name = (re.search(r'\bname="([^"]*)"', _tag) or [None, "?"])[1]
            _pw_capped.append("%s:%s" % (_tpl.name, _name))
check(_pw_seen >= 10, "password: the scan actually found the password inputs",
      "only %d matched — the regex stopped matching the markup, so the gate below proves nothing"
      % _pw_seen)
check(not _pw_capped, "password: no password field caps what can be typed into it",
      "maxlength on " + ", ".join(_pw_capped))

# ── autoescape bypasses are enumerated ─────────────────────────────────────────────────────────
# Jinja escapes everything by default, so the only way a template emits raw HTML is `|safe` or a
# Markup() from Python. Those two sites are the entire XSS surface of the rendering layer, and both
# are safe today: the Markup interpolates only datetime-derived strings, and the one `|safe` left is
# the QR code below.
#
# "Safe today, by convention" is the same state _run()'s shell=True was in before it was gated, and
# the argument for gating it is the same: a `|safe` is one edit away from an XSS and nothing would
# object. Adding a bypass should require adding it here, with a reason.
# account_2fa.html — the TOTP QR code. qrcode's SvgPathImage emits GEOMETRY, not text: rendering a
#   provisioning URI containing <script>/onerror/quote-breakouts produces only <svg> and <path>,
#   with no part of the input reflected. Verified by feeding it exactly that before allowing it
#   here — the username is in that URI, so "it is generated by a library" was not enough on its own.
# (logs.html had one too — raw attribute text for a sort header, `<th {{ extra|safe }}>`, safe only
#   while every caller passed a literal. It is a `nowrap` flag now, and needs no bypass.)
# Counted per SITE, not per file (review 1015c): a second bypass in a file already listed passed
# unread. A Jinja comment that names `|safe` (account_2fa.html's nosemgrep note) is not a site.
_SAFE_BYPASS_FILES = {"account_2fa.html": 1}
# app.py: the datetime-derived Markup. panel/db/models.py: _r21c_host_label's two fixed spans around
# the escaped host name (Markup's % escapes it).
_MARKUP_FILES = {"panel/install/app.py": 1, "panel/db/models.py": 2}     # Python modules allowed a Markup(), and how many

# `{% autoescape false %}` is a bypass too, of a whole block (review 1015d): counted as a site, so
# one cannot pass a gate that read `|safe` alone. The tree has none.
_bypass_found = {}
for _p in sorted(TEMPLATES.glob("*.html")):
    _n = len(re.findall(r"\|\s*safe\b|\{%-?\s*autoescape\s+false\b",
                        re.sub(r"\{#.*?#\}", "", _p.read_text(encoding="utf-8"), flags=re.S)))
    if _n:
        _bypass_found[_p.name] = _n
check(_bypass_found == _SAFE_BYPASS_FILES,
      "xss: only the enumerated templates bypass autoescaping with |safe, each as many times as listed",
      "found %s; listed %s" % (_bypass_found, _SAFE_BYPASS_FILES))

# An aliased import (`from markupsafe import Markup as M`) or a class with `__html__` emits markup
# without the word `Markup(` (review 1015d): each counts as a site, so it needs listing too.
_markup_found = {}
for _p in sorted(list((ROOT / "panel").rglob("*.py")) + [ROOT / "panel" / "install" / "app.py"]):
    _n = len(re.findall(r"\bMarkup\s*\(|\bMarkup\s+as\b|\bdef\s+__html__\b", _p.read_text(encoding="utf-8")))
    if _n:
        _markup_found[_p.relative_to(ROOT).as_posix()] = _n
check(_markup_found == _MARKUP_FILES,
      "xss: only the enumerated Python modules emit Markup(), each as many times as listed",
      "found %s; listed %s" % (_markup_found, _MARKUP_FILES))

# ── a value rendered INSIDE a <script> is JSON or an integer, nothing else ────────────────────
# Autoescaping is HTML escaping, and inside a script body it is the wrong one: it leaves `\` and
# newlines alone, so `"{{ value }}"` is a JS string a value can end early or break. `|tojson` is
# the escaping for that context (it also escapes < > & ', so no value can close the tag), and
# `|int` cannot carry text at all. Semgrep's var-in-script-tag flags every expression in a script
# regardless of its filter — tojson included, 23 findings with none real — so it is excluded in
# security-code.yml in favour of this, which knows the difference and fails the build.
# Also allowed: an expression that can only yield one of two literals ('true' if … else 'false').
_SCRIPT_EXPR_OK = re.compile(
    r"^(?:.+\|\s*(?:tojson|int)"                                  # …|tojson, …|int
    r"|(?:'[^'{}]*'|\"[^\"{}]*\")\s+if\s+(?:(?!\belse\b).)+?"          # 'a' if <cond>
    r"(?:\s+else\s+(?:'[^'{}]*'|\"[^\"{}]*\"))?)$", re.S)             #   [else 'b']
_script_exprs, _script_bad = 0, []
for _p in sorted(TEMPLATES.rglob("*.html")):
    _t = _p.read_text(encoding="utf-8")
    for _m in re.finditer(r"<script\b[^>]*>(.*?)</script\b[^>]*>", _t, re.S | re.I):
        for _e in re.finditer(r"\{\{(.*?)\}\}", _m.group(1), re.S):
            _script_exprs += 1
            if not _SCRIPT_EXPR_OK.match(_e.group(1).strip()):
                _script_bad.append("%s:%d {{ %s }}" % (
                    _p.name, _t[:_m.start(1) + _e.start()].count("\n") + 1,
                    _e.group(1).strip()[:70]))
check(_script_exprs >= 25, "xss: the script-body scan found the inline values",
      "only %d matched — the gate below proves nothing" % _script_exprs)
check(not _script_bad,
      "xss: every value rendered inside a <script> is |tojson, |int or a literal choice",
      "; ".join(_script_bad))

# ── every palette section points at an anchor that exists ────────────────────────────────────
# The palette deep-links into a page (/account#sec-2fa). Nothing about a `hash` string in
# palette.js is checked by the browser: rename the card's id and the link still "works" — it lands
# on the right page at the top, and the user is back to scrolling for the thing they searched for,
# which is the exact problem the sections were added to solve. Silent, and only noticed by someone
# who already knew where it used to go.
#
# So: parse the SECTIONS table and require each entry's id to exist in the template its page
# renders, with the page->template map spelled out here because there is no way to derive it.
_SECTION_PAGE_TEMPLATE = {
    "/account": "account.html",
    "/settings": "settings.html",
    "/users": "manage_users.html",
    "/": "dashboard.html",
    "/server-management": "remote_manage.html",   # the panel host reuses the host template
    "/servers/install": "install_server.html",
}
_pal_src = (ROOT / "panel" / "static" / "js" / "palette.js").read_text(encoding="utf-8")


def _with_includes(name, _depth=0):
    """Template `name`'s source with each {% include %} put in place, as the page renders it.

    A card in a partial (the host page's Blocked IPs, _firewall_blocks.html) is on the page, and the
    gates below asked only the includer's own text, so its id read as a dead anchor.
    """
    src = (TEMPLATES / name).read_text(encoding="utf-8")
    if _depth > 5:
        return src
    return re.sub(r'\{%-?\s*include\s+[\'"]([\w./-]+)[\'"]\s*-?%\}',
                  lambda m: _with_includes(m.group(1), _depth + 1), src)


_sec_block = re.search(r"var PALETTE_SECTIONS = \[(.*?)\n\];", _pal_src, re.S)
_sections = re.findall(r"page:\s*'([^']+)'\s*,\s*hash:\s*'([^']+)'",
                       _sec_block.group(1) if _sec_block else "")
check(len(_sections) >= 10, "palette: the SECTIONS table was found and parsed",
      "%d entries parsed — the gate below proves nothing if this is 0" % len(_sections))

_dead, _unmapped = [], []
for _page, _hash in _sections:
    _tpl = _SECTION_PAGE_TEMPLATE.get(_page)
    if not _tpl:
        _unmapped.append(_page)
        continue
    _html = _with_includes(_tpl)
    if not re.search(r'id="%s"' % re.escape(_hash), _html):
        _dead.append("%s#%s (not in %s)" % (_page, _hash, _tpl))
check(not _unmapped,
      "palette: every section's page is in the page->template map",
      "unmapped pages: %s — add them above or the ids behind them are unchecked"
      % sorted(set(_unmapped)))
check(not _dead, "palette: every section anchor exists in the page it points at",
      "dead anchors: " + "; ".join(_dead))

# ── ...and on a TABBED page, existing is not the same as reachable ────────────────────────────
# remote_manage.html hides every card whose data-mtab is not the open tab, so a link to a card on
# a closed tab scrolls to a display:none element — which does nothing, silently. The page routes
# a #hash to the right tab before scrolling, and USED to do it from a hand-written map naming four
# ids; everything else fell through to the Overview tab. Three palette entries shipped that way
# (Banned IPs, Top offenders, Recent security events): they opened the wrong tab and landed on a
# hidden card, with every other check green because the id was right there in the template.
#
# The fix reads the tab off the DOM, so this gate asks the same question the page now asks: is the
# id inside SOME data-mtab section? Div depth is tracked rather than parsed as HTML, because the
# file is a Jinja template — conditional attributes would defeat an HTML parser, while the
# {% if %} blocks here wrap whole <div>s and so leave div nesting balanced.
_TABBED = {"/server-management": "remote_manage.html", "/remote/manage": "remote_manage.html"}


def _mtab_owner_of(html, wanted):
    """id -> the data-mtab section enclosing it (or None), by walking div depth."""
    html = re.sub(r"\{#.*?#\}", "", html, flags=re.S)       # Jinja comments can contain markup
    html = re.sub(r"<!--.*?-->", "", html, flags=re.S)
    out, stack = {}, []

    def _enclosing():
        return next((t for t in reversed(stack) if t), None)

    for m in re.finditer(r"<div\b[^>]*>|</div>|id=\"([\w-]+)\"", html):
        tok = m.group(0)
        if tok == "</div>":
            if stack:
                stack.pop()
        elif tok.startswith("<div"):
            mt = re.search(r'data-mtab="(\w+)"', tok)
            mt = mt.group(1) if mt else None
            # The id and the data-mtab are usually on the SAME div, and that tag is matched whole
            # — so the id has to be read out of it here. Reading only free-standing id= attributes
            # missed every card that carries both, which is all of them.
            did = re.search(r'\bid="([\w-]+)"', tok)
            if did and did.group(1) in wanted:
                out[did.group(1)] = mt or _enclosing()
            stack.append(mt)
        elif m.group(1) in wanted:
            out[m.group(1)] = _enclosing()     # an id on a non-div element, e.g. an <input>
    return out


_rm_src = _with_includes("remote_manage.html")
_tabbed_hashes = [h for pg, h in _sections if pg in _TABBED]
_owners = _mtab_owner_of(_rm_src, set(_tabbed_hashes) | {"backups", "sec-bans"})
# Vacuity guard for the walker itself: two ids whose tabs are known independently — 'backups' sits
# on Panel and 'sec-bans' on Security. If the depth tracking ever desyncs these go wrong
# first, and the gate below would otherwise pass by finding nothing.
check(_owners.get("backups") == "panel" and _owners.get("sec-bans") == "security",
      "palette: the data-mtab walker agrees with two independently known cards",
      "backups=%r sec-bans=%r" % (_owners.get("backups"), _owners.get("sec-bans")))
# ...and reads a card that comes from a partial: the rules list is in _firewall_panel.html, on Network.
check(_mtab_owner_of(_rm_src, {"fw-rules"}).get("fw-rules") == "network",
      "palette: the walker reads the page with its partials in place",
      repr(_mtab_owner_of(_rm_src, {"fw-rules"})))
check(len(_tabbed_hashes) >= 3, "palette: there are tabbed-page sections to check",
      "%d found — the gate below proves nothing if this is 0" % len(_tabbed_hashes))
_unreachable = [h for h in _tabbed_hashes if not _owners.get(h)]
check(not _unreachable,
      "palette: every section on a tabbed page sits in a tab the page can open",
      "not inside any data-mtab section, so the link lands on a hidden card: %s"
      % sorted(set(_unreachable)))

# HOST_SECTIONS are expanded per host at runtime, so their page is always remote_manage.html.
# Same rot, same gate: a renamed card id there breaks every host's entry at once.
_host_block = re.search(r"var PALETTE_HOST_SECTIONS = \[(.*?)\n\];", _pal_src, re.S)
_host_hashes = re.findall(r"hash:\s*'([^']+)'", _host_block.group(1) if _host_block else "")
check(len(_host_hashes) >= 5, "palette: the HOST_SECTIONS table was found and parsed",
      "%d entries parsed" % len(_host_hashes))
_rm_html = _with_includes("remote_manage.html")
_host_dead = [h for h in _host_hashes if not re.search(r'id="%s"' % re.escape(h), _rm_html)]
check(not _host_dead,
      "palette: every per-host section anchor exists in remote_manage.html",
      "dead anchors: " + ", ".join(_host_dead))

# ── The installed game version is readable WITHOUT opening a tab ──────────────────────────────
# server_detail.html filters its cards by data-mtab the same way remote_manage.html does, and the
# version was very nearly put in the Details tab. An element that exists in the template but sits
# inside a closed tab is not an answer to "show me the version" — it is one click away from being
# one, and nothing about its presence in the source says which.
#
# It is also the reason it lives on its own LINE rather than appended to the header's meta row:
# that row already wraps at phone widths, so growing it moves every card below — and /server/1 is
# audited with CLS as a hard failure. Both properties are asserted, because either one silently
# reverts the moment someone tidies the header.
_sd_src = (TEMPLATES / "server_detail.html").read_text(encoding="utf-8")
_sd_owner = _mtab_owner_of(_sd_src, {"game-version", "console-output"})
check(_sd_owner.get("console-output") == "console",
      "version: the data-mtab walker agrees about server_detail's own console card",
      "console-output=%r — the walker desynced, so the check below proves nothing"
      % _sd_owner.get("console-output"))
check("game-version" in _sd_owner,
      "version: the element the page fills is in server_detail.html", "no id=\"game-version\"")
check(_sd_owner.get("game-version") is None,
      "version: it is outside every tab, so it is readable without clicking one",
      "it sits in the %r tab" % _sd_owner.get("game-version"))
# Present from the first paint with a placeholder — an element that APPEARS once the fetch lands
# adds a line to the header and shifts the whole page down.
_sd_ver_tag = re.search(r'<span id="game-version"[^>]*>(.*?)</span>', _sd_src, re.S)
check(_sd_ver_tag and _sd_ver_tag.group(1).strip() != "",
      "version: it is rendered with a placeholder, not left empty until the fetch lands",
      "rendered as %r" % (_sd_ver_tag.group(1) if _sd_ver_tag else None))

# ── an element server_detail.js shows and hides through style.display cannot carry d-* ────────
# Bootstrap's display utilities are !important, so .d-flex beats both an inline display:none and
# `el.style.display = 'none'`. #pl-announce carried d-flex: the Say box showed from first paint
# on every game, including those with no console moderation, where pressing Say answers "not
# supported". Every id whose display the script sets is resolved from the AST (a var bound to
# getElementById, or the call itself) and its tag in the template is read for a d-* class.
if not esprima:
    skip("server page: no element the script shows/hides by style.display has a d-* class",
         "esprima not installed")
else:
    _sdd_ast = esprima.parseScript(_sd_js, {"loc": True}).toDict()
    _sdd_vars, _sdd_ids = {}, set()

    def _gebi_id(n):
        c = (n or {}).get("callee") or {}
        if ((n or {}).get("type") == "CallExpression"
                and (c.get("property") or {}).get("name") == "getElementById"):
            a = (n.get("arguments") or [{}])[0]
            return a.get("value") if a.get("type") == "Literal" else None
        return None

    def _scan_display(n):
        if isinstance(n, dict):
            if n.get("type") == "VariableDeclarator" and _gebi_id(n.get("init")):
                _sdd_vars[(n.get("id") or {}).get("name")] = _gebi_id(n.get("init"))
            if (n.get("type") == "AssignmentExpression"
                    and (n.get("left") or {}).get("type") == "Identifier"
                    and _gebi_id(n.get("right"))):
                _sdd_vars[n["left"]["name"]] = _gebi_id(n.get("right"))
            if n.get("type") == "AssignmentExpression":
                lf = n.get("left") or {}
                st = lf.get("object") or {}
                if ((lf.get("property") or {}).get("name") == "display"
                        and (st.get("property") or {}).get("name") == "style"):
                    tgt = st.get("object") or {}
                    _sdd_ids.add(_gebi_id(tgt) or ("var:" + str(tgt.get("name"))))
            for v in n.values():
                _scan_display(v)
        elif isinstance(n, list):
            for v in n:
                _scan_display(v)
    _scan_display(_sdd_ast)
    _sdd_resolved = {(_sdd_vars.get(i[4:]) if i.startswith("var:") else i) for i in _sdd_ids}
    _sdd_resolved.discard(None)
    _sdd_bad, _sdd_seen = [], []
    for _id in sorted(_sdd_resolved):
        _m = re.search(r'<[a-z]+\b[^>]*\bid="%s"[^>]*>' % re.escape(_id), _sd_src)
        if not _m:
            continue
        _sdd_seen.append(_id)
        _cls = re.search(r'\bclass="([^"]*)"', _m.group(0))
        if _cls and re.search(r"\bd-(?:[a-z]+-)?(?:flex|block|inline|inline-block|inline-flex|grid|"
                              r"table|none)\b", _cls.group(1)):
            _sdd_bad.append("%s (%s)" % (_id, _cls.group(1)))
    check("pl-announce" in _sdd_seen,
          "server page: the style.display walker finds the announce box it has to judge",
          "resolved ids in the template: %r — the next check would examine nothing" % _sdd_seen)
    check(not _sdd_bad,
          "server page: no element the script shows/hides by style.display has a d-* class",
          "%s — Bootstrap's d-* is !important, so the script's display:none never applies"
          % "; ".join(_sdd_bad))

    # ── consoleEl may be null: nothing that runs at load or on a socket event may assume it ──
    # The Console panel is hideable and a hidden panel is not rendered, so #console-output can be
    # absent. applyTsVisible() is called at top level and did `consoleEl.classList...`: it threw,
    # and everything after it — the daily-restart time, the game version, the post-update re-read
    # — never ran, on every visit, for anyone who had hidden the panel. This walks what runs
    # SYNCHRONOUSLY from top-level code and from each socket.on handler, following calls into
    # named functions, and stops at a guard: `if (!consoleEl …) return` ends the path, and
    # `if (consoleEl …) {…}` / `consoleEl && …` shelter what they guard. Callbacks (.then,
    # timers) are not synchronous and are not followed.
    _sdn_funcs = {}

    def _sdn_collect(n):
        if isinstance(n, dict):
            if n.get("type") == "FunctionDeclaration" and n.get("id"):
                _sdn_funcs[n["id"]["name"]] = n
            for v in n.values():
                _sdn_collect(v)
        elif isinstance(n, list):
            for v in n:
                _sdn_collect(v)
    _sdn_collect(_sdd_ast)

    def _sdn_mentions(n, negated_only=None):
        """Does `n` test the element? negated_only=True: only as `!el`; False: only bare."""
        hit = []

        def walk(m, under_not):
            if isinstance(m, dict):
                if m.get("type") == "Identifier" and m.get("name") == _sdn_name:
                    hit.append(under_not)
                    return
                if m.get("type") == "UnaryExpression" and m.get("operator") == "!":
                    walk(m.get("argument"), True)
                    return
                for v in m.values():
                    walk(v, under_not)
            elif isinstance(m, list):
                for v in m:
                    walk(v, under_not)
        walk(n, False)
        if negated_only is None:
            return bool(hit)
        return any(h == negated_only for h in hit)

    def _sdn_is_bail(st):
        if st.get("type") != "IfStatement" or not _sdn_mentions(st.get("test"), True):
            return False
        c = st.get("consequent") or {}
        body = c.get("body") if c.get("type") == "BlockStatement" else [c]
        return any((b or {}).get("type") == "ReturnStatement" for b in body)

    def _sdn_stmts(stmts, seen):
        out = []
        for st in stmts or []:
            if _sdn_is_bail(st):
                break
            out += _sdn_scan(st, seen)
        return out

    def _sdn_scan(n, seen):
        if isinstance(n, list):
            return [x for v in n for x in _sdn_scan(v, seen)]
        if not isinstance(n, dict):
            return []
        t = n.get("type")
        if t in ("FunctionExpression", "ArrowFunctionExpression", "FunctionDeclaration"):
            return []
        if t == "BlockStatement":
            return _sdn_stmts(n.get("body"), seen)
        if t == "IfStatement":
            out = _sdn_scan(n.get("test"), seen)
            if _sdn_mentions(n.get("test"), False):
                return out + _sdn_scan(n.get("alternate"), seen)
            return out + _sdn_scan(n.get("consequent"), seen) + _sdn_scan(n.get("alternate"), seen)
        if (t == "LogicalExpression" and n.get("operator") == "&&"
                and _sdn_mentions(n.get("left"), False)):
            return _sdn_scan(n.get("left"), seen)
        if (t == "MemberExpression" and (n.get("object") or {}).get("type") == "Identifier"
                and n["object"].get("name") == _sdn_name):
            return [((n.get("loc") or {}).get("start") or {}).get("line")]
        out = []
        if t == "CallExpression":
            c = n.get("callee") or {}
            if c.get("type") == "Identifier" and c.get("name") in _sdn_funcs \
                    and c["name"] not in seen:
                out += ["%s:%s" % (c["name"], ln) for ln in
                        _sdn_stmts(_sdn_funcs[c["name"]]["body"]["body"], seen | {c["name"]})]
            if c.get("type") == "FunctionExpression":            # an IIFE runs right now
                out += _sdn_stmts(c["body"]["body"], seen)
        for k, v in n.items():
            if k != "loc":
                out += _sdn_scan(v, seen)
        return out

    # Run once per element the Console panel carries: #console-output (consoleEl) and the
    # connection label in its header (wsStatus). The connect handler did wsStatus.textContent
    # first, so with the panel hidden it threw before it joined the console room.
    _sdn_name = "consoleEl"
    _sdn_entries = [("top level", _sdd_ast["body"])]
    for _st in _sdd_ast["body"]:
        _ex = (_st or {}).get("expression") or {}
        _cal = _ex.get("callee") or {}
        if (_ex.get("type") == "CallExpression" and (_cal.get("property") or {}).get("name") == "on"
                and len(_ex.get("arguments") or []) >= 2
                and _ex["arguments"][1].get("type") == "FunctionExpression"):
            _sdn_entries.append(("socket.on(%r)" % _ex["arguments"][0].get("value"),
                                 _ex["arguments"][1]["body"]["body"]))
    _sdn_bad = []
    _sdn_handlers = dict(_sdn_entries)
    for _sdn_name in ("consoleEl", "wsStatus"):
        for _nm, _body in _sdn_entries:
            _hits = _sdn_stmts(_body, frozenset())
            if _hits:
                _sdn_bad.append("%s: %s -> %s" % (_sdn_name, _nm, _hits[:4]))
    _sdn_name = "consoleEl"
    _sdn_ctrl = _sdn_stmts(_sdn_funcs.get("clearConsole", {}).get("body", {}).get("body", [])[1:],
                           frozenset())
    # ...and for wsStatus: the disconnect handler's own derefs, read past its guard.
    _sdn_name = "wsStatus"
    _sdn_ctrl_ws = _sdn_stmts((_sdn_handlers.get("socket.on('disconnect')") or [])[1:], frozenset())
    _sdn_name = "consoleEl"
    check(len(_sdn_entries) >= 3 and bool(_sdn_ctrl) and bool(_sdn_ctrl_ws),
          "server page: the null-console walker sees the socket handlers and finds a real deref "
          "past a guard (positive control)",
          "entries=%d, derefs in clearConsole's body after its guard=%r, in the disconnect "
          "handler's after its guard=%r" % (len(_sdn_entries), _sdn_ctrl, _sdn_ctrl_ws))
    check(not _sdn_bad,
          "server page: nothing that runs at load or on a socket event assumes the console exists",
          "; ".join(_sdn_bad) + " — with the Console panel hidden, #console-output is absent and "
          "this throws; at top level it ends the script")

    # ...and "Load older" does not read a refusal as an empty log.
    _sdn_lmc = _sdn_funcs.get("loadMoreConsole")
    _sdn_okret, _sdn_wipe = [], []

    def _sdn_scan_lmc(n):
        if isinstance(n, dict):
            if n.get("type") == "IfStatement" and '"name": "ok"' in json.dumps(n.get("test")):
                c = n.get("consequent") or {}
                body = c.get("body") if c.get("type") == "BlockStatement" else [c]
                if any((b or {}).get("type") == "ReturnStatement" for b in body):
                    _sdn_okret.append(((n.get("loc") or {}).get("start") or {}).get("line"))
            if (n.get("type") == "AssignmentExpression"
                    and ((n.get("left") or {}).get("property") or {}).get("name") == "innerHTML"
                    and ((n.get("left") or {}).get("object") or {}).get("name") == "consoleEl"):
                _sdn_wipe.append(((n.get("loc") or {}).get("start") or {}).get("line"))
            for v in n.values():
                _sdn_scan_lmc(v)
        elif isinstance(n, list):
            for v in n:
                _sdn_scan_lmc(v)
    if _sdn_lmc:
        _sdn_scan_lmc(_sdn_lmc)
    check(bool(_sdn_wipe) and bool(_sdn_okret) and min(_sdn_okret) < min(_sdn_wipe),
          "server page: 'Load older' stops on a refused answer before it clears the console",
          "response-status bail at %r, console wipe at %r — a 403 wipes the screen and reports "
          "'Loaded 0 lines'" % (_sdn_okret, _sdn_wipe))

    # ── Enter does not re-send a command or an announcement that is still in flight ─────────
    # Both are bound on keydown. runCustomCommand never looked at btn.disabled, so a second Enter
    # ran the command twice and saved the spinner as the button's label; announceSay had no guard
    # at all and cleared its box only on the answer, so each Enter (and key auto-repeat) broadcast
    # the message to every player again. From the AST: each function's FIRST statement bails when
    # a request is already running, and announceSay raises its flag before the fetch and drops it
    # in a finally.
    def _first_bail_on(fn, needle):
        body = (((fn or {}).get("body") or {}).get("body") or [])
        st = body[0] if body else {}
        c = st.get("consequent") or {}
        rets = c.get("body") if c.get("type") == "BlockStatement" else [c]
        return (st.get("type") == "IfStatement" and needle in json.dumps(st.get("test"))
                and any((r or {}).get("type") == "ReturnStatement" for r in rets))
    _en_run = _sdn_funcs.get("runCustomCommand")
    _en_say = _sdn_funcs.get("announceSay")
    check(_first_bail_on(_en_run, '"name": "disabled"'),
          "server page: a custom command already running is not sent again by another Enter",
          "runCustomCommand does not start by returning while its button is disabled")
    _en_say_src = json.dumps(_en_say or {})
    check(_first_bail_on(_en_say, '"name": "_saying"') and '"finally"' in _en_say_src,
          "server page: an announcement in flight is not broadcast again by another Enter",
          "announceSay does not bail on an in-flight flag, or never clears it in a finally")

    # ── player names are the players', not the catalog's ─────────────────────────────────────
    # The walker swaps a text node that EXACTLY matches a key, so a player named "Admin" showed as
    # "Administrador" in the list and in the ban confirmation, while the ban targeted "Admin".
    _pn_row = re.search(r"'(<tr><td[^']*)'\s*\+\s*escapeHtml\(p\.name\)", _sd_js)
    _pn_ban = re.search(r"tfHtml\('Ban \{player\} from \{server\}\?', \{player: \{html: '(<strong[^']*)'\s*\+\s*_esc\(name\)",
                        _sd_js)
    check(_pn_row is not None and _pn_ban is not None,
          "server page: the player-name cell and the ban confirmation were found",
          "row=%s ban=%s — the check below would examine nothing" % (bool(_pn_row), bool(_pn_ban)))
    check(bool(_pn_row and "data-no-i18n" in _pn_row.group(1)
               and _pn_ban and "data-no-i18n" in _pn_ban.group(1)),
          "server page: a player's name is exempt from translation in the list and the ban dialog",
          "row cell %r, ban dialog %r" % (_pn_row and _pn_row.group(1), _pn_ban and _pn_ban.group(1)))

# ── The console's poll delta is stamped, and an all-history console says why it is not ────────
# refreshConsole has two branches: the PRIMING pass (history — a window of a log file written
# before the panel looked, correctly unstamped) and the delta (new output the panel just watched
# arrive, which must be stamped exactly like a socket push). The first cut passed no timestamp on
# either, so an install whose websocket cannot connect got no times at all, and a quiet server's
# console showed an empty column that read as a broken feature.
_rc_body = _js_function_body(_sd_js, "refreshConsole") or ""
check(len(_rc_body) > 200, "console times: refreshConsole() was found",
      "extractor got %d chars — the checks below prove nothing" % len(_rc_body))
# (Later arguments — the log the rows came from, _r37e — do not change the clock it is given.)
check(re.search(r"_appendConsoleRows\(_newConsoleRows\([^)]*\)\s*,\s*data\.now\s*[,)]", _rc_body),
      "console times: the poll DELTA is stamped with the panel's clock",
      "the delta is appended with no fallback timestamp — a socket-less install would never show one")
# The priming pass gets NO fallback clock. A row that carries LinuxGSM's OWN stamp still keeps it
# (that is a real time for a line written before the panel looked); what must never happen is the
# panel dating an unstamped history line to the moment the page opened.
check(re.search(r"_appendConsoleRows\(rows(\s*,\s*undefined\s*,[^;]*)?\)\s*;", _rc_body),
      "console times: ...and the priming window gets no fallback clock, because it is history",
      "the priming pass is being given data.now, which dates a week of history to right now")
# The notice that explains an empty column. Without it, "correct" and "broken" look identical.
check('id="console-ts-notice"' in _sd_src,
      "console times: an all-history console carries the notice explaining the empty column",
      "no #console-ts-notice in server_detail.html")
check("updateTsNotice" in (_js_function_body(_sd_js, "applyTsVisible") or ""),
      "console times: ...and the notice is re-evaluated when the column is toggled",
      "applyTsVisible does not call updateTsNotice")

# ── A card that every host has must be findable for every host ────────────────────────────────
# remote_manage.html serves BOTH /server-management (the panel host) and /remote/<id>/manage, and
# only some of its cards are gated on remote.is_local — the panel's own backups/updates/
# diagnostics, and the security events log. Everything else renders for every host.
#
# SECTIONS pins a section to ONE page; HOST_SECTIONS is expanded over every host the sidebar
# lists. So a card that is not is_local-gated but appears only in SECTIONS at /server-management
# is findable for the panel host and invisible for every remote one — which is how Banned IPs and
# Top offenders shipped: both render on every host page, and the palette offered them for exactly
# one. This asks the template which cards are panel-only rather than trusting a list.
_IS_LOCAL_GUARD = re.compile(r"[\w.]+\.is_local")


def _r21d_split_top(cond, word):
    """`cond` split on ` word ` outside parentheses."""
    parts, depth, start, i = [], 0, 0, 0
    sep = " %s " % word
    while i < len(cond):
        if cond[i] == "(":
            depth += 1
        elif cond[i] == ")":
            depth -= 1
        elif depth == 0 and cond.startswith(sep, i):
            parts.append(cond[start:i])
            start = i = i + len(sep)
            continue
        i += 1
    return [p.strip() for p in parts + [cond[start:]]]


def _r21d_unparen(cond):
    """`cond` without parentheses that enclose all of it."""
    cond = cond.strip()
    while cond.startswith("(") and cond.endswith(")"):
        depth = 0
        for i, ch in enumerate(cond):
            depth += {"(": 1, ")": -1}.get(ch, 0)
            if depth == 0 and i < len(cond) - 1:
                return cond     # the first one closes early: `(a) or (b)`
        cond = cond[1:-1].strip()
    return cond


def _r21d_requires_local(cond, negated=False):
    """Can the Jinja condition `cond` (or, `negated`, its negation) hold only on the panel host?

    Mentioning is_local is not requiring it (review 1015a): `not remote.is_local or
    current_user.is_superadmin` renders on every remote, and an {% else %} of an is_local test
    renders on remotes, yet both read as panel-only and the gate never looked at Banned IPs or
    Top offenders, the two cards it was written for.
    """
    cond = _r21d_unparen(cond)
    ors, ands = _r21d_split_top(cond, "or"), _r21d_split_top(cond, "and")
    if len(ors) > 1:      # not (a or b) is (not a and not b)
        return (any if negated else all)(_r21d_requires_local(d, negated) for d in ors)
    if len(ands) > 1:     # not (a and b) is (not a or not b)
        return (all if negated else any)(_r21d_requires_local(c, negated) for c in ands)
    if cond.startswith("not "):
        return _r21d_requires_local(cond[4:], not negated)
    return not negated and bool(_IS_LOCAL_GUARD.fullmatch(cond))


def _is_panel_host_only(html, anchor_id):
    """Is this id inside a Jinja block that renders only when the host is the panel's own?

    Walks Jinja if/endif, tracking the conditions currently open — the same nesting question as
    the data-mtab walker above, over template tags instead of divs. An {% else %} arm holds the
    negation of the arm before it."""
    pos = html.find('id="%s"' % anchor_id)
    if pos < 0:
        return None
    stack = []
    for m in re.finditer(r"\{%-?\s*(if|elif|else|endif)\b([^%]*)%\}", html):
        if m.start() > pos:
            break
        kind, cond = m.group(1), m.group(2).strip()
        if kind == "if":
            stack.append((cond, False))
        elif kind == "endif":
            if stack:
                stack.pop()
        elif stack:
            stack[-1] = (cond, False) if kind == "elif" else (stack[-1][0], True)
    return any(_r21d_requires_local(c, neg) for c, neg in stack)


# Vacuity guard: two ids whose gating is known independently — the panel's self-update card is
# panel-only, the firewall card is on every host. If the Jinja walk desyncs these go first.
# Banned IPs sits under `not remote.is_local or current_user.is_superadmin`, which renders on every
# remote: a walker that counts any mention of is_local reads it as panel-only (review 1015a).
_r21d_walk_ctl = [_is_panel_host_only(_h, "x") for _h in (
    '{% if remote.is_local %}{% else %}<p id="x">{% endif %}',
    '{% if not remote.is_local %}{% else %}<p id="x">{% endif %}',
    '{% if not remote.is_local or u.is_superadmin %}<p id="x">{% endif %}',
    '{% if remote.is_local and u.is_superadmin %}<p id="x">{% endif %}',
    '{% if a and (b or not (remote.is_local or c)) %}<p id="x">{% endif %}',
    '{% if (remote.is_local) %}<p id="x">{% endif %}')]
check(_is_panel_host_only(_rm_html, "updates") is True
      and _is_panel_host_only(_rm_html, "sec-firewall") is False
      and _is_panel_host_only(_rm_html, "sec-bans") is False
      and _r21d_walk_ctl == [False, True, False, True, False, True],
      "palette: the is_local walker agrees with three independently known cards, and reads an else "
      "arm, an `or` and a `not` (control)",
      "updates=%r sec-firewall=%r sec-bans=%r ctl=%r" % (
          _is_panel_host_only(_rm_html, "updates"), _is_panel_host_only(_rm_html, "sec-firewall"),
          _is_panel_host_only(_rm_html, "sec-bans"), _r21d_walk_ctl))
_pinned = [h for pg, h in _sections if pg == "/server-management"]
check(len(_pinned) >= 3, "palette: there are /server-management sections to check",
      "%d found — the gate below proves nothing if this is 0" % len(_pinned))
_host_only_missing = [h for h in _pinned
                      if _is_panel_host_only(_rm_html, h) is False and h not in _host_hashes]
check(not _host_only_missing,
      "palette: a card every host renders is offered for every host, not just the panel one",
      "renders on remote hosts too but is only in SECTIONS: %s — add to HOST_SECTIONS"
      % sorted(set(_host_only_missing)))

# ...and the way a host link is RECOGNISED has to match the real route. Not theoretical: it
# shipped matching '/remote/<id>' with no '/manage', found no host at all, and every per-host
# section vanished from the results with every other check green. Nothing in the palette fails
# when its matcher matches nothing — it just quietly finds less.
#
# Reads the prefix and suffix out of palette.js and rebuilds a URL from them, then compares
# against a concrete instance of the real remote_manage rule. Parsing the two literals rather
# than a regex keeps the gate honest now that the matcher is string comparison.
_prefix_m = re.search(r"var hostPrefix = \(window\.MOUNT \|\| ''\) \+ '([^']+)';", _pal_src)
# [^']* not [^']+ : an EMPTY suffix is exactly the regression this gate exists for, and a
# pattern that refuses to parse it fails on the wrong check with a less useful message.
_suffix_m = re.search(r"var HOST_SUFFIX = '([^']*)';", _pal_src)
check(bool(_prefix_m) and bool(_suffix_m),
      "palette: the host-link prefix and suffix were found in palette.js",
      "prefix=%s suffix=%s — the check below proves nothing without both"
      % (bool(_prefix_m), bool(_suffix_m)))
if _prefix_m and _suffix_m:
    # The baseline's keys are "METHODS /path" (tests/url_map_test.py); the rule is the path.
    _rule = next((r.split(" ", 1)[-1] for r, v in json.loads(
        (ROOT / "tests" / "url_map_baseline.json").read_text(encoding="utf-8")).items()
        if v.get("endpoint") == "remote_manage"), None)
    check(_rule is not None, "palette: the remote_manage route is in the url-map baseline",
          "no remote_manage rule found")
    _built = _prefix_m.group(1) + "7" + _suffix_m.group(1)
    _concrete = re.sub(r"<[^>]+>", "7", _rule or "")
    check(_built == _concrete,
          "palette: the host-link prefix+suffix rebuild the real remote_manage URL",
          "palette builds %r, the route is %r — per-host sections would silently find nothing"
          % (_built, _concrete))

# ── a page's data-action handlers must be defined in a script THAT PAGE LOADS ─────────────────
# The existing dispatcher check asks whether a handler exists ANYWHERE in panel/static/js. That is not
# the question a click asks. install_server.html was split out of manage_servers.html carrying
# updatePort, suggestFreePort and refreshGameList — and none of the JS: the page loaded no script
# at all, so picking a game did not set its port, the free-port hint never appeared, and the Retry
# button for a failed game list did nothing. Every handler existed; none was reachable. Nothing
# failed, on any page, in any suite.
#
# base.html's own scripts count for every page that extends it (panel.js, the dispatcher itself).
_BASE_JS = set(re.findall(r"asset_url\('js/([\w.-]+)'\)",
                          (TEMPLATES / "base.html").read_text(encoding="utf-8")))
_defs = {}                       # function name -> set of js files putting it on window (0j)
for _js in sorted(STATIC_JS.glob("*.js")):
    _src = _js.read_text(encoding="utf-8")
    if esprima:
        _fns = _r41t_win_by_js[_js.name]
    else:
        _fns = re.findall(r"^\s*(?:window\.)?function\s+([A-Za-z_$][\w$]*)", _src, re.M) + \
            re.findall(r"^\s*window\.([A-Za-z_$][\w$]*)\s*=\s*function", _src, re.M)
    for _fn in _fns:
        _defs.setdefault(_fn, set()).add(_js.name)

# A PARTIAL loads no scripts — its includer does. So a partial's handlers are checked against
# each page that includes it, and the partial itself is not checked standalone. Without this the
# gate reports _server_actions.html's own buttons as unreachable on every run, which would teach
# whoever sees it to ignore the check.
_includes = {}
for _tpl in sorted(TEMPLATES.glob("*.html")):
    for _inc in re.findall(r'\{%-?\s*include\s+[\'"]([\w./-]+)[\'"]', _tpl.read_text(encoding="utf-8")):
        _includes.setdefault(_tpl.name, set()).add(_inc)
_included_by = {}
for _page, _incs in _includes.items():
    for _i in _incs:
        _included_by.setdefault(_i, set()).add(_page)

_unreachable = []
_INCLUDE_FLAGS = {"show_clear_console"}     # set only by an includer's {% with %}
for _tpl in sorted(TEMPLATES.glob("*.html")):
    _src = _tpl.read_text(encoding="utf-8")
    if _tpl.name in _included_by:
        continue                 # checked through its includers below
    _loaded = set(re.findall(r"asset_url\('js/([\w.-]+)'\)", _src)) | _BASE_JS
    _actions = set(re.findall(r'data-action="([A-Za-z_$][\w$]*)"', _src))
    # {% with show_clear_console = True %}{% include ... %} — a partial's button can be behind a
    # flag the includer sets. server_files.html includes _server_actions.html but never sets
    # show_clear_console, so its Clear Console button does not render there and its handler is
    # not needed. Demanding the script anyway would report a button that does not exist.
    # Only a flag that exists to be set by an includer (_INCLUDE_FLAGS) skips a button the page
    # does not set it for: any other bare guard (`maintenance`, a route's render argument; `fw_games`,
    # the page's own {% set %}) renders on the page, and was skipped too, so a handler behind one
    # was checked on no page at all.
    _set_here = set(re.findall(r"\{%-?\s*(?:with|set)\s+([A-Za-z_]\w*)\s*=", _src))
    for _inc in _includes.get(_tpl.name, ()):
        _ip = TEMPLATES / _inc
        if not _ip.exists():
            continue
        _isrc = _ip.read_text(encoding="utf-8")
        _loaded |= set(re.findall(r"asset_url\('js/([\w.-]+)'\)", _isrc))
        # A STACK, not a count: {% if %} tags carrying an expression ("{% if a == 'b' %}") do not
        # match a bare-variable pattern, so counting matches against endifs desynchronises and the
        # wrong guard gets attributed. Walk every if/endif in order instead and read the innermost
        # still-open one.
        _toks = [(m.start(), m.group(0), m.group(1))
                 for m in re.finditer(r"\{%-?\s*(?:(?:el)?if\s+([^%]*?)|endif)\s*-?%\}", _isrc)]
        for _m in re.finditer(r'data-action="([A-Za-z_$][\w$]*)"', _isrc):
            _stack = []
            for _pos, _raw, _expr in _toks:
                if _pos >= _m.start():
                    break
                if "endif" in _raw:
                    if _stack:
                        _stack.pop()
                elif _raw.lstrip("{%- ").startswith("elif"):
                    if _stack:
                        _stack[-1] = (_expr or "").strip()
                else:
                    _stack.append((_expr or "").strip())
            _guard = _stack[-1] if _stack else None
            # Only a BARE variable is treated as a page-supplied flag; an expression is about the
            # loop or the data, not about which page included the partial.
            if _guard in _INCLUDE_FLAGS and _guard not in _set_here:
                continue        # cannot render on this page
            _actions.add(_m.group(1))
    for _act in sorted(_actions):
        _where = _defs.get(_act)
        if not _where:
            continue             # "does it exist at all" is the dispatcher check's job, above
        if not (_where & _loaded):
            _unreachable.append("%s: %s (defined in %s, not loaded)"
                                % (_tpl.name, _act, ",".join(sorted(_where))))
check(len(_included_by) >= 1, "js: the include map found at least one partial",
      "no {% include %} resolved — partials would be checked as if they were pages")
check(len(_defs) >= 50, "js: the handler-definition scan found the functions",
      "only %d found — the check below proves nothing" % len(_defs))
check(not _unreachable,
      "js: every page's data-action handlers live in a script that page loads",
      "; ".join(_unreachable[:5]))
check(all(re.search(r"\{%-?\s*if\s+" + _f + r"\s*-?%\}", "".join((TEMPLATES / _i).read_text(encoding="utf-8")
                                                                  for _i in _included_by))
          for _f in _INCLUDE_FLAGS),
      "js: (control) each include flag the handler check may skip still guards a partial's button",
      repr(sorted(_INCLUDE_FLAGS)))

# ── report ──
# c is True (pass), False (fail) or None (skipped — the check did not run; see skip()).

# ── every restore-a-hidden-panel path must DECLARE the key it is restoring ────────────────────
# collectPanels/collectLayout build the save payload FROM THE DOM, and the endpoint's merge rule is
# to keep every stored key the page did not declare (so one page cannot erase another page's
# layout). showPanel removed the restore chip first, so the key was in neither `panels` nor
# `hidden` and therefore not in `declared` — the server kept it hidden and the reload rendered it
# hidden. Verified by feeding the real payload through the real merge: the key comes back in
# `hidden` every time. Both pages have this shape; both are checked.
for _sf, _fn in (("dashboard.js", "showPanel"), ("server_detail.js", "showDetailPanel")):
    _src = (ROOT / "panel" / "static" / "js" / _sf).read_text(encoding="utf-8")
    _body = _src[_src.index("window.%s = function" % _fn):]
    _body = _body[:_body.index("\n};")]
    check("setAttribute('data-panel'" in _body and "btn.remove()" in _body,
          "js: %s declares the key it restores before saving" % _fn,
          "the server's merge rule would put it straight back in hidden")

# ── a poll whose only exit is success runs until the page is closed ───────────────────────────
# Each of these polls an endpoint that costs an SSH round trip, and each had exactly one
# clearInterval, reachable only when the remote reported running:true. The ordinary path — open
# the login link in another tab and come back later, or close the modal — left it running, and
# every press of the button started another. Measured in a browser: three clicks and 13s gave four
# live intervals and nine requests.
for _sf, _needle in (("manage_remotes.js", "_tsUpPolls"), ("tailscale.js", "_tsUpPoll"),
                     ("setup_tailscale.js", "_tsPoll")):
    _src = (ROOT / "panel" / "static" / "js" / _sf).read_text(encoding="utf-8")
    check(_needle in _src and "Date.now()" in _src,
          "js: %s's tailscale-up poll is deduped and has a deadline" % _sf,
          "no single-poll registry or no deadline")
# ...and manage_remotes.js's deadline is read where it acts, as the other two files' are below: the
# whole-file `Date.now()` above would pass on any unrelated use of it (review 1017c lead).
_mr = (ROOT / "panel" / "static" / "js" / "manage_remotes.js").read_text(encoding="utf-8")
_mr_dl = _js_code_only(_js_block_after(_mr, "if (Date.now() > _tsDeadline)") or "")
check("var _tsDeadline = Date.now() +" in _mr and "clearInterval(t)" in _mr_dl
      and "delete _tsUpPolls[remoteId]" in _mr_dl,
      "js: manage_remotes.js's tailscale-up poll stops itself and leaves the registry at its deadline",
      " ".join(_mr_dl.split())[:200])

# ...and reaching that deadline has to leave the operator a way ON. tailscale.js told them to "press
# the button again" — a button this flow had disabled and never re-enabled — and setup_tailscale.js
# changed nothing at all, leaving "Waiting for you to authorize…" up with nothing watching. Both now
# put a "Check again" control in the waiting line, wired to a function that re-reads the host.
for _sf, _anchor, _fn in (("tailscale.js", "if (Date.now() > _deadline)", "tsCheckAgain"),
                          ("setup_tailscale.js", "if (Date.now() > _tsEnd)", "tsRefresh")):
    _src = (ROOT / "panel" / "static" / "js" / _sf).read_text(encoding="utf-8")
    _dl = _js_code_only(_js_block_after(_src, _anchor) or "")
    check("ts-wait" in _dl and "_da('%s')" % _fn in _dl and "Check again" in _dl
          and "press the button again" not in _dl,
          "js: %s's poll deadline offers a working 'Check again', not a dead end" % _sf,
          " ".join(_dl.split())[:200])
    check(re.search(r"(?m)^function\s+%s\s*\(" % _fn, _src) is not None,
          "js: ...and %s is a global function the dispatcher can call" % _fn, _sf)
# manage_remotes.js's deadline said "press the button again": that button runs `tailscale up` again,
# which on a machine approved meanwhile answers "Already connected" and stops, so the UFW finalize and
# the switch-to-Tailscale offer never came (review 1017c). Its Check again waits on the host again,
# through the same function the button's flow waits in.
_mr_dl2 = _js_code_only(_js_block_after(_mr, "if (Date.now() > _tsDeadline)") or "")
_mr_up = _js_code_only(_js_function_body(_mr, "_tailscaleUpNow") or "")   # tailscaleUp asks step-up first
check("ts-wait-" in _mr_dl2 and "_da('_tsUpWait', [remoteId])" in _mr_dl2 and "Check again" in _mr_dl2
      and "press the button" not in _mr_dl2 and re.search(r"(?m)^function\s+_tsUpWait\s*\(", _mr) is not None
      and "_tsUpWait(remoteId);" in _mr_up,
      "js: manage_remotes.js's tailscale-up deadline offers a 'Check again' that waits on the host again "
      "(it said 'press the button again', whose rerun of `tailscale up` skips the finalize)",
      " ".join(_mr_dl2.split())[:200])
_tsc = (ROOT / "panel" / "static" / "js" / "tailscale.js").read_text(encoding="utf-8")
check("refreshSection('#ts-page'" in (_js_function_body(_tsc, "tsCheckAgain") or ""),
      "js: tailscale.js's Check again re-renders the page from the host",
      _js_function_body(_tsc, "tsCheckAgain") or "no tsCheckAgain")

# The setup wizard's tsRender had branches for "running with a tailnet name" and "installed, not
# running"; RUNNING WITHOUT A NAME (a `status --json` that timed out) fell through to "Tailscale
# isn't installed on this host yet" and an Install button, right after the operator approved the
# machine — and the wizard's own poll stops on `running` alone, handing it exactly that state.
_str = _js_code_only(_js_function_body(
    (ROOT / "panel" / "static" / "js" / "setup_tailscale.js").read_text(encoding="utf-8"), "tsRender") or "")
_str_named, _str_running = _str.find("if(s.running && s.dns_name)"), _str.find("if(s.running){")
_str_absent = _str.find("isn\\'t installed on this host yet")
check(-1 not in (_str_named, _str_running, _str_absent)
      and _str_named < _str_running < _str_absent
      and "Check again" in _str[_str_running:_str_absent],
      "js: setup wizard: a running Tailscale with no name read is not called 'not installed'",
      "named=%d running=%d not-installed=%d" % (_str_named, _str_running, _str_absent))

# ── "UFW now allows tailscale0" only when the finalize says it did ────────────────────────────
# The route answers ufw_allowed=false when UFW was inactive, absent, unreadable or refused the
# rule (and a refused/unreachable finalize has no such key), yet the sentence printed on all of them.
# The wait is _tsUpWait since review 1017c's "Check again", called by tailscaleUp; once the machine is
# running it hands over to _tsFinalize (the password asked in place first), which sends the finalize
# from _tsFinalizeNow.
_mr_src = (ROOT / "panel" / "static" / "js" / "manage_remotes.js").read_text(encoding="utf-8")
_mr_wait = _js_code_only(_js_function_body(_mr_src, "_tsUpWait") or "")
_mr_ts = _js_code_only(_js_function_body(_mr_src, "_tsFinalizeNow") or "")
_ufw_ok_i = _mr_ts.find("f.ufw_allowed === true")
_ufw_line_i = _mr_ts.find("'UFW now allows the tailscale0 interface.'")
check(len(_mr_ts) > 300 and "tailscale-finalize" in _mr_ts and "_tsFinalize(remoteId" in _mr_wait,
      "js: the tailscale-up flow was found in manage_remotes.js", "extractor found %d chars" % len(_mr_ts))
check(-1 < _ufw_ok_i < _ufw_line_i and _mr_ts.count("allows the tailscale0") == 1
      and "+ escapeHtml(ufwText) +" in _mr_ts,
      "js: 'UFW now allows tailscale0' is printed only when the finalize reports ufw_allowed",
      "positions ok=%d line=%d — the sentence is not gated on f.ufw_allowed" % (_ufw_ok_i, _ufw_line_i))

# ── an unanswered Tailscale probe is not "not installed" ─────────────────────────────────────
_rts_js = _js_code_only(_js_function_body(
    (ROOT / "panel" / "static" / "js" / "manage_remotes.js").read_text(encoding="utf-8"), "renderTailscaleStatus") or "")
_rts_unr = _rts_js.find("if (status.unreachable) {")
_rts_first = min([i for i in (_rts_js.find("if (installed && running)"), _rts_js.find("not installed"))
                  if i >= 0] or [-1])
_rts_blk = _js_block_after(_rts_js, "if (status.unreachable) {") or ""
check(len(_rts_js) > 300 and -1 < _rts_unr < _rts_first
      and "data-install-ts" not in _rts_blk and "renderAuthKeyForm" not in _rts_blk,
      "js: the Tailscale modal reports an unanswered probe as unknown, with no Install offer",
      "positions unreachable=%d installed-branches=%d — an unread host reads as 'not installed'"
      % (_rts_unr, _rts_first))

# ── the bootstrap poll's teardown sat below the line that returned ────────────────────────────
_mr = (ROOT / "panel" / "static" / "js" / "manage_remotes.js").read_text(encoding="utf-8")
_pb = _js_code_only(_js_function_body(_mr, "pollBootstrap"))
check(len(_pb) > 400 and "bootstrap-status" in _pb,
      "js: pollBootstrap was found in manage_remotes.js",
      "extractor got %r — the checks below would prove nothing" % _pb[:60])
check(re.search(r"if \(!stepEl \|\|.*\) \{ stop\(\); return; \}", _pb) is not None,
      "js: the bootstrap poll stops when its modal is gone, instead of bailing forever",
      "showModal removes #ts-modal, and every clearInterval sits below the early return")

# ── ...when the modal belongs to ANOTHER host, and when its job is gone ───────────────────────
# Prepare on host B builds the same ids, so host A's poll found them and painted A's steps, log and
# "Server prepared & secured!" into "Prepare & Secure: B" — over B's refusal when B's start failed.
# And `s.status === 'none'` (panel restarted, job expired) returned ABOVE that teardown, so the
# poll ran for the life of the page with the button stuck at "Running…".
_sb = _js_function_body(_mr, "showBootstrap") or ""
check('id="bootstrap-step" class="text-info" data-remote="\' + escapeHtml(String(remoteId)) + \'"' in _sb,
      "js: the Prepare modal records which host it was opened for",
      "#bootstrap-step carries no data-remote, so a poll cannot tell its modal from another's")
_pb_own = _pb.find("stepEl.getAttribute('data-remote') !== String(remoteId)")
_pb_none = _pb.find("if (s.status === 'none') {")
_pb_none_blk = _js_block_after(_pb, "if (s.status === 'none') {") or ""
check(-1 < _pb_own < _pb_none and "stop();" in _pb_none_blk and "return;" in _pb_none_blk
      and "btn.disabled = false" in _pb_none_blk,
      "js: the bootstrap poll paints only its own host's modal, and stops when the job is gone",
      "positions own=%d none=%d; none-branch %r" % (_pb_own, _pb_none, _pb_none_blk[:80]))
# Positive control: the terminal branches still stop the poll, and stop() only ever clears ITS
# interval — a late fetch from the previous poll must not stop the one that replaced it.
check(re.search(r"function stop\(\) \{ clearInterval\(handle\); if \(_bootstrapPoll === handle\) "
                r"_bootstrapPoll = null; \}", _pb) is not None
      and "clearInterval(_bootstrapPoll)" not in _pb.split("function tick()")[1]
      and _pb.count("stop();") >= 4,
      "js: ...and a stale poll's stop() never clears the poll that replaced it",
      "tick() clears _bootstrapPoll directly, or a terminal branch lost its stop()")

# ── the SSH card's live state is refilled after the section is swapped ────────────────────────
# refreshSection only re-runs a callback when one is NAMED, and loadSshStatus is the only thing
# that fills that card — it ran once, at load. So after any Tailscale-SSH action the swap brought
# back the server render and the card read "Currently: …", a literal ellipsis.
_rh = (ROOT / "panel" / "static" / "js" / "remote_manage_host.js").read_text(encoding="utf-8")
check(_rh.count("refreshSection('#conn-ssh-card', 'loadSshStatus')") == 4
      and "refreshSection('#conn-ssh-card')" not in _rh,
      "js: every #conn-ssh-card refresh re-runs loadSshStatus",
      "%d of the call sites name the callback" % _rh.count("'loadSshStatus'"))

# ── ...and it must not call an INACTIVE firewall "tailnet only" ──────────────────────────────
# remote_public_ssh_status reads `mode` off UFW's rule list, so with UFW inactive (a fresh cloud
# VPS, or any `ufw disable`) there are no rows and mode is "off" — which the card printed as
# "disabled — tailnet only", marked "Disable (tailnet-only)" as the state in force and greyed it
# out, and disabled "Close public panel port" as "already closed", about a host with sshd and the
# panel on 0.0.0.0 and nothing in front of them. The mode means something only when active.
_sml = _js_code_only(_js_function_body(_rh, "sshModeLabel"))
_sml_i = [_sml.find(k) for k in ("d.installed === false", "d.active !== true", "SSH_LABELS[d.mode]")]
check(-1 not in _sml_i and _sml_i == sorted(_sml_i)
      and "'not filtered — UFW is inactive'" in _sml and "'not filtered — UFW is not installed'" in _sml,
      "js: the SSH card says 'not filtered' for an inactive or absent UFW before reading its mode",
      "positions %r — an inactive firewall is labelled from its (empty) rule list" % (_sml_i,))
_lss = _js_code_only(_js_function_body(_rh, "loadSshStatus"))
check("el.textContent = sshModeLabel(d)" in _lss
      and "var enforced = !d.error && d.active === true" in _lss and "isCur = enforced &&" in _lss,
      "js: ...and marks no public-SSH mode as current unless UFW is active",
      "loadSshStatus labels or marks a mode without asking whether the firewall enforces it")
_lss_i = [_lss.find(k) for k in ("d.unreachable", "d.active !== true", "d.panel_port_open === false")]
check(-1 not in _lss_i and _lss_i == sorted(_lss_i),
      "js: ...and never calls the panel port 'already closed' while UFW is off",
      "positions %r — panel_port_open === false is read before the firewall's state" % (_lss_i,))

# ── a panel restart is not a successful update ────────────────────────────────────────────────
# install.sh restarts the service on ROLLBACK too, so the restored old process flips boot_id like
# the new one — and a rolled-back update was announced "Update complete — reloading…", after which
# the card offered the same update again. Success is the code having moved (a new commit for an
# update, the target branch for a switch); a rollback line in the log says otherwise outright.
_pro = _js_code_only(_js_function_body(_rh, "panelRestartOutcome"))
_wpr = _js_code_only(_js_function_body(_rh, "watchPanelRestart"))
check(len(_pro) > 150 and len(_wpr) > 400 and "boot_id" in _wpr,
      "js: panelRestartOutcome and watchPanelRestart were found in remote_manage_host.js",
      "extractor got %r / %r — the checks below would prove nothing" % (_pro[:40], _wpr[:40]))
check("after.current_sha !== before.current_sha ? 'moved' : 'unchanged'" in _pro
      and "after.branch === targetBranch ? 'moved' : 'unchanged'" in _pro
      and "/rolled back|rolling back|update aborted" in _pro,
      "js: a panel restart counts as applied only when the commit (or branch) moved and no rollback ran",
      "panelRestartOutcome no longer compares the version before and after")
_wpr_moved = _js_block_after(_wpr, "if(outcome==='moved'){") or ""
check("panelRestartOutcome(before, s, targetBranch" in _wpr
      and "_r14c_tr(doneLabel" in _wpr_moved and _wpr.count("doneLabel") == 1,
      "js: ...and 'Update complete' / 'Switched to' is printed only on that outcome",
      "the done label is printed outside the outcome==='moved' branch, i.e. on any restart")
# Positive control: both flows hand the watcher what it compares against.
check("watchPanelRestart(beforeBoot, msg, 'Update complete', before, '')" in _rh
      and "watchPanelRestart(beforeBoot, msg, tf('Switched to {branch}', {branch: branch}), before, branch)" in _rh,
      "js: the update and branch-switch flows pass their pre-restart status to the watcher",
      "a caller does not pass `before` (and the target branch), so every outcome reads 'unknown'")

# ── ...and an update that ENDS without restarting the panel is reported, not left spinning ──────
# boot_id flips only on a restart, and an update that stops before [1/6] (the source unreachable, a
# pinned commit it cannot verify) or holds never restarts: the [ERROR] was in the log, and after
# three minutes the card said "Still working — reload the page to check." The update-log route now
# says how the run ended (outcome, reason — unit-tested end to end from install.sh's own output)
# and which process answered (boot_id). The watcher finishes on it only while that is still the
# process that started the update: after a restart, the outcome logic above owns the verdict.
_pee = _js_code_only(_js_function_body(_rh, "panelUpdateEndedEarly"))
check(len(_pee) > 150
      and "if(!l || !l.finished || !beforeBoot || l.boot_id !== beforeBoot) return null;" in _pee
      and "l.outcome === 'failed'" in _pee and "detail: reason ||" in _pee
      and "l.outcome === 'held'" in _pee and "l.outcome === 'current'" in _pee,
      "js: an update is reported as ended only when its log says it finished AND the process that "
      "answered is the one that started it — failed and held say why",
      "panelUpdateEndedEarly is missing, or no longer requires both: %r" % _pee[:200])
_wpr_log = _window_r12d(_wpr, "fetch(MOUNT+'/api/panel/update-log')", "rmhReadRestartedStatus(")
_wpr_early = _js_block_after(_wpr_log, "if(early){") or ""
# The reason is up to two sentences of the installer's own text. Beside the buttons on a 375px phone
# the status line was squeezed into a column 90px wide and 313px tall (measured in a browser); the
# row now wraps and the line takes a basis, so it drops under the buttons instead — only while it
# says something, so an empty one adds no blank row (measured: row height = button height).
_rm_tpl = (ROOT / "panel" / "templates" / "remote_manage.html").read_text(encoding="utf-8")
_rm_css = (ROOT / "panel" / "static" / "css" / "panel.css").read_text(encoding="utf-8")
_pu_row = re.search(r'<div class="([^"]*)">\s*<button[^>]*data-action="checkPanelUpdate"', _rm_tpl)
check(_pu_row is not None and "flex-wrap" in _pu_row.group(1).split()
      and re.search(r"#pu-msg:not\(:empty\)\{\s*flex:1 1 14rem;\s*min-width:0;\s*\}", _rm_css) is not None,
      "update card: the status line wraps under the buttons on a narrow screen, and only when it has "
      "something to say",
      "row classes %r; panel.css rule present=%s" % (_pu_row and _pu_row.group(1),
                                                     "#pu-msg:not(:empty)" in _rm_css))
check("var early = done ? null : panelUpdateEndedEarly(l, beforeBoot);" in _wpr_log
      and "done=true; clearInterval(iv);" in _wpr_early and "part.textContent=t;" in _wpr_early
      and "ub.disabled=false" in _wpr_early and not _SINK.search(_wpr_early),
      "js: ...and the watcher stops on it, prints the reason as text (never markup), and gives the "
      "buttons back",
      "the update-log poll does not finish the watch on an early end: %r" % _wpr_early[:200])
# ...and what it RETURNS for each ending, not merely that the outcome is named: a branch that
# returns null leaves a held (or up-to-date) update spinning for three minutes into "Still
# working", the symptom panelUpdateEndedEarly exists to end. The hold's text is the installer's
# own reason (its `detail`); the up-to-date one is the card's own sentence. Matched on the return.
_pee_held = re.search(r"if\(l\.outcome === 'held'\)\s*return\s*\{([^{}]*)\}", _pee)
_pee_cur = re.search(r"if\(l\.outcome === 'current'\)\s*\{\s*return\s*\{([^{}]*)\}", _pee)
check(_pee_held is not None and re.search(r"\bdetail:\s*reason\b", _pee_held.group(1)) is not None
      and _pee_cur is not None
      and "text:'Already up to date — nothing was installed.'" in _pee_cur.group(1),
      "js: a hold is reported with the installer's reason, and an up-to-date run as current — "
      "neither returns null and leaves the card spinning",
      "held -> %r; current -> %r" % (_pee_held and _pee_held.group(0), _pee_cur and _pee_cur.group(0)))
check("if(sb) sb.disabled=false;" in _wpr_early,
      "js: ...and an early end gives the branch Switch button back, not only Update now",
      "the early-end block re-enables only pu-update-btn: %r" % _wpr_early[-220:])

# ── saving the auto-block threshold must not switch auto-block OFF ───────────────────────────
# saveThreshold posts the toggle's state as `enabled` ("preserve the on/off state"), but the toggle
# is rendered unchecked and repainted only when /top-ips answers — after several SSH reads. A Save
# pressed before that turned auto-block off for the host, and the toast said "auto-blocking IPs
# with N+ attempts" regardless — also for a non-superadmin, whose threshold the endpoint ignores.
_rmj = (ROOT / "panel" / "static" / "js" / "remote_manage.js").read_text(encoding="utf-8")
_st_fn = _js_code_only(_js_function_body(_rmj, "_saveThresholdNow"))   # saveThreshold asks step-up first
check(re.search(r"^var _autoblockKnown = false;", _rmj, re.M) is not None
      and "if(!_autoblockKnown){" in _st_fn and "return; }" in _st_fn.split("if(!_autoblockKnown){")[-1][:200]
      and _st_fn.find("if(!_autoblockKnown){") < _st_fn.find("fetch("),
      "js: the threshold Save refuses until the host's auto-block state has been read",
      "saveThreshold posts the toggle as `enabled` before anything has painted it")
_lst_fn = _js_code_only(_js_function_body(_rmj, "loadSecurityTopIps"))
check("if(tog && d && 'autoblock' in d){ tog.checked=!!d.autoblock; _autoblockKnown=true; }" in _lst_fn,
      "js: ...and it is 'read' only when a payload that carried `autoblock` painted the toggle",
      "_autoblockKnown is set somewhere other than the repaint that makes the toggle true")
_tst_fn = _js_code_only(_js_function_body(_rmj, "thresholdSaveToast"))
check("thresholdSaveToast(d, v)" in _st_fn and "!d.success" in _tst_fn
      and "Number(d.threshold)" in _tst_fn and "t !== asked" in _tst_fn and "!d.enabled" in _tst_fn,
      "js: ...and the toast says what the endpoint did — refused, ignored, saved with auto-block off",
      "the toast still says 'Threshold saved' whatever came back")

# ── the OS Updates card: only a positive `ok` is a reading ────────────────────────────────────
# An unreachable host answers {success:false, unreachable:true} with no `ok` key, and `d.ok===false`
# let that through to renderUpdates: a green "System is up to date." with Install disabled.
_cu_fn = _js_code_only(_js_function_body(_rmj, "checkUpdates"))
check("if(d.ok!==true){" in _cu_fn and "d.ok===false" not in _cu_fn
      and _cu_fn.find("if(d.ok!==true){") < _cu_fn.find("renderUpdates("),
      "js: a check-updates answer without ok:true is 'unknown', never 'up to date'",
      _cu_fn[:300])
# ── the OS-update watch: one failed status read is not the update finishing ──────────────────
# The route's exception answer was done:true, rc:null, log:"", and the popup wiped apt's output,
# said "Finished with errors (exit null)" and stopped polling while dpkg was still running.
_po_fn = _js_code_only(_js_function_body(_rmj, "_pollOsUpdate"))
_pu_fn = _js_code_only(_js_function_body(_rmj, "_osuPollUnread"))
check("d.error" in _pu_fn and "d.unread" in _pu_fn and "typeof d.rc !== 'number'" in _pu_fn,
      "js: an errored, unread or sentinel-less status poll is recognised as unread",
      _pu_fn[:200])
check(0 <= _po_fn.find("if(_osuPollUnread(d)){") < _po_fn.find("logEl.textContent=")
      and _po_fn.find("if(_osuPollUnread(d)){") < _po_fn.find("if(d.done){")
      and "_osuTimer=setTimeout(_pollOsUpdate" in _window_r12d(_po_fn, "if(_osuPollUnread(d)){",
                                                                "_osuMiss=0;"),
      "js: ...and such a poll keeps the log, is not taken as done, and polls again",
      _po_fn[:400])
check("d.running === false ? (_osuStale+1)" in _po_fn,
      "js: ...and only a definite 'apt is not running' counts towards giving up",
      "an unanswered probe (running null) is counted as apt having stopped")
# ── the raw log viewer: a failed read is not "(log is empty)" ─────────────────────────────────
_lsl_fn = _js_code_only(_js_function_body(_rmj, "loadSecurityLog"))
check(0 <= _lsl_fn.find("if(!d || d.error){") < _lsl_fn.find("'(log is empty)'"),
      "js: the raw security log says it could not be read before it can say 'empty'",
      _lsl_fn[:300])
# ── removing a whitelist entry: a refusal is not "removed" ───────────────────────────────────
_rwl_fn = _js_code_only(_js_function_body(_rmj, "_removeWhitelistNow"))   # removeWhitelist asks step-up first
check(0 <= _rwl_fn.find("if(!d || !d.success){") < _rwl_fn.find("renderWhitelist(")
      and "'whitelist' in d" in _rwl_fn,
      "js: a refused whitelist removal is reported, not painted as an empty whitelist",
      _rwl_fn[:300])
# ── #security opens only a tab the page renders ───────────────────────────────────────────────
check("nav.querySelector('[data-mtab-btn=\"' + h + '\"]')" in _js_code_only(_rmj),
      "js: a #tab hash opens only a tab whose button is on the page",
      "#security opens the panel host's hidden Security tab and fires its 403 reads")

# ── the update card's changelog links each commit ─────────────────────────────────────────────
# "d456826 fix: a failed install was a dead end" told you a subject and a sha you then had to go
# and look up by hand. The sha is now a link to the commit, at the repo THIS checkout tracks (a
# fork links to the fork), which is where the changelog stops being a teaser.
#
# The href is assembled, so what matters is what it is assembled FROM. Both halves are pinned
# here: the sha comes out of a hex-only regex, and the repo URL is matched against an
# https://host/owner/repo shape before it is used at all. Anything else falls back to the plain
# text line — a link nobody vetted is worse than no link.
# renderUpdate and the helpers after it that draw each state, up to checkPanelUpdate.
_upd = _rh[_rh.index("function renderUpdate("):_rh.index("function checkPanelUpdate(")]
check("'/commit/'" in _upd or "'/commit/' +" in _upd or "/commit/" in _upd,
      "js: the update changelog builds a commit URL")
check("[0-9a-f]{7,40}" in _upd,
      "js: ...from a sha it has proved is hex, not from arbitrary text")
check("^https:" in _upd and "d.repo_url" in _upd,
      "js: ...and a repo URL it has matched against a repo-shaped https URL")
check("li.textContent = c" in _upd or "li.textContent=c" in _upd,
      "js: ...falling back to the plain line when either check fails",
      "no plain-text fallback — an unvetted link would render instead")
check("a.rel = 'noopener noreferrer'" in _upd,
      "js: ...and the new tab cannot reach back through window.opener")

# Two states, nothing in between. The "behind but nothing installable" branch is gone: the card is
# glanced at, and it appeared for a few minutes after every push saying nothing anyone could act on.
check(_upd.count("else if(d.message)") == 0,
      "js: the update card has no third 'behind but not installable' state",
      "a message-only branch is back")
# ...and no reason line in either state: a rule broken each
# time a reason was added back ("N newer commits still being verified", "couldn't be verified",
# "Couldn't reach the update source", "docs, tests or tooling"). Read on the code, comments
# dropped: the only message the function may show is the not-a-git-checkout line, where there is no
# update mechanism at all.
_upd_code = _js_code_only(_upd)
_upd_msg_lines = [ln for ln in _upd_code.splitlines() if "d.message" in ln]
check(len(_upd_msg_lines) == 1 and "d.git===false" in _upd_msg_lines[0]
      and not any(_w in _upd_code for _w in ("unverified_reason", "update_running", "d.fetched",
                                             "docs_only", "cloud-slash", "being verified",
                                             "createElement('span')")),
      "js: ...and neither state carries a reason line",
      repr((_upd_msg_lines, [_w for _w in ("unverified_reason", "update_running", "d.fetched",
                                           "docs_only", "cloud-slash", "being verified",
                                           "createElement('span')") if _w in _upd_code])))
check("You\\'re up to date" in _upd and "Update available:" in _upd,
      "js: ...just the two it is asked for")

# ── a version is a date, and it is always named beside its commit ───────────────────────────────
# Every commit made on one day shares the date (panel_version in system_ops), so the card's header,
# its offer and the sidebar pill each carry the short commit too. A date takes no "v" in front.
_upd_cur = [ln for ln in _upd.splitlines() if "getElementById('pu-current')" in ln]
check(len(_upd_cur) == 1 and "d.current_version" in _upd_cur[0] and "d.current_sha" in _upd_cur[0]
      and "'v'+" not in _upd_cur[0],
      "js: the update card's header is the running version beside its commit, with no 'v'",
      repr(_upd_cur))
# The STATEMENT, not the line: the offer is a tfHtml sentence now, its version a value on the next.
_upd_offer = [_st for _st in _upd.split(";") if "Update available:" in _st]
check(len(_upd_offer) == 1 and "d.remote_version" in _upd_offer[0] and "d.remote_sha" in _upd_offer[0]
      and "<strong>v'" not in _upd_offer[0],
      "js: ...and its offer is the target's version beside the target's commit",
      repr(_upd_offer))
_badge_js = (ROOT / "panel" / "static" / "js" / "update_badge.js").read_text(encoding="utf-8")
# The tooltip is one tf() sentence now (translated, the version filled in after), on its own line.
_badge_title = [ln for ln in _badge_js.splitlines() if "tf('Version {v} is available" in ln]
check(len(_badge_title) == 1 and "d.remote_version" in _badge_title[0]
      and "d.remote_sha" in _badge_title[0],
      "js: the sidebar's update pill names the offered version with its commit",
      repr(_badge_title))

# The "(#282)" at the end of a squash-merged subject is the part worth reading before taking an
# update — the PR says what changed and why. Same rule as the sha: the only interpolated piece is
# constrained (digits), the repo URL is the one the caller already vetted, and a missing repo URL
# falls back to plain text rather than to a half-built href.
_subj = _rh[_rh.index("function appendSubject"):]
_subj = _subj[:_subj.index("\n}")]
check("'/pull/'" in _subj, "js: a changelog subject links its PR number")
check("\\d{1,9}" in _subj, "js: ...from digits only, not from arbitrary text")
check("if(!repo)" in _subj and "createTextNode(text)" in _subj,
      "js: ...and renders plain text when there is no vetted repo URL")

# ── a top-level getElementById must never be dereferenced unguarded ───────────────────────────
# server_files.html stopped rendering the File Browser, Backups and Mods cards for a server whose
# install FAILED — there is no serverfiles to browse, back up or install a mod into. Two top-level
# listeners in server_files.js then dereferenced #file-list and #breadcrumb, which live inside the
# card that was gone. They ran BEFORE loadConfig/loadCron/loadAlerts, so the null threw and took
# the rest of the file with it: the page opened with "Loading config…", "Loading scheduled tasks…"
# and "Loading alert settings…" stuck forever — on the one page a failed install is fixed from.
#
# Every other top-level dereference in that file was already guarded, which is what made this easy
# to miss. So gate the shape rather than the two names: a statement at column 0 that reaches
# through getElementById without checking it is a page-wide crash waiting for a template change.
import re as _re_dom
for _js in ("server_files.js", "dashboard.js", "server_detail.js", "manage_servers.js"):
    _src = (ROOT / "panel" / "static" / "js" / _js).read_text(encoding="utf-8")
    _bad = [ln for ln in _src.splitlines()
            if _re_dom.match(r"document\.getElementById\('[^']+'\)\s*\.", ln)]
    check(not _bad,
          "js: %s dereferences no element at top level without checking it" % _js,
          "; ".join(_bad)[:200])

# ── a failure that happens while you are LOOKING has to appear ────────────────────────────────
# The failed-install banner is rendered by the server, per host. When an install failed on a page
# already open, the status cell flipped to "Failed" (the poll writes that) and the explanation —
# the reason, Retry, Remove — did not appear until a manual reload. A row saying Failed with
# nothing to act on is the state this whole feature exists to remove.
#
# The poll compares the failed set the API reports against the banners on screen and re-renders
# the card region when they disagree. Verified in a rendered panel: installing -> failed, one
# poll, banner present with its three buttons, no page reload — and a second poll fetches nothing,
# because the sets now match.
_dashjs2 = (ROOT / "panel" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
check("failedShown" in _dashjs2 and "refreshSection('#server-cards'" in _dashjs2,
      "dashboard: a failure appearing while the page is open re-renders the card region")
# ...and re-arms it while it is at it. The call used to pass no after-hook, so this swap left the
# region rendered but un-bound: a typed filter stopped applying and host-card dragging died.
check(_dashjs2.count("refreshSection('#server-cards', 'afterDashRefresh')") == 2,
      "dashboard: ...with the same re-arm as every other swap of that region",
      "%d of the 2 call sites name the hook"
      % _dashjs2.count("refreshSection('#server-cards', 'afterDashRefresh')"))
check("failedNow !== failedShown" in _dashjs2,
      "dashboard: ...only when the banners disagree with the API, so it settles after one pass",
      "an unconditional refresh would re-fetch the page on every poll")
_dash_tpl2 = (ROOT / "panel" / "templates" / "dashboard.html").read_text(encoding="utf-8")
check('class="install-failed alert alert-warning mb-0 mx-2 mt-2 py-2 px-3"\n         data-server-id='
      in _dash_tpl2,
      "dashboard: ...and each banner carries the id the comparison reads")

# ── you have to be able to uninstall a server ─────────────────────────────────────────────────
# There was no way to, in practice. The servers live on the dashboard, and the dashboard offered
# start, restart, stop, console, files, tags and reorder — no remove. The only Uninstall in the
# panel sat on Remote Servers -> a host -> the Overview tab -> a table well down it, which is not
# somewhere anyone goes to manage a server.
#
# The gate is deliberately the SAME one, not a new weaker prompt: type the server's username, with
# the warning that this deletes every backup too. It moved from remote_manage_backups.js (host page
# only) into panel.js so both pages get it from one place, delegated on document so it survives a
# list re-render.
_pjs = (ROOT / "panel" / "static" / "js" / "panel.js").read_text(encoding="utf-8")
check("uninstall-trigger" in _pjs and "requireText: short" in _pjs,
      "js: the uninstall gate lives in the shared script, so every page has it")
_rmb = (ROOT / "panel" / "static" / "js" / "remote_manage_backups.js").read_text(encoding="utf-8")
check("uninstall-trigger" not in _rmb,
      "js: ...and is not a second copy left behind on the host page",
      "the host page still carries its own handler — two copies will drift")
_dash_tpl4 = (ROOT / "panel" / "templates" / "dashboard.html").read_text(encoding="utf-8")
check(_dash_tpl4.count("uninstall-trigger") == 2,
      "dashboard: a server can be uninstalled from the row AND from a failed install's banner",
      "found %d uninstall triggers" % _dash_tpl4.count("uninstall-trigger"))
check(_dash_tpl4.count('class="uninstall-form d-inline"') == 2
      and "data-confirm=\"Remove" not in _dash_tpl4,
      "dashboard: ...both through the type-the-username gate, not a plain yes/no",
      "one of them still takes a weaker confirmation for the same irreversible action")
check("{% if can_uninstall %}" in _dash_tpl4,
      "dashboard: ...and only for someone allowed to uninstall")

# ── the row's controls come back to life without a reload ─────────────────────────────────────
# The status poll re-enabled start/restart/stop (.srv-ctl) and the console (.srv-console) the
# moment an install finished — but the Files & Config link had no class to find it by, so it kept
# whatever state it was RENDERED with. Watch a server install and Files & Config stayed greyed out
# until a reload, while every control beside it came back on its own.
#
# It is not gated identically, either: a FAILED install keeps Files & Config reachable, because
# its LinuxGSM config is what survives and that page is where the usual causes are fixed.
_dash_tpl3 = (ROOT / "panel" / "templates" / "dashboard.html").read_text(encoding="utf-8")
check("btn btn-outline-secondary btn-sm srv-files" in _dash_tpl3,
      "dashboard: the Files & Config link carries a class the poll can find it by")
_dashjs4 = (ROOT / "panel" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
check("link('.srv-files', busy && s.status !== 'failed')" in _dashjs4,
      "dashboard: ...and the poll re-enables it, on the same rule the template renders with",
      "the poll still only touches .srv-console")
check("link('.srv-console', busy)" in _dashjs4,
      "dashboard: ...without changing when the console is available")

# ── the Offline tile counts failures, not installs ────────────────────────────────────────────
# It read "+1 installing or failed" in warning yellow for an install running perfectly normally,
# then "+1 installing" in grey — and then the install's progress moved inline, under the server
# itself, which made any mention here a second, vaguer version of something already on screen.
# What is left is the half worth surfacing: a failure is something to act on, and it is the other
# reason Online + Offline does not equal Total.
# Both windows start at the LINE THAT DECIDES THE COUNT, not at the element that renders it.
# Sliced from `id="offline-other"` the template window began at line 127 while the
# `{% set n_failed = ... %}` predicate is at 116; sliced from `var oo = ...` the JS window began
# one line after the filter. So the pair asserted that the RENDERING does not say "installing" —
# which it never would — and never looked at the predicate the change was about.
_dash_tpl = (ROOT / "panel" / "templates" / "dashboard.html").read_text(encoding="utf-8")
_tile = _dash_tpl[_dash_tpl.index("{% set n_failed"):]
_tile = _tile[:_tile.index('id="offline-other"') + _tile[_tile.index('id="offline-other"'):].index("</div>")]
check("{% set n_failed" in _tile and "selectattr('status', 'equalto', 'failed')" in _tile,
      "dashboard: the Offline tile's count is the one being checked",
      "the window missed the predicate, so the checks below prove nothing")
check("installing" not in _tile,
      "dashboard: the Offline tile does not mention installs at all",
      "the tile still counts or emits installs")
check("n_failed" in _tile,
      "dashboard: ...and still names failures, which are the reason the arithmetic does not close")
_dashjs = (ROOT / "panel" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
_oo = _dashjs[_dashjs.index("var failed = data.filter("):]
_oo = _oo[:_oo.index("// The failed-install banner")]
check("data.filter(" in _oo and "'failed'" in _oo,
      "dashboard: ...and so is the poll's",
      "the window missed the filter that decides what the poll counts")
check("installing" not in _oo,
      "dashboard: ...in the poll too, which rewrites this line every few seconds",
      "the poll counts or puts back an installing count")
check("textContent = 'failed'" in _oo or "word.textContent = 'failed'" in _oo,
      "dashboard: ...and the word keeps its own element, so it can be translated")
# ── install progress belongs where the server is ──────────────────────────────────────────────
# A game-server install runs for five to forty-five minutes, and its progress row lived on one
# page — so starting one from "Install a Server" showed a toast and nothing else, and the dashboard
# listed the server as installing with no progress at all.
#
# The first attempt was a dismissible card in the corner. Dismissing it lost it for good, which is
# the wrong shape for something you want to keep an eye on. It is inline now: a row directly UNDER
# the server on the dashboard, and a panel on the page you submitted from. It goes away when the
# install does, not when you close it.
_base_html = (ROOT / "panel" / "templates" / "base.html").read_text(encoding="utf-8")
check("js/install_progress.js" in _base_html,
      "base: install progress is available on every page with chrome")
_inst_tpl = (ROOT / "panel" / "templates" / "install_server.html").read_text(encoding="utf-8")
check('data-ajax-after="watchInstallsNow"' in _inst_tpl,
      "install page: the form opens the progress panel as soon as the install is accepted")
check('id="install-running"' in _inst_tpl and 'id="install-running-card"' in _inst_tpl,
      "install page: ...and the page it was submitted from has somewhere to show it")

_ip = (ROOT / "panel" / "static" / "js" / "install_progress.js").read_text(encoding="utf-8")
check("install-progress-stack" not in _ip and "ipc-close" not in _ip,
      "js: the dismissible corner card is gone, not merely hidden",
      "the corner stack is still built")
check("data-progress-for" in _ip and "insertBefore(row, srvRow.nextSibling)" in _ip,
      "js: the dashboard row is inserted directly under the server it belongs to")
check("srvRow.children.length" in _ip,
      "js: ...spanning whatever columns that table actually has",
      "a hard-coded colspan breaks when can_control changes the column count")
check("innerHTML" not in _ip,
      "js: ...and it builds its DOM, never assembling a server name into markup")
check("data-no-i18n" in _ip,
      "js: ...with the server's own name exempt from the catalog walker")

# The two integration traps a row inside this table walks into. sortDashCol sorts every `tr`, and
# filterServers shows or hides each one on its own text and tags — a progress row carries neither,
# so unhandled it sorted away from its server and survived a filter that hid it.
_dashjs3 = (ROOT / "panel" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
check("tb.querySelectorAll('tr[data-server-id]')" in _dashjs3,
      "js: sorting sorts the SERVER rows, not every tr in the table")
# THREE paths reorder rows — the column sort, the up/down arrows and the drag handle — and only
# the first carried the progress row with it. The other two left the bar sitting under whichever
# server ended up above it, for the rest of the page's life: install_progress.js never moves an
# existing row, it only refills the one it finds by data-progress-for. So assert every reorder
# path goes through the one helper, counted from the AST — the identifier also appears in the
# comment that explains it.
if not esprima:
    skip("js: every path that reorders rows carries the progress row with them",
         "esprima not installed")
else:
    _d3_ast = esprima.parseScript(_dashjs3, {"loc": True}).toDict()
    _reattach = []

    def _count_reattach(n):
        if isinstance(n, dict):
            if (n.get("type") == "CallExpression"
                    and (n.get("callee") or {}).get("type") == "Identifier"
                    and (n.get("callee") or {}).get("name") == "reattachProgressRows"):
                _reattach.append(((n.get("loc") or {}).get("start") or {}).get("line"))
            for v in n.values():
                _count_reattach(v)
        elif isinstance(n, list):
            for v in n:
                _count_reattach(v)

    _count_reattach(_d3_ast)
    check(len(_reattach) >= 3,
          "js: every path that reorders rows carries the progress row with them",
          "reattachProgressRows is called from %d place(s) (lines %s); the column sort, the "
          "up/down arrows and the drag handle all need it"
          % (len(_reattach), ", ".join(str(x) for x in _reattach)))
check("if (tr.hasAttribute('data-progress-for')) return;" in _dashjs3
      and "prog.style.display = match" in _dashjs3,
      "js: filtering hides a progress row with its server, not on its own text")

# ── a card-region swap keeps the bulk selection, and the bar never claims one it lost ─────────
# refreshSection('#server-cards') replaces every row checkbox with an unticked one, but both bulk
# bars sit OUTSIDE #server-cards and kept "3 selected" with their buttons — which then found
# nothing checked and returned without a word. From the AST: afterDashRefresh's FIRST statement
# restores the selection (before filterServers or anything else reads the boxes), the restore
# re-syncs the bar, updateBulkBar records what it counted, and an empty bulkAction says so.
if not esprima:
    skip("js: a card-region swap restores the bulk selection before anything reads it",
         "esprima not installed")
else:
    _bs_ast = _d3_ast
    _bs_after = []

    def _scan_after(n):
        if isinstance(n, dict):
            if (n.get("type") == "AssignmentExpression"
                    and ((n.get("left") or {}).get("property") or {}).get("name") == "afterDashRefresh"
                    and (n.get("right") or {}).get("type") == "FunctionExpression"):
                _bs_after.append(n["right"]["body"]["body"])
            for v in n.values():
                _scan_after(v)
        elif isinstance(n, list):
            for v in n:
                _scan_after(v)
    _scan_after(_bs_ast)
    _bs_first = (_bs_after[0][0] if _bs_after and _bs_after[0] else {}).get("expression") or {}
    check(((_bs_first.get("callee") or {}).get("name")) == "restoreBulkSelection",
          "js: a card-region swap restores the bulk selection before anything reads it",
          "afterDashRefresh starts with %r — the bars keep 'N selected' over unticked boxes"
          % ((_bs_first.get("callee") or {}).get("name"),))
    _bs_restore = _js_find_fn(_bs_ast, "restoreBulkSelection")
    _bs_update = _js_find_fn(_bs_ast, "updateBulkBar")
    check(_bs_restore is not None and bool(_calls_named(_bs_restore, "updateBulkBar"))
          and _bs_update is not None and "_bulkSelected" in json.dumps(_bs_update),
          "js: ...the restore re-syncs the bar, and the bar records what it counted",
          "restoreBulkSelection calls updateBulkBar=%s; updateBulkBar records _bulkSelected=%s"
          % (bool(_bs_restore and _calls_named(_bs_restore, "updateBulkBar")),
             bool(_bs_update and "_bulkSelected" in json.dumps(_bs_update))))
    _bs_bulk = _js_find_fn(_bs_ast, "bulkAction")
    _bs_silent = []

    def _scan_empty(n):
        if isinstance(n, dict):
            if (n.get("type") == "IfStatement"
                    and '"name": "length"' in json.dumps(n.get("test"))
                    and (n.get("test") or {}).get("type") == "UnaryExpression"):
                c = n.get("consequent") or {}
                if not _calls_named(c, "toast"):
                    _bs_silent.append(((n.get("loc") or {}).get("start") or {}).get("line"))
            for v in n.values():
                _scan_empty(v)
        elif isinstance(n, list):
            for v in n:
                _scan_empty(v)
    if _bs_bulk:
        _scan_empty(_bs_bulk)
    check(_bs_bulk is not None and not _bs_silent,
          "js: a bulk action with nothing selected says so instead of doing nothing",
          "silent empty-selection return(s) at line(s) %r" % (_bs_silent,))

# ── install progress has to be visible from wherever you are ──────────────────────────────────
# The progress row lives on the Game Servers page and nowhere else, so an install started from
# "Install a Server" showed a toast and then nothing at all, and the dashboard listed the server as
# installing with no progress. Three things had to line up, and all three are pinned: the widget is
# loaded on every chrome page, the install form names the hook that opens it immediately, and the
# shared ajax-form handler actually RUNS that hook.
_base_html = (ROOT / "panel" / "templates" / "base.html").read_text(encoding="utf-8")
check("js/install_progress.js" in _base_html,
      "base: the install-progress widget is loaded on every page with chrome")
_inst_tpl = (ROOT / "panel" / "templates" / "install_server.html").read_text(encoding="utf-8")
check('data-ajax-after="watchInstallsNow"' in _inst_tpl,
      "install page: the form opens the progress widget as soon as the install is accepted")

# data-ajax-after used to be handed ONLY to refreshSection, which runs only when data-ajax-refresh
# is set. The install form deliberately has no refresh target — the list it would refresh is on
# another page — so the attribute was silently ignored, which is the trap this pins shut.
_pj = (ROOT / "panel" / "static" / "js" / "panel.js").read_text(encoding="utf-8")
_dr = _pj[_pj.index("var doRefresh = function()"):]
_dr = _dr[:_dr.index("};")]
# ...through _actionFn, as refreshSection's hook is, so the deny list holds on this path too (part53).
check("else if (after)" in _dr and "_actionFn(after)" in _dr and "afterFn()" in _dr
      and "window[after]()" not in _dr,
      "js: an ajax-form's after-hook runs even with no section to refresh",
      "data-ajax-after is dropped unless data-ajax-refresh is also set")

# ── the Ubuntu Pro card must not read "Not attached" off a host it could not reach ────────────
# _unreachable() answers a host that is off, rebooting or refusing SSH with 200
# {success:false, unreachable:true} — deliberately, so the UI can say "host unreachable". That
# payload carries no `installed` key at all, so UPro.render() fell past `d.installed === false`
# and `!d.attached` into the grey "Not attached" badge, the attach pitch and a live token field,
# about a machine that may be fully attached with ESM and Livepatch on. An operator who acts on
# it attaches a host twice.
#
# Asserted on the BRANCH ORDER in the AST, not on the text: the honest wording also appears in a
# comment beside it, so a string search would report the comment as the fix.
if not esprima:
    # Every name, not one: the tally is len(results), so a block that simply stops existing
    # without esprima reports "N / N passed" with these gates gone. Same reason as the CSRF
    # block near the top of this file.
    for _n in ("sweep: the Ubuntu Pro card's render/quietRefresh were found to check",
               "sweep: the Ubuntu Pro card reads its payload in more than one branch",
               "ubuntu pro card: an unreachable host is 'unknown', not 'Not attached'",
               "ubuntu pro card: ...and a host that DID answer is still rendered attached or not",
               "ubuntu pro card: a quiet re-read that failed keeps the status already painted"):
        skip(_n, "esprima not installed (pip install esprima)")
else:
    def _upro_fn(node, name, out):
        if isinstance(node, dict):
            if (node.get("type") == "FunctionDeclaration"
                    and (node.get("id") or {}).get("name") == name):
                out.append(node)
            for _v in node.values():
                _upro_fn(_v, name, out)
        elif isinstance(node, list):
            for _v in node:
                _upro_fn(_v, name, out)

    def _upro_reads(node, out):
        """Every property read off the payload `d` inside this node."""
        if isinstance(node, dict):
            if (node.get("type") == "MemberExpression"
                    and (node.get("object") or {}).get("type") == "Identifier"
                    and (node.get("object") or {}).get("name") == "d"):
                _n = (node.get("property") or {}).get("name")
                if _n:
                    out.add(_n)
            for _v in node.values():
                _upro_reads(_v, out)
        elif isinstance(node, list):
            for _v in node:
                _upro_reads(_v, out)

    _upro_ast = esprima.parseScript(_pj, {"loc": True}).toDict()
    _upro_render, _upro_quiet = [], []
    _upro_fn(_upro_ast, "render", _upro_render)
    _upro_fn(_upro_ast, "quietRefresh", _upro_quiet)
    # Anti-vacuity: without this every gate below passes on a rename or a refactor that left the
    # scan looking at nothing.
    check(len(_upro_render) == 1 and len(_upro_quiet) == 1,
          "sweep: the Ubuntu Pro card's render/quietRefresh were found to check",
          "render=%d quietRefresh=%d" % (len(_upro_render), len(_upro_quiet)))
    _upro_branches = []
    for _st in (_upro_render[0]["body"]["body"] if _upro_render else []):
        if _st.get("type") != "IfStatement":
            continue
        _seen = set()
        _upro_reads(_st["test"], _seen)
        if _seen:                      # skip `if(!EL) return;`, which reads nothing off d
            _upro_branches.append(_seen)
    check(len(_upro_branches) >= 3,
          "sweep: the Ubuntu Pro card reads its payload in more than one branch",
          "branches=%s" % _upro_branches)
    check(bool(_upro_branches) and {"unreachable", "success"} <= _upro_branches[0],
          "ubuntu pro card: an unreachable host is 'unknown', not 'Not attached'",
          "the first branch reads %s" % sorted(_upro_branches[0] if _upro_branches else []))
    # Positive control: the honest branch was ADDED in front, not substituted for the real
    # states — a card that answered "unknown" to everything would also pass the check above.
    _upro_rest = set().union(*_upro_branches[1:]) if len(_upro_branches) > 1 else set()
    check({"installed", "attached"} <= _upro_rest,
          "ubuntu pro card: ...and a host that DID answer is still rendered attached or not",
          "later branches read %s" % sorted(_upro_rest))
    # The background re-read must not overwrite a persisted, known-good status with that answer:
    # load() paints `initial` precisely so the card never blanks, and quietRefresh undid it.
    _upro_q = set()
    _upro_reads(_upro_quiet[0] if _upro_quiet else {}, _upro_q)
    check({"unreachable", "unreadable"} <= _upro_q,
          "ubuntu pro card: a quiet re-read that failed keeps the status already painted",
          "quietRefresh reads %s" % sorted(_upro_q))

# ── ...and the Banned IPs card must not call a failed read "fail2ban isn't installed" ─────────
# Both /bans routes answer a raised read with 200 {installed:false, jails:[], error:"…"}:
# installed:false is the FALLBACK SHAPE, not a measurement. loadSecurityBans read only
# `d.installed`, so a host whose SSH session was refused (key rotated, sshd restarting, tailscale
# timing out) was told it has no brute-force protection installed — on the page whose job is to
# say whether it is protected. Same branch-order gate as the Ubuntu Pro card above.
if not esprima:
    for _n in ("sweep: loadSecurityBans was found to check",
               "sweep: the Banned IPs card reads its payload in more than one branch",
               "banned IPs card: a failed read is not 'fail2ban isn't installed'",
               "banned IPs card: ...and a host that answered still reports its jails"):
        skip(_n, "esprima not installed (pip install esprima)")
else:
    def _f2b_ifs(node, out):
        if isinstance(node, dict):
            if node.get("type") == "IfStatement":
                out.append(node)
            for _v in node.values():
                _f2b_ifs(_v, out)
        elif isinstance(node, list):
            for _v in node:
                _f2b_ifs(_v, out)

    _rm_js = (ROOT / "panel" / "static" / "js" / "remote_manage.js").read_text(encoding="utf-8")
    _f2b_fn = []
    _upro_fn(esprima.parseScript(_rm_js, {"loc": True}).toDict(), "loadSecurityBans", _f2b_fn)
    check(len(_f2b_fn) == 1, "sweep: loadSecurityBans was found to check",
          "found %d" % len(_f2b_fn))
    _f2b_raw = []
    _f2b_ifs(_f2b_fn[0] if _f2b_fn else {}, _f2b_raw)
    # Document order, not walk order — the branches are nested in the .then() callback.
    _f2b_raw.sort(key=lambda _s: ((_s["loc"]["start"]["line"]), (_s["loc"]["start"]["column"])))
    _f2b_branches = []
    for _st in _f2b_raw:
        _seen = set()
        _upro_reads(_st["test"], _seen)
        if _seen:
            _f2b_branches.append(_seen)
    check(len(_f2b_branches) >= 3,
          "sweep: the Banned IPs card reads its payload in more than one branch",
          "branches=%s" % _f2b_branches)
    check(bool(_f2b_branches) and {"error", "unreadable"} <= _f2b_branches[0],
          "banned IPs card: a failed read is not 'fail2ban isn't installed'",
          "the first branch reads %s" % sorted(_f2b_branches[0] if _f2b_branches else []))
    # Positive control: the two reassuring answers are still reachable for a host that DID
    # answer, so this cannot pass by the card refusing to render anything.
    _f2b_rest = set().union(*_f2b_branches[1:]) if len(_f2b_branches) > 1 else set()
    check({"installed", "jails"} <= _f2b_rest,
          "banned IPs card: ...and a host that answered still reports its jails",
          "later branches read %s" % sorted(_f2b_rest))

# The widget names a server, and a server name is user-supplied. It must never be concatenated
# into markup, and it must never be translated.
_ip = (ROOT / "panel" / "static" / "js" / "install_progress.js").read_text(encoding="utf-8")
check("innerHTML" not in _ip,
      "js: the install widget builds its DOM, never assembling a server name into markup")
check("data-no-i18n" in _ip,
      "js: ...and a server's own name is exempt from the catalog walker")

# ── Ctrl/Cmd+K must not be cancelled on a page with no palette ────────────────────────────────
# palette.js is loaded unconditionally by base.html; #cmdk renders only under show_app_chrome. On
# login, force_password and the setup pages the shortcut was cancelled and nothing opened.
_pal = (ROOT / "panel" / "static" / "js" / "palette.js").read_text(encoding="utf-8")
_kseg = _pal[_pal.index("e.key === 'k'"):]
_kseg = _kseg[:_kseg.index("\n    }")]          # the whole Ctrl/Cmd+K branch
check(_kseg.index("getElementById('cmdk')") < _kseg.index("e.preventDefault")
      and "if (!box) return;" in _kseg,
      "js: the palette looks for #cmdk before cancelling Ctrl/Cmd+K",
      "it still preventDefaults on pages that have no palette")

# ── the copy button on the backup-codes page must survive an insecure origin ──────────────────
# navigator.clipboard is undefined on http://, which the panel serves by default, so the property
# read threw before any promise existed and the rejection handler never ran: the click did nothing
# at all, silently, on the page whose whole point is getting the codes out of the browser.
_bc = (ROOT / "panel" / "static" / "js" / "backup_codes.js").read_text(encoding="utf-8")
check("navigator.clipboard &&" in _bc and "execCommand" in _bc,
      "js: the backup-codes copy guards navigator.clipboard and falls back",
      "an http:// install gets a button that does nothing")

# ── the auth ping only runs where there is a session to lose ──────────────────────────────────
# panel.js loads on every page, signed out included, and its only guard was "not the login page".
# On /invite/<token> or the setup wizard, coming back to the tab after a minute pinged, got a 401,
# and location.replace'd the visitor to /login — form gone, Back unable to return.
_pj_src = (ROOT / "panel" / "static" / "js" / "panel.js").read_text(encoding="utf-8")
_pj_se = _pj_src[_pj_src.index("window.sessionExpired = function"):]
_pj_se = _pj_se[:_pj_se.index("location.replace(")]
_pj_ping = _pj_src[_pj_src.index("function _pingAuth()"):]
_pj_ping = _pj_ping[:_pj_ping.index("window.fetch(")]
check("_expiredHandled" in _pj_se and "_expiredHandled" in _pj_ping,
      "session: (control) both slices are the guards this check is about", "sliced the wrong text")
check("!_signedIn()" in _pj_se and "!_signedIn()" in _pj_ping
      and "window.SIGNED_IN === true" in _pj_src
      and "window.SIGNED_IN = {{ 'true' if current_user.is_authenticated else 'false' }};"
      in (TEMPLATES / "base.html").read_text(encoding="utf-8"),
      "session: the ping and the expired-session redirect return early on a signed-out page",
      "an invitee is redirected to /login mid-form")

# ── an in-place refresh keeps timestamps in the viewer's timezone ─────────────────────────────
# refreshSection swaps in the SERVER's markup, whose |datetime spans read "… UTC" until
# localizeTimes rewrites them — and that ran once, on load. After saving a user the whole Last
# login column switched to UTC until a full reload.
_pj_rs = _pj_src[_pj_src.index("window.refreshSection = function"):]
_pj_rs = _pj_rs[:_pj_rs.index("\n};")]
_pj_sw = _pj_src[_pj_src.index("function _sectionSwapped(cur){"):]   # the steps run on the swapped-in section
_pj_sw = _pj_sw[:_pj_sw.index("\n}")]
check("cur.innerHTML = fresh.innerHTML" in _pj_rs,
      "refresh: (control) the refreshSection slice holds the swap", "sliced the wrong text")
check("window.localizeTimes(cur)" in _pj_sw and "_sectionSwapped(cur)" in _pj_rs
      and _pj_rs.index("cur.innerHTML = fresh.innerHTML") < _pj_rs.index("_sectionSwapped(cur)"),
      "refresh: refreshSection re-localizes the timestamps it swaps in",
      "swapped-in times stay in UTC")

# ── the markup dispatchers refuse native functions and the panel's request primitives ─────────
# fire() called whatever window[data-action] was: native fetch/open/eval, and this file's fetch
# WRAPPER, which adds the CSRF token to any POST. The CSP stops injected markup running script; an
# unguarded dispatcher turned that markup back into authenticated requests on the next click.
# Measured in a browser: data-action="fetch", "setTimeout" and "confirmDialog" now do nothing,
# while a window.x = function action and a function declared before panel.js both still fire.
try:
    _pj_af = _pj_src[_pj_src.index("function _actionFn("):]
    _pj_af = _pj_af[:_pj_af.index("\n}")]
except ValueError:          # no resolver at all: the checks below fail by name, not crash the suite
    _pj_af = ""
_pj_fire = _pj_src[_pj_src.index("function fire(el, e)"):]
_pj_fire = _pj_fire[:_pj_fire.index("fn.apply(")]
check("return fn;" in _pj_af, "dispatch: (control) the _actionFn slice is the resolver", "sliced the wrong text")
check("native code" in _pj_af and "_ACTION_DENY[name]" in _pj_af
      and re.search(r"_ACTION_DENY = \{[^}]*\bfetch: 1", _pj_src) is not None,
      "dispatch: the resolver refuses native functions and the fetch wrapper",
      "data-action can still name fetch/open/eval")
check("_actionFn(el.getAttribute('data-action'))" in _pj_fire and "window[" not in _pj_fire
      and "_actionFn(afterName)" in _pj_rs and "window[afterName]" not in _pj_rs,
      "dispatch: data-action and data-ajax-after both resolve through it",
      "a dispatcher still indexes window directly")

# ── the 2FA reminder's "don't remind me" reports success only on success ──────────────────────
# It parsed the reply and ignored it. The error handler answers any failure on a fetch with
# parseable JSON ({success:false}, status 500), so a save that failed removed the banner and said
# "You won't be reminded again" — and the reminder was back on the next page load.
_otp_src = (ROOT / "panel" / "static" / "js" / "otp_nag.js").read_text(encoding="utf-8")
_otp_fn = _js_function_body(_otp_src, "dismissOtpNagForever") or ""   # its body, not the file's tail
check("/account/2fa/dismiss-nag" in _otp_fn,
      "otp nag: (control) the dismiss handler is where this check is looking", "sliced the wrong text")
check(re.search(r"\.success\)\)\s*throw", _otp_fn) is not None
      and -1 < _otp_fn.find(".success") < _otp_fn.find("hideOtpNag(false)"),
      "otp nag: the banner is removed and success announced only when the reply says success",
      "any parseable reply — including {success:false} — is reported as saved")

# ── the setup wizard takes an SSH password in a password field ────────────────────────────────
# The shared credential input stayed type="text" when Password was chosen: the remote's root
# password on screen in clear, and saved by the browser as plain autofill for "credential".
_sr_src = (ROOT / "panel" / "static" / "js" / "setup_remote.js").read_text(encoding="utf-8")
_sr_pw = _sr_src[_sr_src.index("if (this.value === 'password')"):]
_sr_pw = _sr_pw[:_sr_pw.index("} else")]
check("label.textContent = 'SSH Password'" in _sr_pw,
      "setup remote: (control) the password branch is where this check is looking", "sliced the wrong text")
check("input.type = 'password'" in _sr_pw and _sr_src.count("input.type = 'text'") >= 2,
      "setup remote: choosing Password makes the field a password input (and the others switch it back)",
      "the SSH password is typed into a plain text field")

# ── Settings says what Site domain actually does ──────────────────────────────────────────────
# It said "Used for the TLS certificate and connect links." No connect link reads site_domain (they
# use the remote's public IP or host), and the certificate is only named from it when the panel has
# none — a changed value never reaches the existing 10-year cert. The one place it matters, the
# console socket's allowed origins, went unmentioned.
_st = (TEMPLATES / "settings.html").read_text(encoding="utf-8")
_st_help = _st[_st.index('name="site_domain"'):]
_st_help = _st_help[:_st_help.index("</div>")]
check('<div class="small text-secondary mt-1">' in _st_help,
      "settings: (control) the Site domain help is where this check is looking",
      "sliced the wrong text — the check below proves nothing")
check("connect links" not in _st_help and "not reissued" in _st_help,
      "settings: Site domain's help no longer claims connect links, and says the cert is not reissued",
      "the copy promises effects the setting does not have")

# ── a Jinja comment is invisible to the browser and NOT to the HTML scanner ───────────────────
# CodeQL parses the template as HTML, comments included, so prose describing a Flask route as
# "/remote/<local id>/manage" is read as a start tag `local` carrying a valueless `id` attribute
# and raises js/malformed-html-id — a red "Open code-scanning alerts" check on a pull request
# whose only change to that file was a comment. It cost a CI round trip here. Write route
# placeholders as /remote/.../manage, or name the parameter in words.
#
# Deliberately narrow: mentioning <span> or <option> in a comment is fine and several already do.
# What is flagged is only a tag-shaped run carrying a BARE `id` attribute, which is the shape the
# rule fires on.
_BARE_ID_IN_TAG = re.compile(r"<[A-Za-z][A-Za-z0-9-]*(?:\s+[^>]*?)?\s+id\s*(?:>|\s)")
_id_offenders = []
for _tpl in sorted((ROOT / "panel" / "templates").rglob("*.html")):
    _s = _tpl.read_text(encoding="utf-8")
    for _m in re.finditer(r"\{#.*?#\}", _s, re.S):
        _hit = _BARE_ID_IN_TAG.search(_m.group(0))
        if _hit:
            _id_offenders.append("%s:%d %s" % (_tpl.name, _s[:_m.start()].count("\n") + 1,
                                               _hit.group(0)))
check(not _id_offenders,
      "templates: no Jinja comment holds a tag-shaped run with a bare id attribute",
      "; ".join(_id_offenders))


# ── a live page must not keep painting figures it can no longer measure ───────────────────────
# /api/dashboard/metrics omits a host it could not sample. Both pollers iterated the PAYLOAD's
# keys, so an omitted host was never reached: the dashboard's "CPU 12.5% · RAM 40.1% · Disk 55.2%"
# line and every Resources cell under it kept the last reading for as long as the page stayed
# open — with an uptime that had stopped advancing — under a header that says "Auto-refreshing",
# beside a summary tile that had ALREADY fallen back to "—". Measured in a rendered panel: a
# payload of {hosts:{},servers:{}} left all three frozen and only the tile told the truth.
#
# The loops are driven by the CELLS ON THE PAGE now, so a host the payload does not mention blanks
# instead of lying. Each window starts at the line that decides what is iterated, so a gate cannot
# pass by looking at rendering the change never touched.
#
# Every window below is sliced with _between, which ANSWERS "" when either marker is gone — the
# END marker too (it ran to the end of the file instead, so a renamed end marker turned a window
# into the rest of the file and its `in` checks passed on text past the function). Cut
# with a bare str.index these gates did not fail when the fix was reverted — they raised
# ValueError, and this suite prints its results only after the last check, so a crash here
# discarded all 172 of them and reported rc=1 with no FAIL line. A gate that cannot survive the
# absence of what it is looking for is not a gate.
def _between(text, first, last=None):
    i = text.find(first)
    if i < 0:
        return ""
    rest = text[i:]
    if last is None:
        return rest
    j = rest.find(last)
    return "" if j < 0 else rest[:j]


_dm_js = (ROOT / "panel" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
_dm_win = _between(_dm_js, "function refreshMetrics()", "refreshMetrics();")
check(bool(_dm_win),
      "dashboard: the metrics poll is where these checks think it is",
      "refreshMetrics() was not found — every check below proves nothing")
check('querySelectorAll(\'[id^="host-metrics-"]\')' in _dm_win,
      "dashboard: the host metrics line is repainted from the page's own cards",
      "the poll still only visits hosts the payload happened to carry")
check("Object.keys(hosts)" not in _dm_win,
      "dashboard: ...so a host missing from the payload is reached, not skipped",
      "iterating the payload's keys can never reach an omitted host")
check('querySelectorAll(\'[id^="res-"]\')' in _dm_win and "Object.keys(servers)" not in _dm_win,
      "dashboard: the Resources cells are repainted the same way",
      "a server whose host went quiet keeps the last CPU/RAM it was given")
# The EXACT expression that decides the text, not the identifier appearing anywhere in the window.
# `h.metrics` also sits on the next line (the summary pick), so a first version of this check read
# true with the decision itself mutated to `h && h.cpu` — a host reporting 0% would then have been
# blanked as unmeasured, and an unmeasured host with a stale cpu would have been painted.
check("el.textContent = (h && h.metrics)" in _dm_win,
      "dashboard: ...and 'no sample was taken' is what blanks them, not a falsy reading",
      "the host line is blanked on a figure's value rather than on whether one exists")
check("cell.innerHTML = (s && s.up)" in _dm_win,
      "dashboard: ...the same way for the per-server cells",
      "a server absent from the payload is not distinguished from one that is stopped")

_ms_js2 = (ROOT / "panel" / "static" / "js" / "manage_servers.js").read_text(encoding="utf-8")
_ms_win = _between(_ms_js2, "function refreshMsrvMetrics()",
                   "// Same guard, and this is the expensive one")
check(bool(_ms_win),
      "game servers: the metrics poll is where this check thinks it is",
      "refreshMsrvMetrics() was not found")
check('querySelectorAll(\'[id^="msrv-res-"]\')' in _ms_win
      and "Object.keys(servers)" not in _ms_win,
      "game servers: the Resources column is repainted from the page's own rows",
      "the same freeze as the dashboard, on the page that lists every server")

# The reachability badge was rendered once by the server and never touched again, so a host that
# died while the dashboard was open went on reading "Reachable" until someone pressed F5 — the one
# fact on that card you would open the page to learn.
_dm_tpl = (ROOT / "panel" / "templates" / "dashboard.html").read_text(encoding="utf-8")
check('id="host-reach-{{ remote.id }}"' in _dm_tpl,
      "dashboard: the reachability badge carries an id the poll can find it by",
      "no id means the poll can never repaint it")
check("'host-reach-' + rid" in _dm_js,
      "dashboard: ...and the poll repaints it",
      "the badge has an id nothing uses")

# The JS now renders the same three states the template does. Two copies of one rule drift, so
# this asserts they still agree on the PAIRING — parsed out of the object literal, because a
# check that merely finds each word somewhere in the file would let the badge paint "Reachable"
# red. Reverting the pairing has to FAIL, not raise: hence _between and a regex over what it
# returns rather than an index into it.
_badge = _between(_dm_tpl, 'id="host-reach-{{ remote.id }}"', "</span>")
_reach_js = _between(_dm_js, "var HOST_REACH = {", "\n};")
_reach_pairs = dict((m.group(2), m.group(1)) for m in
                    re.finditer(r"\{cls:\s*'([^']+)',\s*text:\s*'([^']*)'", _reach_js))
_want_pairs = {"Reachable": "bg-success", "Unreachable": "bg-danger",
               "Checking\u2026": "bg-secondary"}
check(len(_reach_pairs) == 3,
      "dashboard: the poll declares exactly the three host states",
      "parsed %d state(s) from HOST_REACH: %s" % (len(_reach_pairs), sorted(_reach_pairs)))
_drift = ["%s wants %s, poll paints %s" % (_t, _c, _reach_pairs.get(_t, "nothing"))
          for _t, _c in _want_pairs.items() if _reach_pairs.get(_t) != _c]
check(not _drift,
      "dashboard: the poll pairs each host state with the class the template renders",
      "; ".join(_drift))
_tpl_drift = ["%s/%s" % (_c, _t) for _t, _c in _want_pairs.items()
              if not (_c in _badge and _t in _badge)]
check(_badge and not _tpl_drift,
      "dashboard: ...and those are the three the template itself renders",
      "the server-rendered badge no longer matches: " + ", ".join(_tpl_drift or ["badge not found"]))


# ── the firewall page must not report a firewall it never read ────────────────────────────────
# remote_ufw_status already refuses to guess: a host that did not answer comes back with
# unreachable:true rather than "installed, nothing open", and the ConnectionError branch answers
# the same shape. The TEMPLATE renders that carefully — badge "Unknown", plus a line saying the
# rules cannot be read. refreshFirewall() then threw all of it away: `enabled` is absent from that
# payload, so the badge became "Inactive" and the empty groups list became "No open ports yet."
#
# Measured against a down host: the page loaded honest and, one refresh later, reported an
# INACTIVE firewall with NOTHING OPEN. On this page that is the most alarming possible way to be
# wrong, and the template's own comment says so about the half that was already right.
_fw_js = (ROOT / "panel" / "static" / "js" / "remote_firewall.js").read_text(encoding="utf-8")
_fw_win = _between(_fw_js, "function refreshFirewall()", "data.enabled ? 'Active' : 'Inactive'")
check(bool(_fw_win),
      "firewall: the refresh is where these checks think it is",
      "refreshFirewall() or its badge line was not found")
check("data.unreachable" in _fw_win,
      "firewall: the refresh checks whether the host was reachable BEFORE painting a verdict",
      "an unreachable host still repaints the badge from an absent `enabled`")
check("return;" in _fw_win,
      "firewall: ...and stops there rather than falling through to the rules table",
      "the unreachable branch carries on and renders an empty rule list")
# The firewall's cards are two partials on the host page (the Network tab's, and the Security tab's
# Blocked IPs). The page makes no firewall read while it loads, so they render no state of their own —
# only "Loading…" and no count — and the refresh above paints every one (ui-tidy-2: the standalone page
# that rendered a read server-side is a redirect now).
_fw_tpl = ((ROOT / "panel" / "templates" / "_firewall_panel.html").read_text(encoding="utf-8")
           + (ROOT / "panel" / "templates" / "_firewall_blocks.html").read_text(encoding="utf-8"))
check("{% if" not in _fw_tpl.replace("{% if fw_games %}", "") and _fw_tpl.count("Loading…") >= 3
      and "No firewall rules yet." not in _fw_tpl and "No IPs are blocked." not in _fw_tpl
      and 'id="rules-count">&mdash;<' in _fw_tpl and 'id="blocks-count">&mdash;<' in _fw_tpl,
      "firewall: the cards render waiting for the read — no state, count or empty line about a firewall "
      "nothing read",
      "a partial claims something before the refresh read it")
_fw_msg = "Rules can't be read while this host is unreachable."
check(_fw_msg in _fw_js,
      "firewall: ...and the refresh says an unreachable host's rules can't be read",
      "the refresh words the state differently")
# The count is an arithmetic claim. "0 rules" above "the rules cannot be read" is the same defect
# in miniature as an update card announcing a commit count it could not list.
_fw_unl = _js_code_only(_js_function_body(_fw_js, "_fwUnlisted") or "")
_fw_win_code = _js_code_only(_fw_win)
check("_fwUnlisted(" in _fw_win_code and "'rules-count'" in _fw_unl,
      "firewall: ...and the rule COUNT is cleared too, not left reading 0",
      "the page states a count for a firewall nothing read")
# ...and the Blocked IPs card with it. Only the rules card was repainted, so a refresh that found
# the host gone left "3 blocked" and three live Unblock buttons on screen as the current firewall.
check("'blocks-list'" in _fw_unl and "'blocks-count'" in _fw_unl and "'\\u2014'" in _fw_unl,
      "firewall: an unreadable refresh clears the Blocked IPs list and count as well",
      "_fwUnlisted: %r" % _fw_unl[:300])
# A sudo refusal arrives flagged unreachable too; the page named the network for it. The reason is
# chosen in _fwUnreadWhy (review 1015a, beside a changed host key's), read when the window calls it.
_fw_why = (_js_code_only(_js_function_body(_fw_js, "_fwUnreadWhy") or "")
           if "_fwUnreadWhy(" in _fw_win_code else "")
check("data.permission_denied" in _fw_win_code + _fw_why
      and "sudo refused the firewall read" in _fw_win_code + _fw_why,
      "firewall: a refresh refused by sudo says sudo, not 'unreachable'",
      "the refresh reads only data.unreachable")
# An INACTIVE ufw lists nothing, stored rules included: "No open ports yet." / "0 blocked" about it
# were claims about rules nobody saw, and a block there denies nothing.
_fw_after_badge = _js_code_only(_between(_fw_js, "data.enabled ? 'Active' : 'Inactive'",
                                         "var groups = data.groups"))
check("if (inactive)" in _fw_after_badge and "_fwUnlisted(" in _fw_after_badge
      and "data.installed === true && data.enabled !== true" in _fw_win_code,
      "firewall: a refresh of an INACTIVE ufw prints no rule or block count",
      _fw_after_badge[:300])
check("blocks-inactive-note" in _fw_win_code and 'id="blocks-inactive-note"' in _fw_tpl,
      "firewall: ...and the 'a block denies nothing while inactive' note follows the refresh",
      "the note is not toggled")
# The × tooltip listed a group's UFW rule NUMBERS as "ports 3, 7".
# A catalog key with the numbers formatted in (review 1011d: the welded English never translated).
check("t(nums.length > 1 ? 'Remove this rule (rules %s)' : 'Remove this rule (rule %s)')" in _fw_js
      and "(ports %s)" not in _fw_js and "'ports ' + (g.nums" not in _fw_js
      and "esc(_fwDelTitle(g.nums || []))" in _fw_js,
      "firewall: the rule-delete tooltip calls rule numbers rules, not ports",
      "the × tooltip names ufw rule numbers as ports")

# ── a delete removes the rule that was clicked, not whatever now holds its old number ─────────
# ufw numbers are POSITIONS and renumber on every insert/delete; the hourly auto-block inserts its
# denies at 1 and releases them. deleteGroup posted the numbers read when the table was drawn, so
# after one such change a click deleted the neighbouring rule — another game's port, or the deny
# on an attacker's address. It must re-read the rules and find the group again by identity before
# EACH delete, and send that group's current number. Comments are stripped: they name the old way.
_fw_del = re.sub(r"//[^\n]*", "", _between(_fw_js, "function deleteGroup(", "\nfunction "))
check(bool(_fw_del),
      "firewall delete: deleteGroup is where these checks think it is", "not found")
# `next` is a declaration the step-up callback calls (the spinner goes up once the step-up passes).
_fw_next = _between(_fw_del, "function next() {", "/firewall/delete-rule")
check("'/api/remote/' + remoteId + '/firewall')" in _fw_next and "/firewall/delete-rule" in _fw_del,
      "firewall delete: the rules are re-read before EVERY delete, not once",
      "no fresh read between the recursion point and the POST: %r" % _fw_next[:160])
check("x.key === key" in _fw_del,
      "firewall delete: ...and the group is found again by identity, not by position",
      "the clicked group is not re-resolved")
check("num: Math.max.apply(null, g.nums)" in _fw_del and "ordered[" not in _fw_del,
      "firewall delete: ...and the number sent is that group's CURRENT number",
      "a number captured at render time is still what gets deleted")
check("g.protected" in _fw_del,
      "firewall delete: ...and a group that has since become protected is not deleted",
      "the re-read does not look at protected")
# ...and the POST names the rule too, so the SERVER refuses a number that moved in the moment
# between this read and its delete (the auto-block inserts at 1).
check("JSON.stringify({num: Math.max.apply(null, g.nums), key: key})" in _fw_del,
      "firewall delete: the delete request carries the rule's key, not just its position",
      "the server deletes whatever rule the number names by then")
# The × the refresh draws (the only renderer now) hands the identity over, or every click refuses
# with "out of date".
_fw_js_btn = _between(_fw_js, "_da('deleteGroup'", "+ '><i")
check("(g.key || '')]" in _fw_js_btn,
      "firewall delete: the × the refresh draws passes the group's identity", _fw_js_btn[:200])

# ── the backups card must not say "none" about a host it could not read ───────────────────────
# Same family as the firewall page and the cron card: list_game_backups discarded the rc, an
# unreachable host parsed to [], and the card stated the alarming half of the pair — "nothing is
# protecting this server" — about a directory it had never reached. The endpoint reports
# backups_unreadable now, and the card branches on it.
#
# The PANEL backup list next door is deliberately untouched: it reads the panel's own data dir,
# which cannot be unreachable, so an empty list there really does mean none.
_bk_js = (ROOT / "panel" / "static" / "js" / "server_files.js").read_text(encoding="utf-8")
_bk_win = _between(_bk_js, "var tb=document.getElementById('bk-rows');", "// Poll while a backup")
check(bool(_bk_win),
      "backups: the card's empty state is where this check thinks it is",
      "the bk-rows render was not found")
check("d.backups_unreadable" in _bk_win,
      "backups: the card asks whether the listing could be READ before saying there are none",
      "an unreachable host still renders 'No backups yet.'")
check("'No backups yet.'" in _bk_win,
      "backups: ...and still says that for a server that genuinely has none",
      "the real empty case lost its message")
_bk_py = (ROOT / "panel" / "routes" / "panel_backup.py").read_text(encoding="utf-8")
check(_bk_py.count('"backups_unreadable"') == 2,
      "backups: BOTH payloads carry it — the per-server card and the all-servers list",
      "found %d of the 2 places that list backups"
      % _bk_py.count('"backups_unreadable"'))
# ...and BOTH consumers branch on it. The count above is satisfied by a payload nobody reads,
# which is exactly what the all-servers Backups page was: /api/panel/backups reported the third
# state per server and this page rendered "no backups yet" regardless, next to a Files & Config
# card on the same server saying the host had not answered. One fact, two pages, opposite answers.
_bk_js2 = (ROOT / "panel" / "static" / "js" / "remote_manage_backups.js").read_text(encoding="utf-8")
_bk_win2 = _between(_bk_js2, "var table = rows", "var st=g.status")
check(bool(_bk_win2),
      "backups: the all-servers page's empty state is where this check thinks it is",
      "the per-server table render was not found in remote_manage_backups.js")
check("g.backups_unreadable" in _bk_win2,
      "backups: the all-servers page asks whether the listing could be READ before saying none",
      "an unreachable host still renders 'no backups yet' for every server on it")
check(">no backups yet<" in _bk_win2,
      "backups: ...and still says that for a host that genuinely has none (positive control)",
      "the real empty case lost its message")

# ── a safety-copy refusal after a typed passphrase has a way forward ─────────────────────────
# restore_backup decrypts first and writes the safety copy second, so a right passphrase can
# still meet "…Confirm again to restore without one." The passphrase dialog only showed that as
# an error, and pressing Restore re-posted without skip_safety_backup: the same refusal forever,
# during a disaster recovery. It must hand over to _bkAskSkipSafety carrying the typed passphrase.
if not esprima:
    skip("backups: the passphrase dialog hands a safety-copy refusal to the skip dialog",
         "esprima not installed")
else:
    _rb_ast = esprima.parseScript(_bk_js2, {"loc": True}).toDict()
    _rb_fn = next((n for n in _rb_ast["body"] if n.get("type") == "FunctionDeclaration"
                   and (n.get("id") or {}).get("name") == "_bkAskPassphrase"), None)
    _rb_calls = []

    def _rb_walk(n):
        if isinstance(n, dict):
            if n.get("type") == "CallExpression" \
                    and (n.get("callee") or {}).get("name") == "_bkAskSkipSafety":
                _rb_calls.append([(a.get("name") if a.get("type") == "Identifier" else a.get("value"))
                                  for a in (n.get("arguments") or [])])
            for _v in n.values():
                _rb_walk(_v)
        elif isinstance(n, list):
            for _v in n:
                _rb_walk(_v)
    _rb_walk(_rb_fn or {})
    check(_rb_fn is not None, "backups: _bkAskPassphrase() was found in remote_manage_backups.js",
          "renamed? the check below would pass by finding nothing")
    check(any(len(c) >= 2 and c[0] == "name" and c[1] == "val" for c in _rb_calls),
          "backups: the passphrase dialog hands a safety-copy refusal to the skip dialog, "
          "with the passphrase that worked",
          "_bkAskSkipSafety calls in _bkAskPassphrase: %r" % (_rb_calls,))

# ── a schedule change posts only the field that changed ──────────────────────────────────────
# Both schedule controls on each page fire one save, and it posted BOTH fields. Files & Config's
# keep <select> has no option for 9 or 11-30, so a stored keep of 14 left it with no selection and
# .value read '' — which the route takes as "clear the override". Changing only the interval
# therefore reset retention to the global 2, and the next backup deleted twelve archives. The
# route now leaves an absent field alone (smoke), and these pin the two halves in the browser.
_sbk = _js_code_only(_js_function_body(_bk_js, "saveBkSchedule"))
check("JSON.stringify(body)" in _sbk and "keep:kp" not in _sbk
      and "!==_bkShown[f[0]]" in _sbk and "el.value!==''" in _sbk,
      "backups: Files & Config posts only the schedule field that changed, never an empty one",
      "saveBkSchedule still posts {interval, keep} — a change to one resets the other")
_rbk = _js_code_only(_js_function_body(_bk_js, "renderBackups"))
_bks = _js_code_only(_js_function_body(_bk_js, "_bkShow"))
check(_rbk.count("_bkShow(") == 2 and not re.search(r"\b(?:iv|kp)\.value\s*=", _rbk)
      and "createElement('option')" in _bks and "_bkShown[field]=v" in _bks,
      "backups: ...and a stored value with no <option> gets one, so the select is never blank",
      "renderBackups assigns .value directly — a keep of 14 leaves the select with no selection")
_gss = _js_code_only(_js_function_body(_bk_js2, "setGameSchedule"))
# The body is posted as it is, through the card's save counter (_r30c_bkSave, review 1017a) or directly.
check(("JSON.stringify(body)" in _gss or "/schedule',body)" in _gss.replace(" ", ""))
      and "{interval:iv,keep:kp}" not in _gss.replace(" ", ""),
      "backups: the Backups page posts only the schedule field that changed, too",
      "setGameSchedule still posts {interval, keep} — a keep edit resets a 3-day interval")
_gsch = _js_code_only(_js_function_body(_bk_js2, "gameSchedule"))
check("['3','Every 3 days']" in _gsch and "ivOpts.push([ivVal" in _gsch,
      "backups: ...and its interval list offers every value Files & Config does, plus the stored one",
      "a 3-day override renders as 'Default' beside a note saying 'Custom — every 3 days'")
# The two buttons on a backup ROW read the listing too, and panel_backup.py's _find_game_backup iterates
# it — None included. Both answered a 500 with a traceback in the panel log for a host that
# simply did not answer.
check("unreadable" in _between(_bk_py, "def api_panel_backup_game_delete", "def api_panel_backup_game_schedule"),
      "backups: deleting/downloading one distinguishes 'no such backup' from 'no answer'",
      "the delete/download pair still treats an unreadable listing as 'Backup not found.'")
check("return sid, None" in _bk_py,
      "backups: ...and the all-servers worker reports a failed read as unknown, not as empty",
      "its except branch still answers [] for a host it could not reach")
# The delete path is the one that must never act on a listing it does not have.
_bk_cron = (ROOT / "panel" / "ops" / "ssh_manager" / "cron.py").read_text(encoding="utf-8")
# Ended at the NEXT function: `def run_game_backup` moved to game.py, and this window ran from here
# to the end of cron.py, where any later `if backups is None:` satisfied the check.
_hr = _between(_bk_cron, "def _ensure_backup_headroom", "def _backup_shortfall")
check("if backups is None:" in _hr,
      "backups: the prune-to-make-room path refuses a listing it could not read",
      "the one path here that DELETES backups still acts on an unknown listing")

# ── every form control has a name a screen reader can read, and every label a control ─────────
# SonarCloud listed 57 of these across 18 templates (InputWithoutLabelCheck, S6853, S9379, S5256):
# switches announced as "switch, off" with no word of what they switch, a firewall form whose only
# names were placeholders (gone the moment you type), "Groups" and "Account type" written as
# <label> with nothing to label, and key/value tables with no header cell tying a value to its
# name. This is the same four rules, run over every template, so the next one fails here instead of
# waiting for the scanner: a control needs aria-label, aria-labelledby naming ids that exist, a
# wrapping <label> or a <label for> its id; a <label> needs a for= or a control inside it; no
# autofocus (it moves a screen reader past whatever precedes the field — on these pages, the
# error that says why you are looking at the form again); a data table needs a <th>.
#
# Plus the i18n half, which Sonar cannot see. i18n.js translates aria-label, but it skips every
# attribute of a TEXTAREA/CODE/PRE and of anything under data-no-i18n, so an aria-label there
# stays English for good — remote_manage's "Debug report" textarea had exactly that, beside an
# es/fr entry that could never be used. Name those with aria-labelledby, pointing at text the
# walker does reach.
from html.parser import HTMLParser as _A11yHTMLParser                             # noqa: E402

_A11Y_JINJA = re.compile(r"\{#.*?#\}|\{%.*?%\}", re.S)
_A11Y_NAMELESS = {"hidden", "submit", "button", "image", "reset"}
_A11Y_I18N_SKIP = {"script", "style", "textarea", "code", "pre", "noscript"}      # i18n.js SKIP
_A11Y_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
              "source", "track", "wbr"}


class _A11yScan(_A11yHTMLParser):
    """One template's controls, labels, tables and ids, both arms of every {% if %} included."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids, self.label_for, self.problems = set(), set(), []
        self.controls, self.labels, self.tables = [], [], []
        self._labels, self._tables, self._open = [], [], []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        line = self.getpos()[0]
        if a.get("id", "").strip():
            self.ids.add(a["id"].strip())
        if "autofocus" in a:
            self.problems.append("<%s> line %d: autofocus" % (tag, line))
        guarded = (tag in _A11Y_I18N_SKIP or "data-no-i18n" in a
                   or any(g for _, g in self._open))
        if a.get("aria-label", "").strip() and guarded and "{{" not in a["aria-label"]:
            self.problems.append("<%s> line %d: aria-label %r is never translated (i18n.js skips "
                                 "it here) — use aria-labelledby" % (tag, line, a["aria-label"]))
        if tag not in _A11Y_VOID:
            self._open.append((tag, guarded))
        if tag == "label":
            lab = {"line": line, "for": a.get("for", "").strip(), "control": False}
            self.labels.append(lab)
            if lab["for"]:
                self.label_for.add(lab["for"])
            self._labels.append(lab)
        elif tag in ("input", "select", "textarea"):
            if tag == "input" and (a.get("type") or "text").strip().lower() in _A11Y_NAMELESS:
                return
            for lab in self._labels:
                lab["control"] = True
            self.controls.append((tag, line, a, bool(self._labels)))
        elif tag == "table":
            t = {"line": line, "th": False,
                 "layout": a.get("role", "").strip().lower() in ("presentation", "none")}
            self.tables.append(t)
            self._tables.append(t)
        elif tag == "th" and self._tables:
            self._tables[-1]["th"] = True

    def handle_endtag(self, tag):
        for i in range(len(self._open) - 1, -1, -1):
            if self._open[i][0] == tag:
                del self._open[i:]
                break
        if tag == "label" and self._labels:
            self._labels.pop()
        elif tag == "table" and self._tables:
            self._tables.pop()

    def report(self):
        out = list(self.problems)
        for tag, line, a, in_label in self.controls:
            what = "<%s%s> line %d" % (tag, (" #" + a["id"]) if a.get("id") else "", line)
            if a.get("aria-label", "").strip() or in_label:
                continue
            refs = a.get("aria-labelledby", "").split()
            if refs:
                gone = [r for r in refs if "{{" not in r and r not in self.ids]
                if gone:
                    out.append("%s: aria-labelledby names no element: %s" % (what, gone))
                continue
            if not (a.get("id", "").strip() and a["id"].strip() in self.label_for):
                out.append("%s: no label, aria-label or aria-labelledby" % what)
        out += ["<label> line %d: labels no control (no for=, nothing inside)" % lab["line"]
                for lab in self.labels if not lab["for"] and not lab["control"]]
        out += ["<table> line %d: no <th>" % t["line"]
                for t in self.tables if not t["th"] and not t["layout"]]
        return out


def _a11y_scan(src):
    # Jinja comments and tags blanked with their newlines kept, so line numbers stay the file's.
    # A comment has to go: it can say "<head>" or "<label>" in prose.
    p = _A11yScan()
    p.feed(_A11Y_JINJA.sub(lambda m: "\n" * m.group(0).count("\n"), src))
    p.close()
    return p


def _a11y_problems(src):
    return _a11y_scan(src).report()


_a11y_bad = {}
_a11y_seen = 0
for _tpl in sorted(TEMPLATES.glob("*.html")):
    _scan = _a11y_scan(_tpl.read_text(encoding="utf-8"))
    _a11y_seen += len(_scan.controls)
    if _scan.report():
        _a11y_bad[_tpl.name] = _scan.report()
check(_a11y_seen >= 100,
      "templates a11y: the scan finds the form controls it is judging",
      "only %d controls across every template — the parser is reading nothing" % _a11y_seen)
check(not _a11y_bad,
      "templates a11y: every control is named, every label labels something, no autofocus, "
      "every data table has a <th>",
      "; ".join("%s: %s" % (f, " | ".join(v[:3])) for f, v in sorted(_a11y_bad.items())[:4]))
# ...and each rule actually fires. A scanner that returns [] for everything passes the gate above.
_a11y_neg = {
    "unnamed input": '<input type="text" id="x" placeholder="Port">',
    "orphan label": '<label class="form-label">Groups</label><div><input type="checkbox" id="c">'
                    '<label for="c">A</label></div>',
    "autofocus": '<label for="u">User</label><input id="u" autofocus>',
    "headerless table": "<table><tr><td>Hostname</td><td>x</td></tr></table>",
    "labelledby a missing id": '<input type="text" aria-labelledby="nope">',
    "aria-label a textarea never translates": '<textarea aria-label="Debug report"></textarea>',
    "aria-label under data-no-i18n": '<div data-no-i18n><input aria-label="Port"></div>',
    "a Jinja comment hides nothing": '{# <label>x</label> #}<input type="text" id="y">',
}
_a11y_pos = ('<label for="a">A</label><input id="a">'
             '<label>B <input type="checkbox"></label>'
             '<span id="h">H</span><div role="group" aria-labelledby="h">'
             '<input type="checkbox" aria-label="Enabled"></div>'
             '<textarea aria-labelledby="h"></textarea>'
             '<input type="hidden" name="csrf"><input type="submit" value="Go">'
             '<table><tr><th scope="row">Host</th><td>x</td></tr></table>'
             '<table role="presentation"><tr><td>layout</td></tr></table>'
             '{% if x %}<label for="b">B</label>{% endif %}<select id="b"></select>')
check(all(_a11y_problems(_s) for _s in _a11y_neg.values()) and not _a11y_problems(_a11y_pos),
      "templates a11y: ...and each rule fires on a sample of the bug it describes, and not on "
      "the ways this codebase names controls correctly",
      "silent on: %s; flagged a correct sample: %s"
      % ([k for k, s in _a11y_neg.items() if not _a11y_problems(s)], _a11y_problems(_a11y_pos)))

# The OS-updates banner puts each host's update and security counts into innerHTML unescaped.
# The API sends ints (len() and sum() in app.py's _os_update_note), and that was the only thing
# keeping markup out of the sink: SonarCloud's S5696 traced the fetch into box.innerHTML through
# h.count. Number() at the sink makes the banner safe whatever the server's types. The dismissal
# signature (sig) is left raw on purpose — it reaches the page only through _da, which escapes.
_ng_fn = _js_code_only(_js_block_after(
    (ROOT / "panel" / "static" / "js" / "nags.js").read_text(encoding="utf-8"),
    "window.osUpdatesNagCheck = function("))
_ng_r0 = _ng_fn.find("var rows = hosts.map(")
_ng_s0 = _ng_fn.find("var sec = hosts.reduce(")
_ng_rows = _ng_fn[_ng_r0:_ng_fn.find(".join('')", _ng_r0)] if _ng_r0 >= 0 else ""
_ng_sec = _ng_fn[_ng_s0:_ng_r0] if 0 <= _ng_s0 < _ng_r0 else ""
_ng_raw = [m.group(0) for part in (_ng_rows, _ng_sec)
           for m in re.finditer(r"(?<!Number\()h\.(count|security)\b", part)]
check(_ng_rows and _ng_sec and "Number(h.count)" in _ng_rows and "Number(h.security)" in _ng_rows
      and not _ng_raw,
      "os-updates banner: the counts reach its innerHTML only through Number()",
      "raw in the markup: %s" % (_ng_raw or "(could not find the rows/sec builders)"))

# The same shape on the host Security tab: each offender's attempt and ban counts go into the
# top-offenders table's innerHTML unescaped. The server int()-parses them after _F2B_EVENT_RE has
# dropped any fail2ban line carrying markup, in two row builders (system_ops, ssh_manager/hosts),
# and those were the only thing keeping a compromised host's log out of the sink: S5696 traced the
# fetch into el.innerHTML through o.attempts and o.bans. The ip and jails are escapeHtml'd, and
# banned_now and blocked are only tested for truth, so the two counts are the whole of it.
_tip_fn = _js_code_only(_js_block_after(
    (ROOT / "panel" / "static" / "js" / "remote_manage.js").read_text(encoding="utf-8"),
    "var rows=ips.map(function(o,i)"))
_tip_raw = re.findall(r"(?<!Number\()o\.(?:attempts|bans)\b", _tip_fn or "")
check(_tip_fn and "Number(o.attempts)" in _tip_fn and "Number(o.bans)" in _tip_fn and not _tip_raw,
      "fail2ban top offenders: the attempt and ban counts reach innerHTML only through Number()",
      "raw in the markup: %s" % (_tip_raw or "(could not find the rows builder)"))


# An uninstall that left a firewall rule open answers warn=true (manage_servers._index_reply), and
# the page shows it as a warning. It always toasted green 'success', so "rule still open" read as
# a clean uninstall.
_un_fn = _js_code_only(_js_block_after(
    (ROOT / "panel" / "static" / "js" / "manage_servers.js").read_text(encoding="utf-8"),
    "function doUninstall(id, name, btn)"))
check(_un_fn and "d.warn ? 'warning' : 'success'" in _un_fn,
      "uninstall: a reply with warn=true is toasted as a warning, not a green success",
      (_un_fn or "(could not find doUninstall)")[:200])


# SonarCloud javascript:S9383 (PR #369): the post-restart update-log read ended in .then(finish), so
# a finish that threw was an unhandled rejection and the "Restarting…" line stayed up for good.
# The post-restart read is now the ONE status read (the watcher polls the log, which already carries
# boot_id, so the log is not read again): finish is reached through `.then(function(s){ finish(s,
# l); })`, and the same rule holds for it.
_ul_src = _js_code_only((ROOT / "panel" / "static" / "js" / "remote_manage_host.js").read_text(encoding="utf-8"))
_ul_at = _ul_src.find("fetch(MOUNT+'/api/panel/update-status')",
                      _ul_src.find("function rmhReadRestartedStatus"))
_ul_fin = _ul_src.find(".then(function(s){ finish(s, l); })", _ul_at) if _ul_at >= 0 else -1
# From .then(finish) to the next ';' — the statement's end when nothing handles finish failing.
_ul_end = _ul_fin + len(".then(function(s){ finish(s, l); })")
_ul_after = _ul_src[_ul_end:_ul_src.find(";", _ul_end)] if _ul_fin >= 0 else ""
check(_ul_fin >= 0 and ".catch(" in _ul_after,
      "panel update: the post-restart status read handles a failure AFTER finish, not only before it",
      _ul_after[:160] or "(could not find the post-restart status read)")


# ── every promise chain statement ends in a rejection handler ─────────────────────────────────
# SonarCloud javascript:S9383, file-wide. The one-site check above caught one chain; 34 more sat
# in panel/static/js: .catch(h).finally(cleanup) (a cleanup that throws is unhandled), .catch(h).then(c)
# (the same, for c), and chains with no handler at all — uploadFiles left "Checking N file(s)…" on
# screen for good when its conflict step threw, and _walkEntry's Promise.all(...).then(resolve)
# left a whole dropped folder pending when one sub-walk rejected.
#
# A chain STATEMENT (its value thrown away) must end in .catch(...) or a two-argument .then(ok, err),
# or be marked `void` — the form for a call to a helper whose own chain already ends in a catch.
# Read from the AST, so a chain that spans lines, or a `.catch(` in a comment, is judged by what
# the code does. Two parts: chains rooted at fetch / Promise.x / navigator.clipboard.x anywhere,
# and bare calls to a function in the SAME file that returns a promise (found by following its own
# `return`s, so tsRefresh -> tsApi -> fetch is found without a list to keep up to date).
def _pc_member_name(node):
    return ((node.get("property") or {}).get("name")
            if node.get("type") == "MemberExpression" and not node.get("computed") else None)


def _pc_chain_root(node):
    """The innermost call of a().b().c() — the call the chain starts from."""
    while (node.get("type") == "CallExpression"
           and (node.get("callee") or {}).get("type") == "MemberExpression"
           and ((node.get("callee") or {}).get("object") or {}).get("type") in ("CallExpression",
                                                                                 "NewExpression")):
        node = node["callee"]["object"]
    return node


def _pc_is_promise(node, helpers):
    """Whether an expression's value is a promise: a chain rooted at fetch(...), window.fetch(...),
    Promise.x(...), new Promise(...), navigator.clipboard.x(...) or a call to a known helper."""
    if node.get("type") == "ConditionalExpression":
        return _pc_is_promise(node.get("consequent") or {}, helpers) or \
            _pc_is_promise(node.get("alternate") or {}, helpers)
    if node.get("type") == "LogicalExpression":
        return _pc_is_promise(node.get("right") or {}, helpers)
    if node.get("type") not in ("CallExpression", "NewExpression"):
        return False
    root = _pc_chain_root(node)
    callee = root.get("callee") or {}
    if root.get("type") == "NewExpression":
        return callee.get("type") == "Identifier" and callee.get("name") == "Promise"
    if callee.get("type") == "Identifier":
        return callee.get("name") == "fetch" or callee.get("name") in helpers
    obj = callee.get("object") or {}
    if obj.get("type") == "Identifier" and obj.get("name") == "Promise":
        return True
    if obj.get("type") == "Identifier" and obj.get("name") == "window":
        return _pc_member_name(callee) == "fetch" or _pc_member_name(callee) in helpers
    return ((obj.get("object") or {}).get("name") == "navigator"
            and _pc_member_name(obj) == "clipboard")


def _pc_handled(node):
    if node.get("type") == "UnaryExpression" and node.get("operator") == "void":
        return True
    if node.get("type") != "CallExpression":
        return False
    last = _pc_member_name(node.get("callee") or {})
    return last == "catch" or (last == "then" and len(node.get("arguments") or []) >= 2)


def _pc_own_returns(fn):
    """The argument of every `return` in fn's own body — not in the callbacks nested inside it."""
    if fn.get("type") == "ArrowFunctionExpression" and fn.get("expression"):
        return [fn.get("body") or {}]
    out = []

    def walk(n):
        if isinstance(n, list):
            for v in n:
                walk(v)
        elif isinstance(n, dict):
            if n.get("type") in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
                return
            if n.get("type") == "ReturnStatement" and n.get("argument"):
                out.append(n["argument"])
            for v in n.values():
                walk(v)
    walk(fn.get("body"))
    return out


def _pc_named_functions(tree):
    """(name, function node) for `function f`, `var f = function`, and `x.f = function`."""
    out = []

    def walk(n):
        if isinstance(n, list):
            for v in n:
                walk(v)
            return
        if not isinstance(n, dict):
            return
        t = n.get("type")
        if t == "FunctionDeclaration" and n.get("id"):
            out.append((n["id"].get("name"), n))
        elif t == "VariableDeclarator" and (n.get("init") or {}).get("type") in (
                "FunctionExpression", "ArrowFunctionExpression"):
            out.append(((n.get("id") or {}).get("name"), n["init"]))
        elif t == "AssignmentExpression" and (n.get("right") or {}).get("type") in (
                "FunctionExpression", "ArrowFunctionExpression"):
            left = n.get("left") or {}
            out.append((left.get("name") if left.get("type") == "Identifier" else _pc_member_name(left),
                        n["right"]))
        for v in n.values():
            walk(v)
    walk(tree)
    return [(name, fn) for name, fn in out if name]


def _pc_statements(tree):
    """Every ExpressionStatement's value-carrying expressions, with its line."""
    out = []

    def walk(n):
        if isinstance(n, list):
            for v in n:
                walk(v)
            return
        if not isinstance(n, dict):
            return
        if n.get("type") == "ExpressionStatement":
            e = n.get("expression") or {}
            line = ((n.get("loc") or {}).get("start") or {}).get("line")
            for x in (e.get("expressions") or [] if e.get("type") == "SequenceExpression" else [e]):
                out.append((line, x))
        for v in n.values():
            walk(v)
    walk(tree)
    return out


if not esprima:
    skip("panel/static/js: every promise chain statement ends in .catch / .then(ok, err) / void",
         "esprima not installed")
else:
    _pc_seen, _pc_helpers_seen, _pc_bare = 0, set(), []
    for _p in sorted((ROOT / "panel" / "static" / "js").glob("*.js")):
        try:
            _pc_tree = esprima.parseScript(_p.read_text(encoding="utf-8"), {"loc": True}).toDict()
        except Exception:
            continue      # the parse gate above is what reports an unparseable file
        _pc_fns = _pc_named_functions(_pc_tree)
        _pc_helpers, _grew = set(), True
        while _grew:      # to a fixed point: a helper that returns another helper's chain is one too
            _grew = False
            for _name, _fn in _pc_fns:
                if _name not in _pc_helpers and any(_pc_is_promise(_r, _pc_helpers)
                                                    for _r in _pc_own_returns(_fn)):
                    _pc_helpers.add(_name)
                    _grew = True
        _pc_helpers.discard("fetch")      # panel.js wraps window.fetch: fetch is judged on its own
        _pc_helpers_seen |= _pc_helpers
        for _line, _e in _pc_statements(_pc_tree):
            if _pc_is_promise(_e, set()):
                _pc_seen += 1
            if _pc_is_promise(_e, _pc_helpers) and not _pc_handled(_e):
                _root = _pc_chain_root(_e) if _e.get("type") == "CallExpression" else _e
                _c = _root.get("callee") or {}
                _obj = _c.get("object") or {}
                _what = _c.get("name") or ("%s.%s" % (_obj.get("name") or _pc_member_name(_obj),
                                                      _pc_member_name(_c)) if _pc_member_name(_c)
                                           else _e.get("type"))
                _pc_bare.append("%s:%s (%s)" % (_p.name, _line, _what))
    # Positive controls: the walk saw chains to judge, and the helper search follows returns.
    check(_pc_seen >= 20, "sweep: the promise-chain scan found fetch/Promise/clipboard chains",
          "found %d chain statements — the check below judged nothing" % _pc_seen)
    check({"tsApi", "tsRefresh", "_bkRestore"} <= _pc_helpers_seen,
          "sweep: the promise-chain scan finds helpers that return a chain (tsRefresh, _bkRestore)",
          "found %s" % sorted(_pc_helpers_seen))
    check(not _pc_bare,
          "panel/static/js: every promise chain statement ends in .catch / .then(ok, err) / void",
          "%d with no rejection handler: %s" % (len(_pc_bare), "; ".join(_pc_bare[:8])))


# ── pollers stop when there is nothing left to poll for, and the update watcher polls cheaply ────
# DRIVEN, in Node with a stub DOM, fetch and timers (the files are loaded whole, as the page does):
#   * watchInstall / watchBootstrap: when the row or card was gone, the tick returned and left its
#     interval running — a status request every 2.5s / 3s for the life of the page;
#   * watchPanelRestart polled /api/panel/update-status every 1.5s for the whole update, and each
#     one could be a full status check: a `git fetch` of the ref install.sh fetches (a lost race on
#     its lock aborted the update) plus anonymous GitHub requests (60 an hour, gone in ~90s). It
#     now polls the update log, which carries boot_id, and reads the status ONCE, after the restart.
# Without Node the same properties are checked on the source (never skipped: a skip fails CI).
_NODE_HARNESS = r"""
const vm = require('vm'), fs = require('fs');
function mkEl(){ return {style:{}, className:'', innerHTML:'', textContent:'', disabled:false, dataset:{},
  children:[], appendChild(c){ this.children.push(c); return c; }, setAttribute(){}, getAttribute(){ return null; },
  classList:{add(){}, remove(){}, toggle(){}}, querySelector(){ return null; }, querySelectorAll(){ return []; },
  addEventListener(){}}; }
function load(file){
  const t = {next:1, live:{}, cleared:[]}, fetched = [], els = {};
  const ctx = {console, Promise, JSON, Date, Math, String, Number, Array, Object, RegExp, Error,
    encodeURIComponent, parseInt, isNaN, MOUNT:'', REMOTE_ID:1, fetched, els, t,
    setInterval(fn){ const id = t.next++; t.live[id] = fn; return id; },
    clearInterval(id){ t.cleared.push(id); delete t.live[id]; },
    setTimeout(){ return 0; }, clearTimeout(){}, pollWhenVisible(){ return 0; },
    // window IS this context: a page script's window.addEventListener('pageshow', …) lands here.
    addEventListener(){},
    escapeHtml: s => String(s), toast(){}, confirmDialog(){},
    // i18n.js's tf/tfHtml (not `t`: that name is this harness's timer table)
    tf: (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => (v && k in v) ? String(v[k]) : m),
    tfHtml: (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => (v && k in v) ? (v[k] && v[k].html !== undefined ? v[k].html : String(v[k])) : m),
    location:{reload(){ ctx.reloaded = true; }},
    respond: () => ({ok:true, json:() => ({})}),
    fetch(url){ fetched.push(String(url)); try { return Promise.resolve(ctx.respond(String(url))); }
                catch(e){ return Promise.reject(e); } },
    document:{getElementById: id => els[id] || null, querySelector: () => null,
      querySelectorAll: () => [], addEventListener(){}, createElement: () => mkEl(),
      createTextNode: s => ({textContent:s}), hidden:false, body: mkEl()}};
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(file, 'utf8'), ctx, {filename: file});
  return ctx;
}
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r)); };
(async () => {
  const root = process.argv[2], out = {};
  // watchInstall: the row is gone.
  let c = load(root + '/panel/static/js/manage_servers.js');
  c.respond = () => ({ok:true, json:() => ({status:'running', percent:10, elapsed:1})});
  c.watchInstall('7'); await flush();
  out.install_gone = {timers: Object.keys(c._instTimers).length, live: Object.keys(c.t.live).length};
  c = load(root + '/panel/static/js/manage_servers.js');
  c.respond = () => ({ok:true, json:() => ({status:'running', percent:10, elapsed:1})});
  c.els['install-row-8'] = mkEl();
  c.watchInstall('8'); await flush();
  out.install_there = {timers: Object.keys(c._instTimers).length, live: Object.keys(c.t.live).length};
  // watchBootstrap: the card is gone.
  c = load(root + '/panel/static/js/manage_remotes.js');
  c.respond = () => ({ok:true, json:() => ({status:'running', step_name:'x', percent:5, elapsed:1})});
  c.watchBootstrap('3'); await flush();
  out.boot_gone = {timers: Object.keys(c._bsTimers).length, live: Object.keys(c.t.live).length};
  c = load(root + '/panel/static/js/manage_remotes.js');
  c.respond = () => ({ok:true, json:() => ({status:'running', step_name:'x', percent:5, elapsed:1})});
  c.els['bootstrap-card-4'] = mkEl();
  c.watchBootstrap('4'); await flush();
  out.boot_there = {timers: Object.keys(c._bsTimers).length, live: Object.keys(c.t.live).length};
  // watchPanelRestart: same process for 5 ticks, then down for one, then a new one.
  c = load(root + '/panel/static/js/remote_manage_host.js');
  let boot = 'B1', down = false;
  c.respond = url => {
    if (url.indexOf('/api/panel/update-log') >= 0) {
      if (down) throw new Error('connection refused');
      return {ok:true, json:() => ({lines:['[2/6] x'], finished:false, outcome:'running', boot_id: boot})};
    }
    if (url.indexOf('/api/panel/update-status') >= 0)
      return {ok:true, json:() => ({current_sha:'bbbbbbb', branch:'main', boot_id: boot})};
    return {ok:true, json:() => ({})};
  };
  c.fetched.length = 0;
  const msg = mkEl();
  c.watchPanelRestart('B1', msg, 'Update complete', {current_sha:'aaaaaaa', branch:'main'}, '');
  const tick = async () => { for (const fn of Object.values(c.t.live)) fn(); await flush(); };
  for (let i = 0; i < 5; i++) await tick();
  const st = () => c.fetched.filter(u => u.indexOf('/api/panel/update-status') >= 0).length;
  out.restart = {status_while_running: st(), log_polls: c.fetched.length};
  down = true; await tick();
  out.restart.restarting_shown = /Restarting the panel/.test(msg.innerHTML);
  out.restart.status_while_down = st();
  down = false; boot = 'B2'; await tick();
  out.restart.status_after_flip = st();
  out.restart.done = /Update complete/.test(msg.innerHTML) && Object.keys(c.t.live).length === 0;
  console.log(JSON.stringify(out));
})().catch(e => { console.log(JSON.stringify({error: String(e && e.stack || e)})); });
"""
import os as _os_ta  # noqa: E402
import shutil as _sh_ta  # noqa: E402
import subprocess as _sp_ta  # nosec B404 - runs node on the suite's own harness  # noqa: E402
import tempfile as _tf_ta  # noqa: E402
_node = _sh_ta.which("node")
if _node:
    with _tf_ta.NamedTemporaryFile("w", suffix=".js", delete=False) as _nh:
        _nh.write(_NODE_HARNESS)
    try:
        _nr = _sp_ta.run([_node, _nh.name, str(ROOT)], capture_output=True, text=True, timeout=60)
    finally:
        _os_ta.unlink(_nh.name)
    try:
        _nres = json.loads((_nr.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        _nres = {"error": (_nr.stdout + _nr.stderr)[-600:]}
    check("error" not in _nres, "js (node): the poller harness ran", repr(_nres)[:600])
    check(_nres.get("install_gone") == {"timers": 0, "live": 0}
          and _nres.get("install_there") == {"timers": 1, "live": 1},
          "js (node): watchInstall stops its interval when the install row is gone (and keeps it "
          "while the row is there)", repr((_nres.get("install_gone"), _nres.get("install_there"))))
    check(_nres.get("boot_gone") == {"timers": 0, "live": 0}
          and _nres.get("boot_there") == {"timers": 1, "live": 1},
          "js (node): watchBootstrap stops its interval when the bootstrap card is gone (and keeps it "
          "while the card is there)", repr((_nres.get("boot_gone"), _nres.get("boot_there"))))
    _nrs = _nres.get("restart") or {}
    check(_nrs.get("status_while_running") == 0 and _nrs.get("log_polls", 0) >= 5
          and _nrs.get("status_while_down") == 0 and _nrs.get("restarting_shown") is True,
          "js (node): the update watcher polls only the update log while the update runs — never the "
          "status check that fetches from git and GitHub — and says 'Restarting' while it is down",
          repr(_nrs))
    check(_nrs.get("status_after_flip") == 1 and _nrs.get("done") is True,
          "js (node): ...and reads the status exactly once, after boot_id flips, to judge the outcome",
          repr(_nrs))
else:
    _ms_src = (ROOT / "panel" / "static" / "js" / "manage_servers.js").read_text(encoding="utf-8")
    _mr_src = (ROOT / "panel" / "static" / "js" / "manage_remotes.js").read_text(encoding="utf-8")
    check("if (!row) { stopInstall(id); return; }" in _ms_src,
          "js (no node): watchInstall stops its interval when the install row is gone", "")
    check("if (!card) { stopWatch(remoteId); return; }" in _mr_src,
          "js (no node): watchBootstrap stops its interval when the bootstrap card is gone", "")
    _wpr2 = _js_code_only(_js_function_body(_rh, "watchPanelRestart"))
    _wpr2_iv = _wpr2[_wpr2.index("setInterval("):]
    _wpr2_flip = _wpr2_iv[_wpr2_iv.index("l.boot_id!==beforeBoot"):]
    # The read itself is rmhReadRestartedStatus; the watcher calls it once, after the flip.
    _rrs2 = _js_code_only(_js_function_body(_rh, "rmhReadRestartedStatus"))
    check("/api/panel/update-status" not in _wpr2 and _wpr2_iv.count("rmhReadRestartedStatus(") == 1
          and "rmhReadRestartedStatus(" in _wpr2_flip
          and _rrs2.count("/api/panel/update-status") == 1,
          "js (no node): the update watcher reads the status only after boot_id flips", _wpr2_iv[:300])

# ── the file browser's Rename, driven: open, edit, submit, error ─────────────────────────────────
# The row's Rename control opens a field in the row with the name's stem selected; Enter or the
# Rename button sends it, Escape or Cancel puts the row back, a refusal stays under the field, and
# on success the list refreshes and the editor follows the file. DRIVEN in Node, with panel.js's
# REAL dispatcher and server_files.js loaded whole into a small DOM (the field's keys and buttons
# reach their handlers through data-action / data-on exactly as in the page), fetch scripted. The
# real browser walk is tools/js_coverage (flows.py, files_rename), which also measures it at 375px.
_RENAME_HARNESS = r"""
const vm = require('vm'), fs = require('fs');
// A small DOM: enough of Element for the file browser and the page's real dispatcher (panel.js).
const kebab = s => s.replace(/[A-Z]/g, c => '-' + c.toLowerCase());
const TOKEN = /(#[\w-]+)|(\.[\w-]+)|\[([\w-]+)(?:(\*?=)["']?([^"'\]]*)["']?)?\]/g;
function matchOne(el, sel){
  if (!el || !el.attrs) return false;
  const tag = /^[a-zA-Z]+/.exec(sel);
  if (tag && el.tagName !== tag[0].toUpperCase()) return false;
  let m, n = 0; TOKEN.lastIndex = 0;
  while ((m = TOKEN.exec(sel))) {
    n += m[0].length;
    if (m[1] && el.attrs.id !== m[1].slice(1)) return false;
    if (m[2] && (' ' + (el.attrs['class'] || '') + ' ').indexOf(' ' + m[2].slice(1) + ' ') < 0) return false;
    if (m[3]) {
      const v = el.attrs[m[3]];
      if (v === undefined) return false;
      if (m[4] === '=' && v !== m[5]) return false;
      if (m[4] === '*=' && v.indexOf(m[5]) < 0) return false;
    }
  }
  return n + (tag ? tag[0].length : 0) === sel.length;
}
function matches(el, sel){
  return sel.split(',').some(s => {
    const parts = s.trim().split(/\s+/);
    if (!matchOne(el, parts[parts.length - 1])) return false;
    let i = parts.length - 2;
    for (let a = el.parentNode; a && i >= 0; a = a.parentNode) if (matchOne(a, parts[i])) i--;
    return i < 0;
  });
}
class El {
  constructor(tag, doc){
    this.tagName = String(tag).toUpperCase(); this.ownerDocument = doc || this; this.children = [];
    this.parentNode = null; this.style = {}; this.attrs = {}; this._text = ''; this._html = '';
    this.value = ''; this.disabled = false; this.listeners = {}; this.selectionStart = null;
    this.selectionEnd = null; this.type = ''; this.href = '';
    const self = this;
    this.dataset = new Proxy({}, {
      set(t, k, v){ self.attrs['data-' + kebab(String(k))] = String(v); return true; },
      get(t, k){ return self.attrs['data-' + kebab(String(k))]; },
      has(t, k){ return ('data-' + kebab(String(k))) in self.attrs; }});
    const cls = () => (self.attrs['class'] || '').split(/\s+/).filter(Boolean);
    this.classList = {
      add(...c){ self.attrs['class'] = Array.from(new Set(cls().concat(c))).join(' '); },
      remove(...c){ self.attrs['class'] = cls().filter(x => c.indexOf(x) < 0).join(' '); },
      contains(c){ return cls().indexOf(c) >= 0; },
      toggle(c, on){ (on === undefined ? !this.contains(c) : on) ? this.add(c) : this.remove(c); }};
  }
  get className(){ return this.attrs['class'] || ''; }
  set className(v){ this.attrs['class'] = String(v); }
  get id(){ return this.attrs.id || ''; }
  set id(v){ this.attrs.id = String(v); }
  get title(){ return this.attrs.title || ''; }
  set title(v){ this.attrs.title = String(v); }
  get firstElementChild(){ return this.children[0] || null; }
  // Enough Node for i18n.js's walk and its MutationObserver (only fed when one observes).
  get nodeType(){ return this.tagName === '#TEXT' ? 3 : this.tagName === '#DOCUMENT' ? 9 : 1; }
  get nodeValue(){ return this._text; }
  set nodeValue(v){ this._text = String(v); }
  get firstChild(){ return this.children[0] || null; }
  get nextSibling(){
    const p = this.parentNode; return p ? p.children[p.children.indexOf(this) + 1] || null : null;
  }
  get isConnected(){
    for (let e = this; e; e = e.parentNode) if (e === this.ownerDocument) return true;
    return false;
  }
  _notify(rec){ (this.ownerDocument._observers || []).forEach(o => o.take(rec)); }
  get textContent(){ return this._text + this.children.map(c => c.textContent).join(''); }
  // Under the translator (a load with a catalog), as a browser does: the text becomes ONE new text
  // node, which the observer hears added. Page scripts write English and leave the language to it.
  set textContent(v){
    this._clear();
    if (!this.ownerDocument._observers || this.tagName === '#TEXT' || v === '' || v == null) { this._text = String(v == null ? '' : v); return; }
    const t = new El('#TEXT', this.ownerDocument); t._text = String(v); this.appendChild(t);
  }
  get innerHTML(){ return this._html; }
  set innerHTML(v){ this._clear(); this._html = String(v); }
  _clear(){ this.children.forEach(c => { c.parentNode = null; }); this.children = []; this._text = ''; this._html = ''; }
  appendChild(c){
    if (c.parentNode) c.remove(); c.parentNode = this; this.children.push(c);
    if (this.isConnected) this._notify({type: 'childList', target: this, addedNodes: [c]});
    return c;
  }
  insertAdjacentHTML(){}
  insertBefore(c, ref){
    if (!ref) return this.appendChild(c);
    if (c.parentNode) c.remove(); c.parentNode = this;
    this.children.splice(this.children.indexOf(ref), 0, c);
    if (this.isConnected) this._notify({type: 'childList', target: this, addedNodes: [c]});
    return c;
  }
  remove(){ if (this.parentNode) { const a = this.parentNode.children; a.splice(a.indexOf(this), 1); this.parentNode = null; } }
  setAttribute(k, v){
    this.attrs[k] = String(v);
    if (this.isConnected) this._notify({type: 'attributes', target: this, attributeName: k});
  }
  getAttribute(k){ return k in this.attrs ? this.attrs[k] : null; }
  hasAttribute(k){ return k in this.attrs; }
  removeAttribute(k){ delete this.attrs[k]; }
  matches(sel){ return matches(this, sel); }
  closest(sel){ for (let e = this; e && e.attrs; e = e.parentNode) if (e.matches(sel)) return e; return null; }
  querySelectorAll(sel){ const out = []; const walk = e => e.children.forEach(c => { if (c.matches(sel)) out.push(c); walk(c); }); walk(this); return out; }
  querySelector(sel){ return this.querySelectorAll(sel)[0] || null; }
  addEventListener(t, fn){ (this.listeners[t] = this.listeners[t] || []).push(fn); }
  removeEventListener(){}
  focus(){ this.ownerDocument.activeElement = this; }
  blur(){}
  click(){ return fire(this, 'click'); }
  setSelectionRange(a, b){ this.selectionStart = a; this.selectionEnd = b; }
  getBoundingClientRect(){ return {top: 0, left: 0, width: 0, height: 0, right: 0, bottom: 0}; }
}
// An event that bubbles from `target` to the document, as the browser's does.
function fire(target, type, init){
  const ev = Object.assign({type, target, bubbles: true, cancelable: true, defaultPrevented: false,
    _stop: false, preventDefault(){ this.defaultPrevented = true; }, stopPropagation(){ this._stop = true; }}, init || {});
  for (let n = target; n; n = n.parentNode) {
    (n.listeners[type] || []).slice().forEach(fn => fn.call(n, ev));
    if (ev._stop) break;
  }
  return ev;
}
function page(){
  const doc = new El('#document');
  doc.attrs = {};
  doc.body = doc.appendChild(new El('body', doc));
  doc.createElement = tag => new El(tag, doc);
  doc.createTextNode = s => { const t = new El('#text', doc); t._text = String(s); return t; };
  doc.getElementById = id => doc.querySelector('#' + id);
  doc.activeElement = null; doc.hidden = false; doc.visibilityState = 'visible';
  const card = doc.body.appendChild(new El('div', doc)); card.id = 'file-browser';
  for (const id of ['breadcrumb', 'upload-dest', 'file-list', 'upload-status', 'editor-path',
                    'editor-download', 'file-save-msg', 'editor-wrap', 'editor-empty', 'editor',
                    'editor-gutter']) {
    const e = card.appendChild(new El(id === 'editor' ? 'textarea' : 'div', doc)); e.id = id;
  }
  return doc;
}
const flush = async () => { for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r)); };
// `catalog`: load i18n.js first, in Spanish with that catalog, and give it a MutationObserver that
// hears what the page's own does — nodes added under the body, and the attributes it filters on.
function load(root, respond, catalog){
  const doc = page(), fetched = [], toasts = [];
  const ctx = {console, Promise, JSON, Date, Math, String, Number, Array, Object, RegExp, Error, Set,
    Map, Proxy, Headers, encodeURIComponent, decodeURIComponent, parseInt, parseFloat, isNaN, Symbol,
    MOUNT: '', serverId: 7, SERVER_NAME: 'srv', document: doc, fetched, toasts, CSRF: 't',
    SIGNED_IN: true, CSS: {escape: s => String(s)},
    // What server_files.html renders for a superadmin (auth.files_access): every section, every control.
    SF_CAN: {view: true, edit: true, manage: true, dl: true, rm: true, su: true, bk: true, page: true, mods: true, alert: true},
    escapeHtml: s => String(s == null ? '' : s).replace(/[&<>"']/g, ch => '&#' + ch.charCodeAt(0) + ';'),
    navigator: {clipboard: {writeText: () => Promise.resolve()}},
    location: {href: 'http://x/server/7/files', pathname: '/server/7/files', search: '', hash: ''},
    setTimeout: () => 0, clearTimeout(){}, setInterval: () => 0, clearInterval(){},
    matchMedia: () => ({matches: false, addEventListener(){}}), addEventListener(){},
    removeEventListener(){},
    fetch(url, opts){
      fetched.push({url: String(url), method: (opts && opts.method) || 'GET', body: opts && opts.body});
      const r = respond(String(url));
      if (r instanceof Error) return Promise.reject(r);
      return Promise.resolve({ok: true, status: 200, headers: {get: () => null},
                              json: () => Promise.resolve(r)});
    }};
  ctx.window = ctx;
  if (catalog) {
    doc._observers = [];
    ctx.I18N = catalog; ctx.LANG = 'es';
    ctx.MutationObserver = class {
      constructor(cb){ this.cb = cb; }
      observe(root, o){ this.filter = o.attributeFilter; doc._observers.push(this); }
      take(rec){
        const heard = rec.type !== 'attributes' || this.filter.indexOf(rec.attributeName) >= 0;
        if (heard) this.cb([rec]);
      }
      disconnect(){}
    };
  }
  vm.createContext(ctx);
  for (const f of (catalog ? ['i18n.js'] : []).concat(['panel.js', 'server_files.js']))
    vm.runInContext(fs.readFileSync(root + '/panel/static/js/' + f, 'utf8'), ctx, {filename: f});
  ctx.toast = (m, k) => toasts.push([m, k]);
  return ctx;
}
const ENTRY = (name, dir, prot) => ({name: name, is_dir: dir, size: dir ? 0 : 5, protected: prot});
(async () => {
  process.on('unhandledRejection', () => {});
  const root = process.argv[2], out = {};
  const S = {listing: [ENTRY('maps', true, false), ENTRY('lgsm', true, true),
                       ENTRY('notes.txt', false, false)], reply: {success: true, message: 'Renamed'}};
  const c = load(root, url => url.indexOf('/browse?') >= 0 ? {path: '', entries: S.listing}
    : url.indexOf('/rename-path') >= 0 ? S.reply : url.indexOf('/file?') >= 0 ? {content: 'x'} : {});
  await flush();
  const doc = c.document, list = doc.getElementById('file-list');
  const row = p => list.querySelector('[data-path="' + p + '"]');
  const btn = p => row(p) && row(p).querySelector('[data-action="rename"]');
  const box = () => list.querySelector('.fb-rename');
  const field = () => list.querySelector('.fb-rename input');
  const err = () => list.querySelector('.fb-rename-err');
  const key = (el, k) => fire(el, 'keydown', {key: k});
  const posts = () => c.fetched.filter(f => f.url.indexOf('/rename-path') >= 0);
  const count = part => c.fetched.filter(f => f.url.indexOf(part) >= 0).length;
  const lastBody = () => { const p = posts(); return p.length ? JSON.parse(p[p.length - 1].body) : null; };
  out.rename_on = list.querySelectorAll('[data-action="rename"]').map(b => b.closest('[data-path]').dataset.path);
  out.name_pre = row('notes.txt') ? row('notes.txt').children[0].innerHTML : null;
  // Open: the stem is selected, the field has focus, and the row's own parts are hidden.
  if (btn('notes.txt')) btn('notes.txt').click();
  const f1 = field();
  out.open = {value: f1 && f1.value, sel: f1 && [f1.selectionStart, f1.selectionEnd],
              focused: !!f1 && doc.activeElement === f1, files_opened: count('/file?'),
              hidden: !!f1 && row('notes.txt').classList.contains('fb-renaming')};
  if (f1) f1.click();
  if (f1) row('notes.txt').click();
  out.click_in_field_opens = count('/file?');
  // Escape puts the row back and sends nothing.
  if (f1) key(f1, 'Escape');
  out.escape = {open: !!box(), sent: posts().length, focus_back: doc.activeElement === btn('notes.txt'),
                shown: !row('notes.txt').classList.contains('fb-renaming')
                  && row('notes.txt').children.length === 2};
  if (box()) key(field(), 'Escape');
  if (btn('maps')) btn('maps').click();
  out.folder_sel = field() ? [field().selectionStart, field().selectionEnd, field().value] : null;
  if (field()) key(field(), 'Escape');
  out.stems = ['pack.tar.gz', '.bashrc', 'Makefile', 'a.b.cfg', 'server.cfg ', ' a.txt', 'a.cfg\u00a0']
    .map(n => c._renameStemEnd(n, false));
  // The delete and folder-download dialogs name the path quoted, with its spaces kept.
  const realCD = c.confirmDialog, asked = [];
  c.confirmDialog = o => asked.push(o);
  c.deletePath('dup2/server.cfg ', false);
  c.confirmFolderDownload('maps  old ', '/dl');
  c.deletePath('h/c/ lead.txt', false);
  c.confirmDialog = realCD;
  out.path_dialogs = asked.map(o => {
    const code = o.bodyNode ? o.bodyNode.children.find(e => e.tagName === 'CODE') : null;
    const held = code ? code.children.filter(e => e.style.whiteSpace === 'nowrap').map(e => e.textContent) : [];
    return code ? [code.textContent, code.style.whiteSpace, 'data-no-i18n' in code.attrs, o.bodyText === undefined, held]
                : null;
  });
  // A refusal shows under the field, which stays open and editable — and no toast.
  if (btn('notes.txt')) btn('notes.txt').click();
  S.reply = {success: false, conflict: true, message: 'TAKEN-MESSAGE'};
  if (field()) { field().value = 'maps'; key(field(), 'Enter'); }
  await flush();
  out.refused = {body: lastBody(), err: err() && err().textContent,
                 err_shown: !!err() && err().style.display === '', open: !!box(),
                 editable: !!field() && !field().disabled, toasts: c.toasts.length};
  // An empty name is refused here; an unchanged one just closes; neither is sent.
  const n0 = posts().length;
  if (field()) { field().value = '   '; key(field(), 'Enter'); }
  await flush();
  out.empty = {sent: posts().length - n0, err: err() && err().textContent};
  if (field()) { field().value = 'notes.txt'; key(field(), 'Enter'); }
  await flush();
  out.unchanged = {sent: posts().length - n0, open: !!box()};
  // The panel cannot be reached.
  if (btn('notes.txt')) btn('notes.txt').click();
  S.reply = new Error('offline');
  if (field()) field().value = 'x.txt';
  const sb = list.querySelector('[data-action="submitRename"]');
  if (sb) sb.click();
  await flush();
  out.offline = {err: err() && err().textContent, open: !!box()};
  if (field()) key(field(), 'Escape');
  // Success, with the file open in the editor: the list refreshes, and the editor follows.
  row('notes.txt').click(); await flush();
  out.editing = c.curFile;
  S.reply = {success: true, message: 'Renamed'};
  S.listing = [ENTRY('maps', true, false), ENTRY('lgsm', true, true), ENTRY('renamed.txt', false, false)];
  if (btn('notes.txt')) btn('notes.txt').click();
  if (field()) field().value = 'renamed.txt';
  const b0 = count('/browse?');
  const sb2 = list.querySelector('[data-action="submitRename"]');
  if (sb2) sb2.click();
  await flush();
  out.renamed = {body: lastBody(), browsed: count('/browse?') - b0, open: !!box(),
                 rows: list.querySelectorAll('[data-path]').map(r => r.dataset.path),
                 cur: c.curFile, header: doc.getElementById('editor-path').textContent,
                 toast: c.toasts[c.toasts.length - 1] || null};
  // A renamed folder takes the open file inside it along.
  c.curFile = 'maps/server.cfg';
  if (btn('maps')) btn('maps').click();
  if (field()) { field().value = 'maps2'; key(field(), 'Enter'); }
  await flush();
  out.folder_follow = c.curFile;
  // A second page, in Spanish with i18n.js loaded, listing a name that ends in a space.
  const S2 = {reply: {success: true, message: 'Renamed'}};
  const c2 = load(root, url => url.indexOf('/browse?') >= 0
    ? {path: '', entries: [ENTRY('a.txt ', false, false)]}
    : url.indexOf('/rename-path') >= 0 ? S2.reply : {},
    {'New name': 'Nuevo nombre', 'Rename': 'Renombrar', 'Download': 'Descargar'});
  await flush();
  const l2 = c2.document.getElementById('file-list');
  // By dataset, not a selector: this small DOM's selector splits on the space inside the value.
  const r2 = l2.querySelectorAll('[data-path]').filter(r => r.dataset.path === 'a.txt ')[0];
  const pen2 = r2 && r2.querySelector('[data-action="rename"]');
  const dl2 = r2 && r2.querySelector('[data-action="download"]');
  const del2 = r2 && r2.querySelector('[data-action="delete"]');
  const posts2 = () => c2.fetched.filter(f => f.url.indexOf('/rename-path') >= 0);
  if (pen2) pen2.click();
  const f2 = l2.querySelector('.fb-rename input');
  out.i18n = {field: f2 && f2.getAttribute('aria-label'), value: f2 && f2.value,
              pencil: pen2 && pen2.getAttribute('aria-label'),
              dl: dl2 && dl2.getAttribute('aria-label'), del: del2 && del2.getAttribute('aria-label')};
  // Enter on the name as it is: nothing is sent, although trim() would make it look changed.
  if (f2) fire(f2, 'keydown', {key: 'Enter'});
  await flush();
  out.space_unchanged = {sent: posts2().length, open: !!l2.querySelector('.fb-rename')};
  if (pen2) pen2.click();
  const f3 = l2.querySelector('.fb-rename input');
  if (f3) { f3.value = ' b.txt '; fire(f3, 'keydown', {key: 'Enter'}); }
  await flush();
  const p2 = posts2();
  out.as_typed = p2.length ? JSON.parse(p2[p2.length - 1].body) : null;
  // The path of a folder whose names hold spaces, as the breadcrumb renders it.
  c.browse('a  b/ x');
  await flush();
  out.crumbs = doc.getElementById('breadcrumb').innerHTML;
  out.dest = doc.getElementById('upload-dest').textContent;
  console.log(JSON.stringify(out));
})().catch(e => console.log(JSON.stringify({error: String(e && e.stack || e)})));"""
_sfr_src = (STATIC_JS / "server_files.js").read_text(encoding="utf-8")
_sfr_at = _sfr_src.find("var _fileList = document.getElementById('file-list');")
# The listener's own block, not the file's tail from it ("" fails the checks below).
_sfr_list = _js_code_only(_js_block_after(_sfr_src, "var _fileList = document.getElementById('file-list');")
                          or "") if _sfr_at >= 0 else ""
if _node:
    with _tf_ta.NamedTemporaryFile("w", suffix=".js", delete=False) as _rh:
        _rh.write(_RENAME_HARNESS)
    try:
        _rr = _sp_ta.run([_node, _rh.name, str(ROOT)], capture_output=True, text=True, timeout=60)
    finally:
        _os_ta.unlink(_rh.name)
    try:
        _rn = json.loads((_rr.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        _rn = {"error": (_rr.stdout + _rr.stderr)[-600:]}
    check("error" not in _rn, "js (node): the rename harness ran", repr(_rn)[:600])
    check(_rn.get("rename_on") == ["maps", "notes.txt"],
          "js (node): every deletable row has a Rename control, and a protected one has none",
          repr(_rn.get("rename_on")))
    check(_rn.get("open") == {"value": "notes.txt", "sel": [0, 5], "focused": True,
                              "files_opened": 0, "hidden": True},
          "js (node): Rename opens a field in the row holding the name, focused, with the stem "
          "('notes' of notes.txt) selected and the extension kept", repr(_rn.get("open")))
    check(_rn.get("click_in_field_opens") == 0,
          "js (node): a click in the field, or on the row around it, edits — it does not open "
          "the file", repr(_rn.get("click_in_field_opens")))
    check(_rn.get("escape") == {"open": False, "sent": 0, "focus_back": True, "shown": True},
          "js (node): Escape puts the row back, sends nothing, and returns focus to Rename",
          repr(_rn.get("escape")))
    check(_rn.get("folder_sel") == [0, 4, "maps"] and _rn.get("stems") == [4, 7, 8, 3, 11, 6, 6],
          "js (node): a folder's whole name is selected; .tar.gz is kept whole, a dotfile or a "
          "name with no dot has no extension to keep, and a name with a space at either end is "
          "selected whole (the panel refuses to keep that space)",
          repr((_rn.get("folder_sel"), _rn.get("stems"))))
    check(_rn.get("path_dialogs")
          == [["\u201cdup2/server.cfg \u201d", "pre-wrap", True, True, ["\u201cd", "g \u201d"]],
              ["\u201cmaps  old \u201d", "pre-wrap", True, True, ["\u201cm", "s  o", "d \u201d"]],
              ["\u201ch/c/ lead.txt\u201d", "pre-wrap", True, True, ["\u201ch", "/ l", "t\u201d"]]],
          "js (node): the delete and folder-download dialogs show the path quoted with its spaces "
          "kept, each quote held to the character beside it and every run of spaces to the "
          "characters on both sides — so on a phone no space can fall at a line's end, unseen "
          "('server.cfg ', '.../ lead.txt')",
          repr(_rn.get("path_dialogs")))
    check(_rn.get("refused") == {"body": {"path": "notes.txt", "new_name": "maps"},
                                 "err": "TAKEN-MESSAGE", "err_shown": True, "open": True,
                                 "editable": True, "toasts": 0},
          "js (node): Enter sends {path, new_name}; the panel's refusal is shown under the field, "
          "which stays open and editable (no toast)", repr(_rn.get("refused")))
    check(_rn.get("empty") == {"sent": 0, "err": "Enter a new name."}
          and _rn.get("unchanged") == {"sent": 0, "open": False},
          "js (node): an empty name is refused in the page, an unchanged one just closes; "
          "neither is sent", repr((_rn.get("empty"), _rn.get("unchanged"))))
    check(_rn.get("offline") == {"err": "Could not reach the panel. Reload the file browser to "
                                        "see whether it was renamed.", "open": True},
          "js (node): a panel that cannot be reached is said under the field, not swallowed",
          repr(_rn.get("offline")))
    _rnd = _rn.get("renamed") or {}
    check(_rnd.get("body") == {"path": "notes.txt", "new_name": "renamed.txt"}
          and _rnd.get("browsed") == 1 and _rnd.get("open") is False
          and _rnd.get("rows") == ["maps", "lgsm", "renamed.txt"]
          and _rnd.get("toast") == ["Renamed", "success"],
          "js (node): the Rename button sends it, and on success the list refreshes and the field "
          "closes", repr(_rnd))
    check(_rnd.get("cur") == "renamed.txt" and _rnd.get("header") == "renamed.txt"
          and _rn.get("folder_follow") == "maps2/server.cfg",
          "js (node): the file open in the editor follows its new name — and its folder's — so "
          "Save cannot write the old path back", repr((_rnd.get("cur"), _rn.get("folder_follow"))))
    _fbn_css = (ROOT / "panel" / "static" / "css" / "panel.css").read_text(encoding="utf-8")
    check('class="fb-row-name"' in (_rn.get("name_pre") or "") and "notes.txt</span>" in (_rn.get("name_pre") or "")
          and re.search(r"\.fb-row-name\s*\{[^}]*white-space:\s*pre\s*(?:!important)?;", _fbn_css) is not None,
          "js (node): a row's name keeps its spaces (white-space: pre) — 'a  b.txt' does not read as "
          "'a b.txt', nor ' lead.txt' as 'lead.txt'", repr(_rn.get("name_pre")))
    check(_rn.get("i18n") == {"field": "Nuevo nombre", "value": "a.txt ",
                              "pencil": "Renombrar: \u201ca.txt \u201d",
                              "dl": "Descargar: \u201ca.txt \u201d",
                              "del": "Delete: \u201ca.txt \u201d"},
          "js (node, es, real i18n.js): the rename field's accessible name is translated and its "
          "value (the filename) is not; the row's Rename, Download and Delete labels translate the "
          "verb, never the name, and quote the name — an accessible name is trimmed, so 'a.txt ' "
          "unquoted was announced as 'a.txt'", repr(_rn.get("i18n")))
    check(_rn.get("space_unchanged") == {"sent": 0, "open": False},
          "js (node): Enter on a name that ends in a space, left as it was, sends nothing and "
          "closes — the name is not trimmed into a rename", repr(_rn.get("space_unchanged")))
    check(_rn.get("as_typed") == {"path": "a.txt ", "new_name": " b.txt "},
          "js (node): an edited name is sent as typed, spaces and all — the panel, not the page, "
          "refuses a space at either end, with its reason",
          repr(_rn.get("as_typed")))
    # The CSS that keeps a path segment's spaces is `#breadcrumb a` in server_files.html (gated
    # above), so each segment must still be an <a> in #breadcrumb, holding the name as it
    # is and guarded from the translator. A segment built as a <span> or <button> would lose that
    # rule and read "a  b" as "a b" again, with every other check here still green.
    _crumb_html = _rn.get("crumbs") or ""
    _crumb_segs = re.findall(r'<a href="#" data-nav="([^"]*)" data-no-i18n>([^<]*)</a>', _crumb_html)
    check(_crumb_segs == [("a  b", "a  b"), ("a  b/ x", " x")]
          and _crumb_html.count("<a ") == 3 and "<i class=\"bi bi-house-door\"></i> home</a>" in _crumb_html,
          "js (node): each breadcrumb segment is an <a> in #breadcrumb holding the folder's name "
          "as it is ('a  b', ' x'), so the template's white-space:break-spaces rule reaches it",
          repr(_crumb_html))
    check(_rn.get("dest") == "a  b/ x",
          "js (node): the drop overlay's #upload-dest holds the folder's path as it is ('a  b/ x'), "
          "so the template's white-space:break-spaces rule shows its spaces", repr(_rn.get("dest")))
else:
    _sfr_start = _js_code_only(_js_function_body(_sfr_src, "startRename"))
    _sfr_key = _js_code_only(_js_function_body(_sfr_src, "renameKey"))
    check("setSelectionRange(0, _renameStemEnd(" in _sfr_start
          and "input.dataset.on='keydown'" in _sfr_start,
          "js (no node): Rename selects the stem, and the field's keys go through the dispatcher",
          _sfr_start[:300])
    check("'Enter'" in _sfr_key and "submitRename()" in _sfr_key and "'Escape'" in _sfr_key
          and "cancelRename()" in _sfr_key,
          "js (no node): Enter submits and Escape cancels", _sfr_key[:300])
    check("closest('.fb-renaming')) return;" in _sfr_list,
          "js (no node): a click on a row being renamed does not open it", _sfr_list[:300])
    _sfr_submit = _js_code_only(_js_function_body(_sfr_src, "submitRename"))
    check("data-no-i18n" not in _sfr_start and "var want=r.input.value;" in _sfr_submit
          and 0 <= _sfr_submit.find("if(want===r.name)") < _sfr_submit.find("want.trim()"),
          "js (no node): the field's label is left to the translator, and the name is compared "
          "and sent as typed", _sfr_submit[:300])

# ── the file browser's New file / New folder, driven: open, edit, create, refuse ────────────────
# The toolbar's New file and New folder open a name field at the top of the list, built as
# Rename's is: Enter or Create sends it, Escape or Cancel closes it (focus back on the button), a
# refusal stays under the field, one field at a time (a rename closes it, browse() rebuilds the
# list without it), and on success a folder is opened and a file is opened in the editor. DRIVEN
# in Node on _RENAME_HARNESS's small DOM, with panel.js's REAL dispatcher and server_files.js loaded
# whole; the two toolbar buttons are built from the TEMPLATE's own data-action / data-args, so a
# button wired to the wrong function or kind fails here too. The real browser walk is
# tools/js_coverage (flows.py, files_create).
_CREATE_HARNESS = _RENAME_HARNESS[:_RENAME_HARNESS.find("const ENTRY = ")] + r"""
const ENTRY = (name, dir) => ({name: name, is_dir: dir, size: dir ? 0 : 5, protected: false});
(async () => {
  process.on('unhandledRejection', () => {});
  const root = process.argv[2], buttons = JSON.parse(process.argv[3]), out = {};
  const S = {listing: [ENTRY('maps', true), ENTRY('notes.txt', false)], reply: {success: true}};
  function boot(catalog){
    const c = load(root, url => url.indexOf('/browse?') >= 0 ? {path: '', entries: S.listing}
      : url.indexOf('/create-path') >= 0 ? S.reply : url.indexOf('/file?') >= 0 ? {content: ''} : {},
      catalog);
    // The toolbar's two buttons, as the template writes them.
    c.tb = buttons.map(b => {
      const e = c.document.body.appendChild(c.document.createElement('button'));
      e.dataset.action = b[0]; e.dataset.args = b[1]; e.textContent = b[2];
      return e;
    });
    return c;
  }
  const c = boot();
  await flush();
  const doc = c.document, list = doc.getElementById('file-list');
  const box = () => list.querySelector('.fb-create');
  const field = () => list.querySelector('.fb-create input');
  const err = () => list.querySelector('.fb-create-err');
  const key = (el, k) => fire(el, 'keydown', {key: k});
  const posts = () => c.fetched.filter(f => f.url.indexOf('/create-path') >= 0);
  const count = part => c.fetched.filter(f => f.url.indexOf(part) >= 0).length;
  const lastBody = () => { const p = posts(); return p.length ? JSON.parse(p[p.length - 1].body) : null; };
  const [newFile, newFolder] = c.tb;
  out.buttons = c.tb.map(b => b.textContent.trim());
  // Open: a field at the top of the list, focused, with Create and Cancel; the error line hidden.
  newFile.click();
  const f1 = field();
  out.open = {top: list.children[0] === box() && !!box(), focused: !!f1 && doc.activeElement === f1,
              label: f1 && f1.getAttribute('aria-label'), value: f1 && f1.value,
              buttons: box() ? box().querySelectorAll('button').map(b => [b.dataset.action, b.textContent]) : null,
              alert: err() && [err().getAttribute('role'), err().style.display]};
  // Escape closes, sends nothing, and gives focus back to the button that opened it.
  if (f1) key(f1, 'Escape');
  out.escape = {open: !!box(), sent: posts().length, focus_back: doc.activeElement === newFile};
  // One at a time: New folder replaces New file; a rename closes it, and it closes a rename.
  newFile.click(); newFolder.click();
  out.one = {boxes: list.querySelectorAll('.fb-create').length,
             label: field() && field().getAttribute('aria-label')};
  const pen = list.querySelector('[data-path="notes.txt"] [data-action="rename"]');
  if (pen) pen.click();
  out.rename_closes = {create: !!box(), rename: !!list.querySelector('.fb-rename')};
  newFolder.click();
  out.create_closes = {create: !!box(), rename: !!list.querySelector('.fb-rename')};
  // A blank name is refused here, unsent; the panel's refusal shows under the field, kept open.
  newFile.click();
  if (field()) { field().value = '   '; key(field(), 'Enter'); }
  await flush();
  out.blank = {sent: posts().length, err: err() && err().textContent, shown: !!err() && err().style.display === ''};
  S.reply = {success: false, conflict: true, message: 'TAKEN-MESSAGE'};
  if (field()) { field().value = 'notes.txt'; key(field(), 'Enter'); }
  doc.activeElement = doc.body;   // a browser takes focus off a field that is disabled
  await flush();
  out.refused = {body: lastBody(), err: err() && err().textContent,
                 shown: !!err() && err().style.display === '', open: !!box(),
                 editable: !!field() && !field().disabled, focused: doc.activeElement === field(),
                 toasts: c.toasts.length};
  // The panel cannot be reached.
  S.reply = new Error('offline');
  if (field()) field().value = 'x.txt';
  const cb = list.querySelector('[data-action="submitCreate"]');
  if (cb) cb.click();
  await flush();
  out.offline = {err: err() && err().textContent, open: !!box()};
  // Sent as typed, spaces and all.
  S.reply = {success: false, message: 'NO'};
  if (field()) { field().value = ' b.txt '; key(field(), 'Enter'); }
  await flush();
  out.as_typed = lastBody();
  // Success, a file: toast, the list refreshes, the field closes and the editor opens it.
  S.reply = {success: true, message: 'Created'};
  S.listing = [ENTRY('maps', true), ENTRY('new.txt', false), ENTRY('notes.txt', false)];
  if (field()) field().value = 'new.txt';
  const b0 = count('/browse?');
  if (field()) key(field(), 'Enter');
  await flush();
  out.file = {body: lastBody(), browsed: count('/browse?') - b0, open: !!box(),
              opened: c.fetched.filter(f => f.url.indexOf('/file?') >= 0).map(f => f.url),
              cur: c.curFile, toast: c.toasts[c.toasts.length - 1] || null};
  // Success, a folder inside a folder: it is sent with the folder shown, and then opened.
  c.browse('maps'); await flush();
  newFolder.click();
  if (field()) { field().value = 'sub'; key(field(), 'Enter'); }
  await flush();
  out.folder = {body: lastBody(), last_browse: (c.fetched.filter(f => f.url.indexOf('/browse?') >= 0).pop() || {}).url,
                cur_dir: c.curDir, open: !!box(), toast: c.toasts[c.toasts.length - 1] || null};
  // browse() rebuilds the list without the field, and the editor it held is let go.
  newFile.click();
  c.browse(''); await flush();
  out.browse_clears = {open: !!box(), held: c._creating !== null};
  // In Spanish, with the real i18n.js: the field's label and its buttons are translated.
  const c2 = boot({'New file name': 'Nombre del nuevo archivo', 'Create': 'Crear', 'Cancel': 'Cancelar'});
  await flush();
  c2.tb[0].click();
  const l2 = c2.document.getElementById('file-list');
  const f2 = l2.querySelector('.fb-create input');
  out.i18n = {label: f2 && f2.getAttribute('aria-label'),
              buttons: l2.querySelectorAll('.fb-create button').map(b => b.textContent)};
  console.log(JSON.stringify(out));
})().catch(e => console.log(JSON.stringify({error: String(e && e.stack || e)})));"""
# The template's two create buttons: (data-action, data-args, label), in the order they appear.
_cr_tpl = (TEMPLATES / "server_files.html").read_text(encoding="utf-8")
_cr_re = r"<button[^>]*data-action=\"(startCreate)\"[^>]*data-args='([^']*)'[^>]*>(.*?)</button>"
_cr_buttons = [(a, g, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", t)).strip())
               for a, g, t in re.findall(_cr_re, _cr_tpl, re.S)]
check([b[2] for b in _cr_buttons] == ["New file", "New folder"]
      and [json.loads(b[1])[0] for b in _cr_buttons] == ["file", "folder"],
      "files page: the toolbar has New file and New folder, each opening its own kind",
      repr(_cr_buttons))
if _node and _cr_buttons:
    with _tf_ta.NamedTemporaryFile("w", suffix=".js", delete=False) as _ch:
        _ch.write(_CREATE_HARNESS)
    try:
        _cr = _sp_ta.run([_node, _ch.name, str(ROOT), json.dumps(_cr_buttons)],
                         capture_output=True, text=True, timeout=60)
    finally:
        _os_ta.unlink(_ch.name)
    try:
        _cn = json.loads((_cr.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        _cn = {"error": (_cr.stdout + _cr.stderr)[-600:]}
    check("error" not in _cn, "js (node): the create harness ran", repr(_cn)[:600])
    check(_cn.get("open") == {"top": True, "focused": True, "label": "New file name", "value": "",
                              "buttons": [["submitCreate", "Create"], ["cancelCreate", "Cancel"]],
                              "alert": ["alert", "none"]},
          "js (node): New file opens an empty, focused name field at the top of the list, with "
          "Create and Cancel and a hidden role=alert line", repr(_cn.get("open")))
    check(_cn.get("escape") == {"open": False, "sent": 0, "focus_back": True},
          "js (node): Escape closes the field, sends nothing, and returns focus to New file",
          repr(_cn.get("escape")))
    check(_cn.get("one") == {"boxes": 1, "label": "New folder name"}
          and _cn.get("rename_closes") == {"create": False, "rename": True}
          and _cn.get("create_closes") == {"create": True, "rename": False},
          "js (node): one editor at a time — New folder replaces New file's field, Rename closes "
          "it, and it closes a rename", repr((_cn.get("one"), _cn.get("rename_closes"),
                                              _cn.get("create_closes"))))
    check(_cn.get("blank") == {"sent": 0, "err": "Enter a name.", "shown": True},
          "js (node): an all-blank name is refused in the page, unsent", repr(_cn.get("blank")))
    check(_cn.get("refused") == {"body": {"dir": "", "name": "notes.txt", "kind": "file"},
                                 "err": "TAKEN-MESSAGE", "shown": True, "open": True,
                                 "editable": True, "focused": True, "toasts": 0},
          "js (node): Enter sends {dir, name, kind}; the panel's refusal is shown under the field, "
          "which stays open, editable and focused (no toast)", repr(_cn.get("refused")))
    check(_cn.get("offline") == {"err": "Could not reach the panel. Reload the file browser to "
                                        "see whether it was created.", "open": True},
          "js (node): a panel that cannot be reached is said under the field", repr(_cn.get("offline")))
    check(_cn.get("as_typed") == {"dir": "", "name": " b.txt ", "kind": "file"},
          "js (node): the name is sent as typed, spaces and all — the panel refuses them, with "
          "its reason", repr(_cn.get("as_typed")))
    check(_cn.get("file") == {"body": {"dir": "", "name": "new.txt", "kind": "file"}, "browsed": 1,
                              "open": False, "opened": ["/api/server/7/file?path=new.txt"],
                              "cur": "new.txt", "toast": ["File created", "success"]},
          "js (node): a created file: a toast, the list refreshes, the field closes, and the new "
          "file opens in the editor", repr(_cn.get("file")))
    check(_cn.get("folder") == {"body": {"dir": "maps", "name": "sub", "kind": "folder"},
                                "last_browse": "/api/server/7/browse?path=maps%2Fsub",
                                "cur_dir": "maps/sub", "open": False,
                                "toast": ["Folder created", "success"]},
          "js (node): a created folder is made in the folder shown, and then opened",
          repr(_cn.get("folder")))
    check(_cn.get("browse_clears") == {"open": False, "held": False},
          "js (node): browse() rebuilds the list without the field and lets it go",
          repr(_cn.get("browse_clears")))
    check(_cn.get("i18n") == {"label": "Nombre del nuevo archivo", "buttons": ["Crear", "Cancelar"]},
          "js (node, es, real i18n.js): the field's accessible name and its buttons are translated",
          repr(_cn.get("i18n")))
else:
    _sfc_start = _js_code_only(_js_function_body(_sfr_src, "startCreate"))
    _sfc_key = _js_code_only(_js_function_body(_sfr_src, "createKey"))
    _sfc_submit = _js_code_only(_js_function_body(_sfr_src, "submitCreate"))
    check("input.dataset.on='keydown'" in _sfc_start and "if(_renaming) cancelRename();" in _sfc_start
          and "'Enter'" in _sfc_key and "'Escape'" in _sfc_key and "var want=r.input.value;" in _sfc_submit,
          "js (no node): New file / New folder's field goes through the dispatcher, closes a "
          "rename, and sends the name as typed", _sfc_start[:300])

# ── the import reply's notes, driven: rendered, translated, kept as text ─────────────────────────
# Two servers imported onto one port are imported (it is their configured port), and the reply's
# shared_ports says so. The page shows it under "Import selected", beside the other notes: fixed
# sentences in the viewer's language, and a line per port holding the port and the server names —
# names are user-authored (a display name, an account off the host's /home), so they must be TEXT,
# never markup, and kept from the translator. All of it sits in #disc-result, which the template
# marks data-no-i18n as a whole, so the DOM translator never reaches it: a fixed sentence there is
# translated as it is built (t()), or not at all — "Not imported:" had a catalog entry and still
# read English. DRIVEN in Node: remote_manage_backups.js's real importExisting and scanExisting,
# fetch scripted, in a DOM whose textContent makes a Text child as a browser's does and whose
# #disc-result carries the template's guard, with i18n.js's real walker (loaded first, with the REAL
# merged es and fr catalogs). The catalog is the only gate on the colon-ended heads: the JS
# coverage scan skips a literal ending in ':'.
_IMPORT_NOTE_HARNESS = r"""
const vm = require('vm'), fs = require('fs'), path = require('path');
class El {
  constructor(tag, doc){
    this.tagName = String(tag).toUpperCase(); this.doc = doc; this.childNodes = [];
    this.parentNode = null; this.attrs = {}; this._v = ''; this._html = ''; this.disabled = false;
  }
  get nodeType(){ return this.tagName === '#TEXT' ? 3 : 1; }
  get nodeValue(){ return this._v; }
  set nodeValue(v){ this._v = String(v); }
  get firstChild(){ return this.childNodes[0] || null; }
  get nextSibling(){
    const p = this.parentNode; return p ? p.childNodes[p.childNodes.indexOf(this) + 1] || null : null;
  }
  get parentElement(){ return this.parentNode; }
  get children(){ return this.childNodes.filter(c => c.nodeType === 1); }
  get className(){ return this.attrs['class'] || ''; }
  set className(v){ this.attrs['class'] = String(v); }
  // innerHTML is kept as a string (no parser here); its text counts, its tags do not.
  get textContent(){
    return this.nodeType === 3 ? this._v
      : this._html.replace(/<[^>]*>/g, '') + this.childNodes.map(c => c.textContent).join('');
  }
  set textContent(v){ this._clear(); this._add(this.doc.createTextNode(v)); }
  get innerHTML(){ return this._html; }
  set innerHTML(v){ this._clear(); this._html = String(v); }
  get isConnected(){ for (let e = this; e; e = e.parentNode) if (e === this.doc.body) return true; return false; }
  _clear(){ this.childNodes.forEach(c => { c.parentNode = null; }); this.childNodes = []; this._html = ''; }
  _add(c){
    c.parentNode = this; this.childNodes.push(c);
    if (this.isConnected) (this.doc.observers || []).forEach(o => o.cb([{type: 'childList', target: this, addedNodes: [c]}]));
    return c;
  }
  appendChild(c){ return this._add(c); }
  setAttribute(k, v){ this.attrs[k] = String(v); }
  getAttribute(k){ return k in this.attrs ? this.attrs[k] : null; }
  hasAttribute(k){ return k in this.attrs; }
  all(){ return this.children.reduce((a, c) => a.concat([c], c.all()), []); }
}
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r)); };
// One page: <div id="disc-result" data-no-i18n> (as remote_manage.html has it) holding #disc-msg.
function load(root, reply, catalog, lang){
  const doc = {observers: [], readyState: 'complete', documentElement: {}, addEventListener(){}};
  doc.createElement = t => new El(t, doc);
  doc.createTextNode = s => { const t = new El('#text', doc); t._v = String(s); return t; };
  doc.body = new El('body', doc);
  const result = doc.body.appendChild(new El('div', doc));
  result.setAttribute('id', 'disc-result'); result.setAttribute('data-no-i18n', '');
  const msg = result.appendChild(new El('span', doc));
  const chk = u => ({getAttribute: k => ({'data-user': u, 'data-game': 'mc', 'data-autostart': '0'})[k]});
  doc.getElementById = id => ({'disc-msg': msg, 'disc-result': result})[id] || null;
  doc.querySelectorAll = sel => sel === '.disc-chk:checked' ? [chk('sha43'), chk('shb43')] : [];
  const ctx = {console, Promise, JSON, Number, String, Array, Object, RegExp, Error, Set, Map, Math, Date,
    document: doc, MOUNT: '', REMOTE_ID: 3, IS_LOCAL: false, setTimeout: () => 0, setInterval: () => 0,
    clearTimeout(){}, clearInterval(){}, addEventListener(){}, _da: a => ' data-action="' + a + '"',
    escapeHtml: s => String(s == null ? '' : s).replace(/[&<>"']/g, ch => '&#' + ch.charCodeAt(0) + ';'),
    MutationObserver: class { constructor(cb){ this.cb = cb; } observe(){ doc.observers.push(this); } disconnect(){} },
    fetch: url => /\/(import|discover)$/.test(String(url))
      ? Promise.resolve({json: () => reply}) : new Promise(() => {})};
  ctx.window = ctx;
  ctx.toast = () => {}; ctx.refreshSection = () => {};
  if (catalog) { ctx.I18N = catalog; ctx.LANG = lang; }
  vm.createContext(ctx);
  if (catalog) vm.runInContext(fs.readFileSync(root + '/panel/static/js/i18n.js', 'utf8'), ctx, {filename: 'i18n.js'});
  try {
    vm.runInContext(fs.readFileSync(root + '/panel/static/js/remote_manage_backups.js', 'utf8'), ctx,
                    {filename: 'remote_manage_backups.js'});
  } catch (e) { /* its page-start calls need the whole page; the functions are defined first */ }
  return {ctx, doc, msg, result};
}
async function run(root, reply, catalog, lang){
  const p = load(root, reply, catalog, lang), msg = p.msg;
  p.ctx.importExisting(new El('button', p.doc));
  await flush();
  // Each note under the message, as its lines: [text, guarded, class].
  return {boxes: msg.children.map(b => b.children.map(r => [r.textContent, r.hasAttribute('data-no-i18n'),
                                                          r.className])),
          elements: msg.all().map(e => e.tagName).filter(t => t !== 'DIV'),
          text: msg.textContent};
}
async function scan(root, catalog, lang){
  const p = load(root, {servers: [{user: 'mc1', game_type: 'mc', game_name: 'Minecraft', port: 0}],
                        content: []}, catalog, lang);
  p.ctx.scanExisting();
  await flush();
  return (/<td title="([^"]*)">/.exec(p.result.innerHTML) || [])[1] || null;
}
(async () => {
  process.on('unhandledRejection', () => {});
  const root = process.argv[2], out = {};
  const base = {success: true, added: ['sha43', 'shb43'], skipped: [], refused: [], unread: [],
                not_enrolled: []};
  const shared = [{port: 25580, servers: ['sha43', '<img src=x onerror=alert(1)>'], note: 'N1'},
                  {port: 27015, servers: ['Online', 'gmc43'], note: 'N2'}];
  const notes = Object.assign({}, base, {shared_ports: shared, skipped: ['shz43'],
    unread: [{user: 'shz43', reason: 'R1'}], not_enrolled: [{user: 'sha43', reason: 'R2'}]});
  // Each language's section files merged into one catalog, as panel/core/i18n.py serves it.
  const catalog = lang => {
    const dir = path.join(root, 'panel', 'translations', lang), c = {};
    fs.readdirSync(dir).filter(f => f.endsWith('.json')).sort()
      .forEach(f => Object.assign(c, JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))));
    return c;
  };
  out.en = await run(root, Object.assign({}, base, {shared_ports: shared}));
  out.es = await run(root, notes, catalog('es'), 'es');
  out.fr = await run(root, Object.assign({}, base, {shared_ports: shared}), catalog('fr'), 'fr');
  out.none = await run(root, Object.assign({}, base, {shared_ports: []}));
  out.absent = await run(root, base);
  out.scan_title = {en: await scan(root), es: await scan(root, catalog('es'), 'es')};
  console.log(JSON.stringify(out));
})().catch(e => console.log(JSON.stringify({error: String(e && e.stack || e)})));"""
_SHARED_HEAD = "Servers that share a port:"
_SHARED_TAIL = ("No two servers on the same port can run at the same time unless one uses only TCP on "
                "it and the other only UDP, or each is bound to its own IP address. While one runs, "
                "the panel cannot tell them apart by port, so a stopped one may read online.")
_SHARED_ROWS = [["25580: sha43, <img src=x onerror=alert(1)>", True, "font-monospace text-break"],
                ["27015: Online, gmc43", True, "font-monospace text-break"]]
if _node:
    with _tf_ta.NamedTemporaryFile("w", suffix=".js", delete=False) as _inh:
        _inh.write(_IMPORT_NOTE_HARNESS)
    try:
        _inr = _sp_ta.run([_node, _inh.name, str(ROOT)], capture_output=True, text=True, timeout=60)
    finally:
        _os_ta.unlink(_inh.name)
    try:
        _inres = json.loads((_inr.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        _inres = {"error": (_inr.stdout + _inr.stderr)[-600:]}
    check("error" not in _inres, "js (node): the import-note harness ran", repr(_inres)[:600])
    _in_en = _inres.get("en") or {}
    check(_in_en.get("boxes") == [[[_SHARED_HEAD, False, ""]] + _SHARED_ROWS + [[_SHARED_TAIL, False, ""]]],
          "js (node): an import whose reply names shared ports shows one note under 'Import "
          "selected': what it is, a line per port with its servers, and what it means",
          repr(_in_en.get("boxes")))
    check(_in_en.get("elements") == [] and "<img src=x onerror=alert(1)>" in (_in_en.get("text") or ""),
          "js (node): a server name in that note is text, never markup — '<img …>' reads as itself "
          "and makes no element", repr((_in_en.get("elements"), _in_en.get("text"))))
    # The notes with lines of their own (the "Skipped" span has none).
    _in_es = [b for b in (_inres.get("es") or {}).get("boxes") or [] if b]
    check(_in_es[-1:] == [[["Servidores que comparten un puerto:", False, ""]] + _SHARED_ROWS
                          + [[("Dos servidores en el mismo puerto no pueden ejecutarse a la vez, "
                               "salvo que uno use solo TCP en él y el otro solo UDP, o que cada uno "
                               "esté vinculado a su propia dirección IP. Mientras uno se ejecuta, el "
                               "panel no puede distinguirlos por el puerto, así que uno detenido "
                               "puede aparecer en línea."), False, ""]]],
          "js (node, es, real i18n.js and catalog, inside the template's untranslated "
          "#disc-result): the note's two sentences are in Spanish, and each port's line (the "
          "port, the server names) is left as it is", repr(_in_es))
    check([b[0][0] for b in _in_es[:-1]] == [
              "No importado:", ("Importado, pero no se añadió al grupo de cuentas de juego del "
                                "panel. Donde el sudo del panel se limita a su asistente, no puede controlar estos "
                                "servidores.")]
          and [b[1][:2] for b in _in_es[:-1]] == [["shz43: R1", True], ["sha43: R2", True]],
          "js (node, es): ...as are the heads of the import's other notes there (not imported, "
          "not enrolled) — each had a catalog entry and read English — and their lines are not",
          repr(_in_es[:-1]))
    _in_fr = (_inres.get("fr") or {}).get("boxes") or [[]]
    check(_in_fr == [[["Serveurs qui partagent un port :", False, ""]] + _SHARED_ROWS
                     + [[("Deux serveurs sur le même port ne peuvent pas fonctionner en même temps, "
                          "sauf si l'un n'y utilise que TCP et l'autre que UDP, ou si chacun est lié "
                          "à sa propre adresse IP. Tant que l'un fonctionne, le panneau ne peut pas "
                          "les distinguer par le port : un serveur arrêté peut donc apparaître en "
                          "ligne."), False, ""]]],
          "js (node, fr, real i18n.js and catalog): ...and in French", repr(_in_fr))
    check([(_inres.get(k) or {}).get("boxes") for k in ("none", "absent")] == [[], []]
          and "Imported 2" in ((_inres.get("absent") or {}).get("text") or ""),
          "js (node): no shared port, or a reply without the key, shows no note — and the import "
          "still reads as done", repr([(_inres.get(k) or {}).get("text") for k in ("none", "absent")]))
    check(_inres.get("scan_title") == {
              "en": "Not in its LinuxGSM config: read from LinuxGSM when imported",
              "es": "No está en su configuración de LinuxGSM: se lee de LinuxGSM al importar"},
          "js (node, es): the scan's '—' port explains itself in the viewer's language — a title "
          "in #disc-result is never reached by the translator either",
          repr(_inres.get("scan_title")))
else:
    _rmb_asn = _js_code_only(_js_function_body(_rmb, "appendSharedPortNote") or "")
    check("row.textContent=" in _rmb_asn and "innerHTML" not in _rmb_asn
          and "row.setAttribute('data-no-i18n','')" in _rmb_asn
          and "head.textContent=_discT(" in _rmb_asn
          and "appendSharedPortNote(msg, d.shared_ports)" in _js_code_only(
              _js_function_body(_rmb, "importExisting") or ""),
          "js (no node): the shared-port note is built from text nodes, its sentences translated "
          "as built and its port lines kept from the translator, and the import shows it",
          _rmb_asn[:300])

# ── a data-action a SCRIPT assigns must resolve too ───────────────────────────────────────────
# Check 1 reads data-action out of markup; a script that builds a control and sets
# `el.dataset.action = 'x'` is invisible to it, and a name that resolves to nothing is a control
# that silently does nothing. Every literal a script assigns must name a global the dispatcher can
# call, or one a page's own listener picks up by `[data-action="x"]`.
_JS_ASSIGNED = re.compile(r"""dataset\.action\s*=\s*['"]([A-Za-z_$][\w$]*)['"]"""
                          r"""|setAttribute\(\s*['"]data-action['"]\s*,\s*['"]([A-Za-z_$][\w$]*)['"]""")
_js_assigned = sorted({(_m.group(1) or _m.group(2), _p.name) for _p in STATIC_JS.glob("*.js")
                       for _m in _JS_ASSIGNED.finditer(_js_code_only(_p.read_text(encoding="utf-8")))})
# ...and one a script passes to its own button builder (`button(label, 'mdrChange', args)`), whose
# parameter becomes the data-action: the literal is at the call site, not at setAttribute.
if esprima:
    _js_assigned = sorted(set(_js_assigned) | {
        (_a, _p.name) for _p in STATIC_JS.glob("*.js")
        for _a in _r41t_built_actions(esprima.parseScript(_p.read_text(encoding="utf-8")).toDict())})
    check({("wscRemove", "server_workshop.js"), ("mdrChange", "server_plugins.js"),
           ("mdrInstall", "server_plugins.js")} <= set(_js_assigned),
          "sweep: the script-assigned scan reads the actions passed to a button builder",
          repr([_a for _a in _js_assigned if _a[1] in ("server_workshop.js", "server_plugins.js")]))
check(len(_js_assigned) >= 8 and ("submitRename", "server_files.js") in _js_assigned,
      "sweep: the script-assigned data-action scan found its subjects",
      "found %r — the check below proves nothing" % (_js_assigned,))
check(not [a for a in _js_assigned if a[0] not in handled],
      "every data-action a script assigns is defined, or picked up by a delegated listener",
      "unhandled: %r" % [a for a in _js_assigned if a[0] not in handled])
# The row's Rename is DELEGATED (#file-list's listener needs the row) and must stay so: a global
# of the same name would ALSO run from the page dispatcher on the same click, with no row. The
# field's own controls are the reverse — globals the dispatcher calls — and the listener must leave
# their clicks alone (closest('.fb-renaming') returns before any row handling).
check("rename" in delegated and "rename" not in defined
      and {"submitRename", "cancelRename", "renameKey"} <= defined
      and "startRename(rn.closest('[data-path]'))" in _sfr_list
      # find, not index: a missing guard must FAIL this check, not crash the suite (-1 < x).
      and 0 <= _sfr_list.find("closest('.fb-renaming')) return;")
      < _sfr_list.find("closest('[data-action=\"delete\"]')"),
      "file browser: Rename is delegated on #file-list (not a global), its field's controls go "
      "through the dispatcher, and a click on the row being renamed is left to them",
      _sfr_list[:400])
# The row's own name and icons are hidden by CLASS while it is renamed. The first version set an
# inline display:none on each, and the icons' wrapper is .d-flex, whose display:flex is !important,
# so it stayed: 128px of a 307px row at 375px wide, and a 24px field. Found by the js_coverage
# flow's phone-width measurement; this keeps the rule that fixed it, and keeps the inline one out.
_sfr_tpl = (TEMPLATES / "server_files.html").read_text(encoding="utf-8")
check(re.search(r"#file-list \.fb-renaming > :not\(\.fb-rename\)\s*\{\s*display:\s*none !important;",
                _sfr_tpl) is not None
      and "row.children" not in _js_code_only(_js_function_body(_sfr_src, "startRename")),
      "file browser: a row being renamed hides its own name and icons with a class rule that beats "
      "the icons' .d-flex (!important), not an inline style",
      "server_files.html has no `#file-list .fb-renaming > :not(.fb-rename)` display:none "
      "!important rule, or startRename styles the row's children itself")

passed = sum(1 for c, _, _ in results if c is True)
failed = sum(1 for c, _, _ in results if c is False)
skipped = [(name, detail) for c, name, detail in results if c is None]
for c, name, detail in results:
    label = "PASS" if c is True else "FAIL" if c is False else "SKIP"
    # str(): a check that passed an int (or None) as its detail used to crash HERE, on the very
    # last loop of the suite, so a genuine FAIL was reported as a TypeError traceback and every
    # result after it was lost. The reporter must never be the thing that breaks.
    print("%s  %s%s" % (label, name, "" if c is True else "  -> " + str(detail)))
print("\n%d / %d checks passed" % (passed, len(results) - len(skipped)))
if skipped:
    print("\n%d CHECK(S) DID NOT RUN:" % len(skipped))
    for name, detail in skipped:
        print("  SKIP  %s   [%s]" % (name, detail))
# A SKIP fails the suite. The others treat a skip as "the environment is not the code's fault",
# but this one is invoked from CI where esprima IS installed, and its skips take the JS parse gate
# and four CSRF gates with them — exactly the "294 smoke checks stayed green" failure the parse
# check exists to catch. Red here says `pip install esprima`, which is a one-line fix; green here
# said nothing at all.
sys.exit(0 if (results and failed == 0 and not skipped) else 1)
