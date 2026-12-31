r"""Build and check the signed add-on catalog that tools/sign-catalog.sh publishes.

Usage:
  addon_catalog.py build <now, epoch seconds> <auto|refresh>
      Stdin is the commit's panel/addon_images/catalog.json, a NUL byte, then the catalog/latest.json
      already published on release-signatures (nothing after the NUL when none is). Exit 0 prints the
      catalog to publish on stdout and what changed on stderr; exit 3 means nothing is due (the
      published catalog says the same and is more than REFRESH_DAYS from expiring, in auto mode);
      exit 1 refuses, saying why on stderr.
  addon_catalog.py sources
      The same stdin as build. Prints one line for each place the commit's catalog takes something from that
      the published one does not take it from there: `source TAB field TAB the source published there`. A
      source is an image's registry and repository, the site a download comes from (on github.com, with its
      repository), or the repository a release is followed in. Nothing when no catalog is published yet.
  addon_catalog.py seq
      Stdin is a published catalog; prints its seq.
  addon_catalog.py checks
      Stdin is one check run a line, `name TAB status TAB conclusion`; exit 0 when every check the
      commit must pass has passed, else 1 and why on stderr.
  addon_catalog.py checks catalog
      The same for a commit on the `catalog` branch (CATALOG_REQUIRED).

The source holds `schema`, `addons` and `sites` (the websites' pins, checked by the same function the
panels use: panel/services/websites_catalog.py's sites_problems, loaded by path). A catalog without
`sites` is refused: signing one would drop the websites' pins from every panel. It may also hold
`security` (which pins are security updates: panel/services/catalog_security.py's security_problems,
loaded by path the same way) and `upstream` (what each pin follows upstream, which panels resolve themselves:
panel/services/upstream_sources.py's upstream_problems).

The published catalog is the source object plus `seq` (the previous published seq + 1), `issued` and
`expires` (issued + LIFETIME_DAYS), serialized as json.dumps(obj, indent=2, sort_keys=True) + "\n":
the version number and expiry The Update Framework gives its metadata against rollback and freeze
attacks. Panels refuse a catalog whose seq is not above the last one they accepted, or that expired.
"""
import calendar
import difflib
import importlib.util
import json
import os
import re
import sys
import time
import urllib.parse

SCHEMA = 1
NAMESPACE = "linuxgsm-panel-addons"
LIFETIME_DAYS = 30
# A published catalog this close to expiring is signed again (new seq, issued, expires) by the next
# signing run, even when nothing in it changed.
REFRESH_DAYS = 10
_DAY = 86400
_TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"
_TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}\Z")
_FIELDS = {"image": _IMAGE_RE, "base": _IMAGE_RE, "sha256": re.compile(r"[0-9a-f]{64}\Z"),
           "commit": re.compile(r"[0-9a-f]{40}\Z"), "tag": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")}
_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
_PUBLISHED_KEYS = ("expires", "issued", "seq")
_SOURCE_KEYS = ["addons", "schema", "sites"]
_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The panels' own check of the `sites` section (standard library only at import), from this checkout.
_WC_SPEC = importlib.util.spec_from_file_location(
    "websites_catalog_for_signing", os.path.join(_REPO, "panel", "services", "websites_catalog.py"))
_WC = importlib.util.module_from_spec(_WC_SPEC)
_WC_SPEC.loader.exec_module(_WC)


def _sites_problems(sites):
    """websites_catalog.sites_problems(sites): why the section is refused, [] when it passes."""
    return _WC.sites_problems(sites)


# The panels' own check of the optional `security` section, loaded by path as the one above.
_CS_SPEC = importlib.util.spec_from_file_location(
    "catalog_security_for_signing", os.path.join(_REPO, "panel", "services", "catalog_security.py"))
_CS = importlib.util.module_from_spec(_CS_SPEC)
_CS_SPEC.loader.exec_module(_CS)


# The panels' own check of the optional `upstream` section (what each pin follows upstream), loaded by path.
_US_SPEC = importlib.util.spec_from_file_location(
    "upstream_sources_for_signing", os.path.join(_REPO, "panel", "services", "upstream_sources.py"))
_US = importlib.util.module_from_spec(_US_SPEC)
_US_SPEC.loader.exec_module(_US)
# The source's optional sections: either may be left out.
_OPTIONAL = ("security", "upstream")


# The checks a commit must have passed before its catalog is signed: the set deploy.yml's verify step
# waits for (a unit check holds the two lists equal). A name ending in "(" is a prefix, for a matrix job.
REQUIRED = ("checks (", "coverage", "js coverage", "gamedig lockfile (", "Analyze (", "Open code-scanning alerts",
            "Secret scanning (Gitleaks)", "Dependency vulnerabilities (pip-audit)")
# The checks a commit on the `catalog` branch must have passed (.github/workflows/catalog.yml and the image
# scan, which run on its pushes): `checks catalog`. The rest of the CI runs on main, which `catalog` takes.
CATALOG_REQUIRED = ("Catalog (the catalog alone, the panels' check)", "Add-on images (Trivy, hadolint)")
IGNORED = ("deploy", "Upload coverage to Codacy", "Code-scanning alerts gate", "Scorecard analysis",
           "Scorecard image pin", "Scorecard image pulled", "Dependabot", "update-pip-graph")
_FAILED = ("failure", "timed_out", "cancelled", "action_required", "startup_failure", "stale")


def _whole(value):
    """Whether `value` is an int and not a bool (True and False are ints in Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def serialize(obj):
    """The exact bytes that are signed and published (and that panels verify)."""
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def _entry_problems(name, entry):
    if not _NAME_RE.match(name):
        return ["add-on name %r is not a lowercase name" % name]
    if not isinstance(entry, dict) or not entry:
        return ["%s: not an object of fields" % name]
    return _field_problems(name, entry)


def _field_problems(name, entry):
    out = ["%s.%s: not a field the catalog has" % (name, k) for k in sorted(entry) if k not in _FIELDS]
    out += ["%s.%s: %r is not a full pin of its kind" % (name, k, v) for k, v in sorted(entry.items())
            if k in _FIELDS and not (isinstance(v, str) and _FIELDS[k].match(v))]
    if ("image" in entry) == ("base" in entry):
        out.append("%s: needs exactly one of image (pulled) or base (built)" % name)
    return out


def source_problems(obj, need_sites=True):
    """Why `obj` is not a catalog source (schema 1); [] when it is.

    Without `need_sites`: a catalog published before the websites' pins existed (schema and addons only).
    """
    keys = _SOURCE_KEYS if need_sites else ["addons", "schema"]
    if not isinstance(obj, dict) or sorted(k for k in obj if k not in _OPTIONAL) != keys:
        return ["the catalog must hold exactly %s" % ", ".join("`%s`" % k for k in keys)]
    out = [] if obj["schema"] == SCHEMA and _whole(obj["schema"]) else ["schema %r is not %d" % (obj["schema"], SCHEMA)]
    out += _sites_problems(obj["sites"]) if need_sites else []
    return out + _security_problems(obj) + _upstream_problems(obj, need_sites) + _addons_problems(obj["addons"])


def _security_problems(obj):
    """catalog_security.security_problems of the source's optional `security` section ([] without one)."""
    return _CS.security_problems(obj["security"]) if "security" in obj else []


def _upstream_problems(obj, need_sites):
    """upstream_sources.upstream_problems of the optional `upstream` section, each track naming a pin ([] without one)."""
    if "upstream" not in obj:
        return []
    return _US.upstream_problems(obj["upstream"], obj if need_sites else None)


def _addons_problems(addons):
    if not isinstance(addons, dict) or not addons:
        return ["`addons` must be a non-empty object"]
    return [p for name in sorted(addons) for p in _entry_problems(name, addons[name])]


def _parse_time(text):
    if not isinstance(text, str) or not _TIME_RE.match(text):
        return None
    try:
        return calendar.timegm(time.strptime(text, _TIME_FMT))
    except ValueError:
        return None


def published_problems(obj):
    """Why `obj` is not a published catalog; [] when it is."""
    if not isinstance(obj, dict) or sorted(k for k in obj if k not in _OPTIONAL) not in (
            sorted(_SOURCE_KEYS + list(_PUBLISHED_KEYS)), ["addons", "expires", "issued", "schema", "seq"]):
        return ["a published catalog holds exactly schema, addons, sites, seq, issued and expires"]
    if "sites" not in obj:      # published before the websites' pins existed: its add-ons alone are checked
        return _published_extra(obj, source_problems(core(obj), need_sites=False))
    return _published_extra(obj, source_problems(core(obj)))


def _published_extra(obj, out):
    """`out` plus what is wrong with a published catalog's seq and times."""
    out = list(out)
    seq = obj["seq"]
    if not _whole(seq) or seq < 1:
        out.append("seq %r is not a positive whole number" % (seq,))
    if _parse_time(obj["issued"]) is None or _parse_time(obj["expires"]) is None:
        out.append("issued and expires must be UTC times as YYYY-MM-DDTHH:MM:SSZ")
    return out


def core(obj):
    """The catalog without what publishing adds."""
    return {k: v for k, v in obj.items() if k not in _PUBLISHED_KEYS}


def _leaves(node, path=()):
    """[(path, value)] of every value in `node`; a list of plain values is one value."""
    if isinstance(node, dict) and node:
        items = sorted(node.items())
    elif isinstance(node, list) and any(isinstance(v, (dict, list)) for v in node):
        items = list(enumerate(node))
    else:
        return [(path, node)]
    return [leaf for k, v in items for leaf in _leaves(v, path + (str(k),))]


_NONE = object()        # a value one of the two catalogs does not have
_ONE_LINE = 200         # the longest old or new value said on the change's own line
# How a piece of a long value began (_pieces), as the review prints it: an item of a list, a line, or what follows "&&".
_ITEM, _LINE, _PART = "item ", "", "&& "


def _shown(value):
    """`value`, whole, on one line of printable ASCII; as JSON when it would not read as exactly what it is."""
    if value is _NONE:
        return "(none)"
    plain = isinstance(value, str) and value.isascii() and value.isprintable() and value[:1] != '"'
    return value if plain else json.dumps(value)


def _edits(old, new):
    """[(place in `new`, removed, added)] of each run where two lists differ, in order: a moved or repeated one counts."""
    ops = difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
    return [(j1, old[i1:i2], new[j1:j2]) for tag, i1, i2, j1, j2 in ops if tag != "equal"]


def _list_line(old, new):
    """What a list lost and gained, on one line; "" when that is too long for one."""
    runs = _edits([_shown(v) for v in old], [_shown(v) for v in new])
    gone, came = sum((r[1] for r in runs), []), sum((r[2] for r in runs), [])
    if max(map(len, gone + came), default=0) > _ONE_LINE:
        return ""
    return "; ".join("%s %s" % (word, ", ".join(vals)) for word, vals in (("removed", gone), ("added", came)) if vals)


def _pieces(value, began=_LINE):
    """[(how it began, text)] of `value`: a list's items, each split at its newlines and after each "&&" of a command.

    Two different values never give the same pieces, so a change always shows as one.
    """
    if value is _NONE:
        return []
    if isinstance(value, list):
        return [p for v in value for p in _pieces(v, _ITEM)]
    text = value if isinstance(value, str) else json.dumps(value)
    out = []
    for line in text.split("\n"):
        for part in line.split("&&"):
            out.append((began, part))
            began = _PART
        began = _LINE
    return out


def _long_change(old, new):
    """The lines of a change to a value too long for one line: every line it lost (-) and gained (+), whole."""
    out = []
    for at, gone, came in _edits(_pieces(old), _pieces(new)):
        out.append("    at line %d:" % (at + 1))
        out += ["    %s %s%s" % (sign, began, _shown(text)) for sign, runs in (("-", gone), ("+", came)) for began, text in runs]
    return out


def _change(path, old, new):
    """The review's lines for one value that differs: what a list gained and lost, the old and new value, or a diff."""
    name, said = "  %s: " % _shown(".".join(path)), ""
    if isinstance(old, list) and isinstance(new, list):
        said = _list_line(old, new)
    elif max(len(_shown(old)), len(_shown(new))) <= _ONE_LINE:
        same = _NONE in (old, new) or isinstance(old, type(new))
        said = "%s -> %s" % tuple(_shown(v) if same else json.dumps(v) for v in (old, new))    # "1" is not 1
    return [name + said] if said else [name + "every line that changed:"] + _long_change(old, new)


def changes(before, after):
    """Lines naming every value that differs between two catalog sources, with the old and the new one."""
    old, new = dict(_leaves(before or {})), dict(_leaves(after))
    return [line for p in sorted(set(old) | set(new)) if p and (p not in old or p not in new or old[p] != new[p])
            for line in _change(p, old.get(p, _NONE), new.get(p, _NONE))]


def _source_name(path, value):
    """Where the catalog's `value` at `path` is taken from (see `sources` in the module docstring); "" for no source."""
    if not isinstance(value, str):
        return ""
    if _IMAGE_RE.match(value):
        return value.split("@", 1)[0]
    if path[:2] == ("upstream", "releases") or path == ("sites", "caddy_cache", "module"):
        return value
    if not value.startswith("https://"):
        return ""
    url = urllib.parse.urlsplit(value)
    return "/".join([url.netloc] + (url.path.split("/")[1:3] if url.netloc == "github.com" else []))


def new_sources(before, after):
    """[(source, field, the source published there or "(none)")] of each source `after` takes that `before` did not.

    A field that is new takes a source the published catalog already uses without being listed (another PHP
    version's image); a field that is there may not move to another source, known or not. [] with nothing
    published: there is nothing to differ from.
    """
    if not before:
        return []
    old, new = ({p: s for p, v in _leaves(c) for s in [_source_name(p, v)] if s} for c in (before, after))
    known = set(old.values())
    return [(s, ".".join(p), old.get(p, "(none)")) for p, s in sorted(new.items())
            if old.get(p) != s and (p in old or s not in known)]


def _loaded(text, check):
    """(object, "") for JSON text that `check` finds nothing wrong with, else (None, why)."""
    try:
        obj = json.loads(text)
    except ValueError as exc:
        return None, "not JSON (%s)" % exc
    bad = check(obj)
    return (None, "; ".join(bad)) if bad else (obj, "")


def previous_problems(obj):
    """Why `obj` cannot be the published catalog a new one is built on; [] when it can.

    Only its frame is checked (a schema, its add-ons, a whole seq, issue and expiry times): its signature was
    verified before this runs, and it was valid under the rules of the commit that published it. Holding it to
    today's rules would refuse every catalog published before a field became required (a new preset, say), and
    nothing could ever be published again.
    """
    if not isinstance(obj, dict) or not {"schema", "addons", "seq", "issued", "expires"} <= set(obj):
        return ["a published catalog holds at least schema, addons, seq, issued and expires"]
    return _published_extra(obj, [])


def _previous(latest, now):
    """(the published catalog or None when there is none, "" or why it cannot be built on)."""
    if not latest.strip():
        return None, ""
    prev, why = _loaded(latest, previous_problems)
    if why:
        return None, "the published catalog/latest.json is not a catalog: " + why
    if now < _parse_time(prev["issued"]):
        return None, "this clock is behind the published catalog's issue time %s" % prev["issued"]
    return prev, ""


def build(source, latest, now, mode):
    """(exit status, catalog text or "", message) for the `build` command."""
    src, why = _loaded(source, source_problems)
    if why:
        return 1, "", "the commit's catalog is refused: " + why
    prev, why = _previous(latest, now)
    if why:
        return 1, "", why
    if prev and mode == "auto" and core(prev) == src and _parse_time(prev["expires"]) - now > REFRESH_DAYS * _DAY:
        return 3, "", "catalog seq %d already says this and expires %s: nothing to publish" % (prev["seq"], prev["expires"])
    out = dict(src, seq=(prev["seq"] + 1) if prev else 1, issued=time.strftime(_TIME_FMT, time.gmtime(now)),
               expires=time.strftime(_TIME_FMT, time.gmtime(now + LIFETIME_DAYS * _DAY)))
    diff = changes(core(prev) if prev else None, src)
    what = "\n".join(diff) if diff else "  (no add-on changes: signed again with a new seq and expiry)"
    return 0, serialize(out), "catalog seq %d, expires %s:\n%s" % (out["seq"], out["expires"], what)


def _runs(lines):
    """[(name, status, conclusion)] of the check runs in `lines` that count (IGNORED left out)."""
    parts = [line.rstrip("\n").split("\t") for line in lines]
    return [tuple(p) for p in parts if len(p) == 3 and p[0] and p[0] not in IGNORED]


def _ran(required, runs):
    """Whether a run that was not skipped answers `required` (a name, or a prefix ending in "(")."""
    return any(c != "skipped" and (n == required or (required.endswith("(") and n.startswith(required)))
               for n, _, c in runs)


def checks_problem(lines, required=REQUIRED):
    """Why the check runs in `lines` do not all pass; "" when they do.

    `required` is REQUIRED (a main commit) or CATALOG_REQUIRED (a commit on the `catalog` branch).
    """
    runs = _runs(lines)
    found = (("a check failed: ", sorted({n for n, s, c in runs if s == "completed" and c in _FAILED})),
             ("checks still running: ", sorted({n for n, s, _ in runs if s != "completed"})),
             ("checks it must pass have not run: ", [r for r in required if not _ran(r, runs)]))
    return next((label + ", ".join(names) for label, names in found if names), "")


def _cmd_build(argv, text):
    if "\0" not in text:
        sys.stderr.write("addon_catalog.py: stdin must be <catalog> NUL <published latest or nothing>\n")
        return 2
    source, latest = text.split("\0", 1)
    rc, out, msg = build(source, latest, int(argv[2]), argv[3])
    sys.stdout.write(out)
    sys.stderr.write(msg + "\n")
    return rc


def _cmd_sources(text):
    source, _, latest = text.partition("\0")
    src, why = _loaded(source, source_problems)
    prev, bad = _loaded(latest, previous_problems) if latest.strip() else (None, "")
    if why or bad:
        sys.stderr.write("addon_catalog.py: %s\n" % (why or bad))
        return 1
    sys.stdout.write("".join("%s\n" % "\t".join(map(_shown, row)) for row in new_sources(prev and core(prev), src)))
    return 0


def _cmd_seq(text):
    obj, why = _loaded(text, published_problems)
    if why:
        sys.stderr.write("addon_catalog.py: not a published catalog: %s\n" % why)
        return 1
    sys.stdout.write("%d\n" % obj["seq"])
    return 0


def _cmd_checks(text, required=REQUIRED):
    why = checks_problem(text.splitlines(), required)
    if why:
        sys.stderr.write(why + "\n")
    return 1 if why else 0


def main(argv, stdin=None):
    """Run one command of the module docstring; its exit status."""
    text = (stdin or sys.stdin.buffer).read().decode("utf-8", "replace")
    if argv[1:2] == ["build"] and len(argv) == 4 and argv[2].isdecimal() and argv[3] in ("auto", "refresh"):
        return _cmd_build(argv, text)
    if argv[1:] == ["sources"]:
        return _cmd_sources(text)
    if argv[1:] == ["seq"]:
        return _cmd_seq(text)
    if argv[1:] == ["checks"]:
        return _cmd_checks(text)
    if argv[1:] == ["checks", "catalog"]:
        return _cmd_checks(text, CATALOG_REQUIRED)
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
