"""Part 194 of the unit suite: the Semgrep job's OpenTelemetry packages, back in semgrep.txt.

semgrep up to 1.187.0 declared opentelemetry-api, -sdk and -exporter-otlp-proto-http ~=1.37.0, and
every 1.37 api has GHSA-mf5v-w3w3-f6cg (fixed in 1.45.2) and GHSA-xcq7-p3pf-p88h (fixed in 1.45.1),
so the family was compiled out of semgrep.txt and pinned apart in semgrep-otel.txt. semgrep 1.188.0
asks for the fixed line (~=1.45.2) itself, so the split is undone. Held here:

* semgrep.txt pins the whole family, hash-checked, api 1.45.2 or newer, and leaves none of it out
  with --unsafe-package (nor does semgrep.in's documented command); semgrep-otel.in/.txt are gone and
  the job installs no such file;
* no CI lockfile pins a vulnerable api;
* the job's pip-check step, run as the runner runs it over the real lockfiles, fails, named, on any
  opentelemetry report (nothing records one as tolerated any more).

HOW IT RUNS. Files and the workflow read as text; the pip-check step runs in bash with `python`
replaced by a stub that prints the given report (part27's runner). Nothing is installed.
"""
import os as _os194
import re as _re194

from unit.part01 import _root, check
from unit.part27 import _SG27, _SG_PIN27, _read27, _sg_p27, _sg_pins27, _sg_pipcheck27

_DIR194 = (".github", "ci-requirements")
_SGT194 = _read27(*_DIR194, "semgrep.txt")
_SGI194 = _read27(*_DIR194, "semgrep.in")
# What semgrep declares (its PyPI metadata, 1.188.0) and what those pull in: all of it in semgrep.txt.
_FAMILY194 = {"opentelemetry-api", "opentelemetry-sdk", "opentelemetry-exporter-otlp-proto-http",
              "opentelemetry-instrumentation-requests", "opentelemetry-instrumentation-threading",
              "opentelemetry-exporter-otlp-proto-common", "opentelemetry-instrumentation",
              "opentelemetry-proto", "opentelemetry-semantic-conventions", "opentelemetry-util-http"}


def _ver194(text):
    """A version's leading numbers, as a tuple ('1.45.2' -> (1, 45, 2); '0.66b2' -> (0, 66, 2))."""
    return tuple(int(_x) for _x in _re194.findall(r"\d+", text or "0"))


def _unsafe194(text):
    """Every --unsafe-package name the text gives, lower-cased."""
    return {_m.lower() for _m in _re194.findall(r"--unsafe-package=([A-Za-z0-9._-]+)", text)}


_unhashed194 = [_n for _n in _FAMILY194 if not _re194.search(
    r"^%s==\S+ \\\n    --hash=sha256:[0-9a-f]{64}" % _re194.escape(_n), _SGT194, _re194.M | _re194.I)]
_apart194 = sorted(_n for _n in _unsafe194(_SGT194) | _unsafe194(_SGI194) if _n.startswith("opentelemetry"))
check("semgrep otel: semgrep.txt pins the whole OpenTelemetry family with hashes, api 1.45.2 or newer "
      "(GHSA-mf5v-w3w3-f6cg), and neither it nor semgrep.in's command leaves any of it out",
      _FAMILY194 <= set(_sg_p27) and _ver194(_sg_p27.get("opentelemetry-api")) >= (1, 45, 2)
      and not _unhashed194 and not _apart194,
      repr((sorted(_FAMILY194 - set(_sg_p27)), _sg_p27.get("opentelemetry-api"), _unhashed194, _apart194)))
check("semgrep otel: semgrep-otel.in and semgrep-otel.txt are gone, and the job installs no such file",
      not any(_os194.path.exists(_os194.path.join(_root, *_DIR194, _f))
              for _f in ("semgrep-otel.in", "semgrep-otel.txt"))
      and "semgrep-otel" not in _SG27, "")


def _vulnerable_api194():
    """Each CI lockfile that pins opentelemetry-api below 1.45.2, with the version."""
    _out = []
    for _d in (".github/ci-requirements", ".github/ci-requirements-checks"):
        _p = _os194.path.join(_root, _d)
        for _f in sorted(_x for _x in _os194.listdir(_p) if _x.endswith(".txt")):
            _v = _sg_pins27(_read27(_d, _f)).get("opentelemetry-api")
            if _v and _ver194(_v) < (1, 45, 2):
                _out.append("%s/%s: %s" % (_d, _f, _v))
    return _out


check("semgrep otel: no CI lockfile pins a vulnerable opentelemetry-api (below 1.45.2)",
      not _vulnerable_api194(), repr(_vulnerable_api194()))

# The job's pip check, as part27 measured it, with an OpenTelemetry report added.
_SEM194 = "semgrep %s" % _sg_p27.get("semgrep")
_pc_api194 = _sg_pipcheck27(_SG_PIN27 + "%s has requirement opentelemetry-api~=1.45.2, but you have "
                            "opentelemetry-api 1.37.0.\n" % _SEM194)
_pc_beta194 = _sg_pipcheck27(_SG_PIN27 + "opentelemetry-sdk %s has requirement "
                             "opentelemetry-semantic-conventions==%s, but you have "
                             "opentelemetry-semantic-conventions 0.58b0.\n"
                             % (_sg_p27.get("opentelemetry-sdk"),
                                _sg_p27.get("opentelemetry-semantic-conventions")))


def _err194(result):
    """What the step printed after its ::error:: line, or '' when it printed none."""
    return result[1].split("::error::", 1)[1] if "::error::" in result[1] else ""


check("semgrep otel: the pip-check step fails, naming it, on semgrep's api requirement unmet or a beta "
      "out of step (nothing records an OpenTelemetry report as tolerated)",
      all(_r[0] not in (0, 99) for _r in (_pc_api194, _pc_beta194))
      and "you have opentelemetry-api 1.37.0" in _err194(_pc_api194)
      and "opentelemetry-semantic-conventions 0.58b0" in _err194(_pc_beta194),
      repr((_pc_api194, _pc_beta194)))
