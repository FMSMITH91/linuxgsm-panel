"""Part 30 of the unit suite: the CI review's fixes to the fuzz workflows and the CodeQL triggers.

The adversarial review of the vendor-documentation audit found these on the integrated branch:
* E3: ClusterFuzzLite logs a failed upload and goes on, so a build, batch, prune or coverage job
  could pass having stored nothing. Each producer now ends by listing its own run's artifacts.
* E4: cflite_build.yml's concurrency group cancelled a build on main when the next merge landed,
  and "cancelled" on main's head reads as a failure to the panel's update gate and deploy.yml.
* E5: codeql.yml's and security-code.yml's concurrency groups were workflow+ref, so the Monday
  scheduled run cancelled an in-progress push run on main. The event is part of the group now.
* SEC1: the fuzz-artifact guard runs again directly before the fuzzing step reads the corpus.
* SEC2: cflite_cleanup.yml deletes foreign cifuzz-* artifacts on a schedule; it must never fail,
  because its check lands on main's head.

HOW IT RUNS. The workflows are read as TEXT, with part29's helpers: no CI job that runs this suite
installs a YAML parser (this part first imported one and was red on CI while green here, where the
dev venv has PyYAML). The last check holds every unit part to that: a third-party import must be a
package the suite's CI jobs install. Nothing runs.
"""
import ast as _ast30
import datetime as _dt30
import importlib.metadata as _md30
import inspect as _inspect30
import os
import re as _re30
import sys as _sys30

from unit.part01 import check
from unit.part05 import _root
from unit.part29 import _code29, _job29, _name29, _runbody29, _steps29, _wf29


def _steps30(job_text):
    return [(_name29(st), st) for st in _steps29(job_text)]


def _block30(text, key, indent):
    """The `key:` mapping at `indent` spaces in text, as {child: value}; comments dropped."""
    m = _re30.search(r"^%s%s:\n((?:%s .*\n)*)" % (" " * indent, _re30.escape(key), " " * indent),
                     text + "\n", _re30.M)
    if m is None:
        return None
    pad = " " * (indent + 2)
    return {ln[len(pad):].split(":", 1)[0]: ln.split(":", 1)[1].split("#", 1)[0].strip()
            for ln in m.group(1).splitlines()
            if ln.startswith(pad) and not ln[len(pad):].startswith((" ", "#"))}


def _if30(job_text):
    m = _re30.search(r"^    if: (.*)$", job_text, _re30.M)
    return m.group(1) if m else ""


_STORE30 = "This run stored the fuzz artifacts it made"
_GUARD30 = "Every stored fuzz artifact was made on main here"

# ── E3: every producer ends by checking its own run stored what it made ─────────────────────────
_producers30 = [("cflite_build.yml", "build"), ("cflite_nightly.yml", "batch"),
                ("cflite_nightly.yml", "prune"), ("cflite_nightly.yml", "coverage")]
_store_bodies30, _store_bad30 = [], []
for _f30, _j30 in _producers30:
    _jt30 = _job29(_wf29(_f30), _j30)
    _st30 = _steps30(_jt30)
    # The nightly jobs end with a step that only prints a warning (part360 drives it).
    _st30 = _st30[:-1] if _st30 and _f30 == "cflite_nightly.yml" and "::warning" in _st30[-1][1] else _st30
    _names30 = [n for n, _s in _st30]
    if not _names30 or _names30[-1] != _STORE30:
        _store_bad30.append("%s/%s: last step is %r" % (_f30, _j30, _names30[-1:] or None))
        continue
    _body30 = _runbody29(_st30[-1][1])
    _store_bodies30.append(_body30)
    if "actions/runs/${GITHUB_RUN_ID}/artifacts" not in _body30 or "exit 1" not in _body30:
        _store_bad30.append("%s/%s: the step does not list this run's artifacts and fail" % (_f30, _j30))
    if (_block30(_jt30, "permissions", 4) or {}).get("actions") != "read":
        _store_bad30.append("%s/%s: no actions: read to list them" % (_f30, _j30))
check("cflite: every producer (build, batch, prune, coverage) ends by checking its own run stored "
      "the artifacts it made, with one body for all (ClusterFuzzLite logs a failed upload and goes on)",
      not _store_bad30 and len(_store_bodies30) == 4 and len(set(_store_bodies30)) == 1,
      repr(_store_bad30 or [len(set(_store_bodies30))]))

# Each corpus-storing producer names every target's corpus: build.sh builds every tests/fuzz/fuzz_*.py,
# so a target left out of EXPECT had its stored corpus checked by nothing (three were, 2026-11-17).
_targets30 = sorted("cifuzz-corpus-" + f[:-3] for f in os.listdir(os.path.join(_root, "tests", "fuzz"))
                    if f.startswith("fuzz_") and f.endswith(".py"))


def _expect30(job_text):
    """The names in a job's `EXPECT: >-` block, sorted ([] when it has none)."""
    m = _re30.search(r"EXPECT: >-\n((?:[ ]{12}\S.*\n)+)", job_text)
    return sorted(m.group(1).split()) if m else []


_exp30 = {"%s/%s" % fj: _expect30(_job29(_wf29(fj[0]), fj[1]))
          for fj in (("cflite_nightly.yml", "batch"), ("cflite_nightly.yml", "prune"))}
check("cflite: the batch and prune runs check a stored corpus for EVERY fuzz target build.sh builds",
      len(_targets30) >= 9 and all(v == _targets30 for v in _exp30.values()), repr((_targets30, _exp30)))

# ── E4: the build on main is never cancelled by the next merge ──────────────────────────────────
_bcode30 = _code29(_wf29("cflite_build.yml"))
check("cflite: the continuous build on main has no concurrency group (a cancelled build on main's "
      "head is a failure to the update gate and deploy)",
      _re30.search(r"^ *concurrency:", _bcode30, _re30.M) is None,
      repr(_re30.findall(r"^ *concurrency:.*", _bcode30, _re30.M)))

# ── E5: a scheduled CodeQL or security-code run never cancels the push run of the same ref ───────
_conc30 = {f: (_block30(_wf29(f), "concurrency", 0) or {}).get("group", "")
           for f in ("codeql.yml", "security-code.yml", "zizmor.yml", "security.yml", "ci.yml",
                     "lighthouse.yml", "fuzz.yml")}
check("CodeQL, security-code, zizmor, security (Gitleaks), CI, Lighthouse and fuzz: the concurrency "
      "group includes the event, so the Monday schedule or a manual run does not cancel an "
      "in-progress push run on main",
      all("${{ github.event_name }}" in g and "${{ github.ref }}" in g for g in _conc30.values()),
      repr(_conc30))
# Scorecard runs on every push to main and does not cancel: one group for the whole repository
# still kept only ONE pending run, so a burst of pushes cancelled the middle commit's queued run.
_sc_conc30 = _block30(_wf29("scorecard.yml"), "concurrency", 0) or {}
check("Scorecard: its concurrency group is per commit, so a queued run is never replaced by a "
      "later push's", "${{ github.sha }}" in _sc_conc30.get("group", ""), repr(_sc_conc30))

# ── review 1011b: Bandit and Semgrep read .github/scripts, and Semgrep's exit status is judged ──
_sc30 = _wf29("security-code.yml")
_bandit_flags30 = _re30.findall(r'^ +FLAGS="([^"]*)"', _sc30, _re30.M)
_semgrep_ex30 = _re30.findall(r"--exclude (\S+)", _sc30)
check("security-code: Bandit and Semgrep scan .github/scripts (those run in CI with tokens); Semgrep "
      "leaves out only the workflows, and a non-zero Semgrep exit fails its step",
      len(_bandit_flags30) == 1 and ".github" not in _bandit_flags30[0]
      and ".github/workflows" in _semgrep_ex30 and ".github" not in _semgrep_ex30
      and 'if [ "${rc:-0}" != "0" ]; then' in _sc30,
      repr((_bandit_flags30, _semgrep_ex30)))

# ...and that exit-status test is DRIVEN, not found as text: the `if` line passed as a substring
# anywhere in the file, so a body that only warned (or an `exit 1` moved out of the block) kept it
# green while a failed rule-pack fetch uploaded a partial SARIF as a clean scan. The step runs under
# `bash -e`, as the runner runs it, with a stand-in semgrep that writes a one-run SARIF and exits
# as told, in a temp dir (the step writes semgrep.txt and semgrep.sarif into its cwd).
import shutil as _sh30  # noqa: E402
import subprocess as _sp30  # noqa: E402 # nosec B404 - bash on the workflow's own step
import tempfile as _tf30  # noqa: E402
from unit.part06 import _wf_run_block  # noqa: E402

_SG_STUB30 = """import json, os, sys
out = next(a.split("=", 1)[1] for a in sys.argv if a.startswith("--sarif-output="))
json.dump({"runs": [{"results": [], "invocations": [{"toolExecutionNotifications": []}]}]},
          open(out, "w"))
print("stand-in semgrep")
sys.exit(int(os.environ["P30_RC"]))
"""
_sg_tmp30 = _tf30.mkdtemp(prefix="lgsm-unit-p30-sg-")
try:
    _sg_run30 = _wf_run_block(_sc30, "Semgrep scan")
    _sg_bin30 = os.path.join(_sg_tmp30, "bin")
    os.makedirs(_sg_bin30)
    with open(os.path.join(_sg_bin30, "semgrep"), "w", encoding="utf-8") as _fh30:
        _fh30.write("#!%s\n%s" % (_sys30.executable, _SG_STUB30))
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: an owner-only stub the suite runs itself
    os.chmod(os.path.join(_sg_bin30, "semgrep"), 0o700)

    def _sg30(rc):
        _env = dict(os.environ, PATH=_sg_bin30 + os.pathsep + os.environ.get("PATH", ""),
                    P30_RC=str(rc), GITHUB_STEP_SUMMARY=os.path.join(_sg_tmp30, "summary.md"))
        _p = _sp30.run(["bash", "-e", "-c", _sg_run30], cwd=_sg_tmp30, env=_env,  # nosec B603 B607 - bash on the workflow's own step
                       capture_output=True, text=True, timeout=60, check=False)
        return _p.returncode, _p.stdout + _p.stderr

    _sg_bad30, _sg_ok30 = _sg30(2), _sg30(0)
    check("security-code: a Semgrep that exits 2 beside a whole SARIF fails its step, saying so "
          "(driven)", _sh30.which("jq") is not None and _sg_bad30[0] != 0
          and "::error::Semgrep exited 2" in _sg_bad30[1], repr(_sg_bad30))
    check("security-code: ...and one that exits 0 passes it (control)", _sg_ok30[0] == 0,
          repr(_sg_ok30))
finally:
    _sh30.rmtree(_sg_tmp30, ignore_errors=True)

# ── SEC1: the guard runs before the build, directly before fuzzing, and after it ────────────────
_pr30 = _steps30(_job29(_wf29("cflite_pr.yml"), "code-change"))
_pr_names30 = [n for n, _s in _pr30]
_fuzz_i30 = next((i for i, n in enumerate(_pr_names30) if n.startswith("Fuzz the changed code")), -1)
_guards30 = [i for i, n in enumerate(_pr_names30) if n.startswith(_GUARD30)]
_gbodies30 = {_runbody29(_pr30[i][1]) for i in _guards30}
check("cflite PR: the foreign-artifact guard runs three times (before the build, directly before "
      "fuzzing, after it), with one body",
      len(_guards30) == 3 and _fuzz_i30 > 0 and _guards30[1] == _fuzz_i30 - 1
      and _guards30[0] < _fuzz_i30 < _guards30[2] and len(_gbodies30) == 1,
      repr((_guards30, _fuzz_i30, len(_gbodies30))))

# ── SEC2: the cleanup is scheduled on main only, may only touch artifacts, and never fails ──────
_cl30 = _wf29("cflite_cleanup.yml")
_cl_on30 = _block30(_cl30, "on", 0) or {}
_cl_job30 = _job29(_cl30, "cleanup")
_cl_perm30 = _block30(_cl_job30, "permissions", 4)
_cl_run30 = "\n".join(_runbody29(st) for st in _steps29(_cl_job30))
check("cflite cleanup: schedule and manual runs only, on this repository's main, with actions: write "
      "and nothing else, and it never fails (its check lands on main's head)",
      set(_cl_on30) == {"schedule", "workflow_dispatch"}
      and _cl_perm30 == {"actions": "write"}
      and "refs/heads/main" in _if30(_cl_job30)
      and "exit 1" not in _cl_run30 and "set -euo" not in _cl_run30 and "::error::" not in _cl_run30
      and "::warning::" in _cl_run30, repr((sorted(_cl_on30), _cl_perm30)))

# ── CI audit 1125: no CI output is stored for 90 days when nothing reads it ────────────────────
# Lighthouse's reports were uploaded as an artifact with no retention setting: 143 runs' reports sat
# for 90 days and nothing read them. Its log already holds the result. The job now runs Lighthouse CI
# itself (.github/lhci): collect and assert, and no upload of any kind.
_lh_job30 = _job29(_wf29("lighthouse.yml"), "lighthouse")
_lh_step30 = next((st for st in _steps29(_lh_job30) if _name29(st) == "Run Lighthouse CI"), "")
_lh_run30 = _runbody29(_lh_step30)
check("Lighthouse: the job stores no artifact (an upload keeps 90 days) and never sends the reports "
      "to public storage",
      '"${lhci}" collect --config=.github/lighthouserc.json' in _lh_run30
      and '"${lhci}" assert --config=.github/lighthouserc.json' in _lh_run30
      and " upload" not in _code29(_lh_run30) and "temporaryPublicStorage" not in _code29(_lh_job30)
      and "upload-artifact" not in _code29(_lh_job30) and "uploadArtifacts" not in _code29(_lh_job30),
      _lh_run30[-400:])

# ClusterFuzzLite's build upload has no retention setting either: 56 main builds (26 GB) sat for
# 90 days though the novelty check reads only the base commit's build and the two before it. The
# cleanup step itself runs here, against a stand-in `gh` that serves an artifact listing and logs
# each delete.
_cl_step30 = next((st for st in _steps29(_cl_job30) if "gh api --paginate" in st), "")
_now30 = _dt30.datetime.now(_dt30.timezone.utc)


def _row30(name, aid, days, branch="main", head="9", repo="9"):
    when = (_now30 - _dt30.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return "\t".join((name, str(aid), "5%d" % aid, branch, head, repo, when))


def _cleanup30(rows):
    """Run the cleanup step over `rows`; return (exit status, sorted deleted ids, stdout)."""
    sb = _tf30.mkdtemp(prefix="cl30-")
    try:
        gh = os.path.join(sb, "gh")
        with open(gh, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/bash\ncase "$*" in\n'
                     '  *--paginate*) printf "%s\\n" "$ROWS" ;;\n'
                     '  *"-X DELETE"*) last="${!#}"; echo "${last##*/}" >> "$GH_LOG" ;;\n'
                     '  *) exit 1 ;;\n'           # the "is it still there?" read: gone
                     'esac\n')
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: an owner-only stub the suite runs itself
        os.chmod(gh, 0o700)
        log = os.path.join(sb, "log")
        open(log, "w").close()
        p = _sp30.run(["bash", "-c", _runbody29(_cl_step30)], capture_output=True, text=True,  # nosec B603 B607 - the workflow's own step
                      timeout=60, env=dict(os.environ, PATH=sb + os.pathsep + os.environ["PATH"],
                                           GH_LOG=log, REPO="o/r", ROWS="\n".join(rows)))
        with open(log, encoding="utf-8") as fh:
            return p.returncode, sorted(int(x) for x in fh.read().split()), p.stdout
    finally:
        _sh30.rmtree(sb, ignore_errors=True)


_cl_mixed30 = _cleanup30([
    _row30("cifuzz-build-address-a", 1, 1), _row30("cifuzz-build-address-b", 2, 3),
    _row30("cifuzz-build-address-c", 3, 20), _row30("cifuzz-build-address-d", 4, 30),
    _row30("cifuzz-build-address-e", 5, 40),
    _row30("cifuzz-corpus-fuzz_x", 6, 60), _row30("cifuzz-coverage-latest", 7, 60),
    _row30("cifuzz-build-address-f", 8, 1, branch="pr"),            # a fork's: foreign, at any age
    _row30("cifuzz-build-address-g", 9, 50, head=""),               # provenance unknown: kept
])
check("cflite cleanup: main builds older than 14 days are deleted beyond the three newest; the "
      "corpus, the coverage state, recent builds and builds of unknown origin stay",
      _cl_mixed30[:2] == (0, [4, 5, 8]), repr(_cl_mixed30))
_cl_quiet30 = _cleanup30([_row30("cifuzz-build-address-q%d" % i, 20 + i, 30 + i) for i in range(3)]
                         + [_row30("cifuzz-corpus-fuzz_y", 30, 1)])
check("cflite cleanup: ...on a quiet main the three newest builds stay however old they are (the "
      "next pull request's novelty check needs them), and the step still succeeds",
      _cl_quiet30[:2] == (0, []), repr(_cl_quiet30))

# ── Every third-party import in the unit suite is a package its CI jobs install ─────────────────
# This part first read the workflows with PyYAML: green here (the dev venv has it), red on CI
# (neither the checks job nor coverage installs it). The base every job that runs the suite
# installs is requirements.txt plus requirements-bootstrap.txt. An import inside a `try` whose
# handler takes ImportError is optional and exempt; a first-party module (a file or package at the
# root, in tests/ or in tools/) is not a dependency.


def _pins30(name):
    with open(os.path.join(_root, name), encoding="utf-8") as fh:
        return {_re30.sub(r"[-_.]+", "-", m.group(1)).lower()
                for m in _re30.finditer(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==", fh.read(), _re30.M)}


def _guarded30(tree):
    """Return the ids of the import nodes inside a try that handles ImportError (or a parent of it)."""
    out = set()
    for node in _ast30.walk(tree):
        if not isinstance(node, _ast30.Try):
            continue
        caught = set()
        for h in node.handlers:
            if h.type is None:              # a bare `except:`
                caught.add(None)
                continue
            # Named by their LAST component: `except subprocess.TimeoutExpired` is an Attribute,
            # whose missing `.id` read as None — a bare except — so every import in that try was
            # exempted, though nothing there catches ImportError.
            types = h.type.elts if isinstance(h.type, _ast30.Tuple) else [h.type]
            caught |= {_ast30.unparse(t).rsplit(".", 1)[-1] for t in types}
        if caught & {"ImportError", "ModuleNotFoundError", "Exception", "BaseException", None}:
            out |= {id(n) for stmt in node.body for n in _ast30.walk(stmt)}
    return out


def _dist_tops30():
    """Return {top-level import name: {normalised distribution names}} for what is installed.

    Not importlib.metadata.packages_distributions(): on Python 3.10, the oldest the panel supports
    and a CI leg, it reads only top_level.txt, which flit and hatch wheels (Flask, Werkzeug, Jinja2,
    pyotp...) do not ship, so it maps almost nothing. 3.11 also infers the names from the RECORD;
    this does that on every version.
    """
    out = {}
    for dist in _md30.distributions():
        name = _re30.sub(r"[-_.]+", "-", dist.metadata["Name"] or "").lower()
        for top in _tops30(dist):
            out.setdefault(top, set()).add(name)
    return out


def _tops30(dist):
    """Return the top-level import names one distribution declares or installs."""
    tops = set((dist.read_text("top_level.txt") or "").split())
    for f in dist.files or ():
        first = f.parts[0]
        tops.add(first if len(f.parts) > 1 else (_inspect30.getmodulename(first) or first))
    return {t for t in tops if "." not in t}


def _first_party30(top):
    return any(os.path.exists(os.path.join(_root, d, top + ext))
               for d in ("", os.path.join("panel", "install"), "tests", "tools") for ext in (".py", os.sep + "__init__.py"))


_base30 = _pins30("panel/install/requirements.txt") | _pins30("panel/install/requirements-bootstrap.txt")
_dists30 = _dist_tops30()
_unit_dir30 = os.path.join(_root, "tests", "unit")
_unknown30 = set()
for _fn30 in sorted(os.listdir(_unit_dir30)) + [os.path.join("..", "unit_test.py")]:
    if not _fn30.endswith(".py"):
        continue
    with open(os.path.join(_unit_dir30, _fn30), encoding="utf-8") as _fh30:
        _tree30 = _ast30.parse(_fh30.read())
    _opt30 = _guarded30(_tree30)
    for _n30 in _ast30.walk(_tree30):
        if id(_n30) in _opt30:
            continue
        if isinstance(_n30, _ast30.Import):
            _mods30 = [a.name for a in _n30.names]
        elif isinstance(_n30, _ast30.ImportFrom) and not _n30.level and _n30.module:
            _mods30 = [_n30.module]
        else:
            continue
        for _top30 in {m.split(".", 1)[0] for m in _mods30}:
            if _top30 in _sys30.stdlib_module_names or _first_party30(_top30):
                continue
            _have30 = _dists30.get(_top30, set())
            if not _have30 & _base30:
                _unknown30.add("%s: %s (%s)" % (os.path.basename(_fn30), _top30,
                                                   ", ".join(sorted(_have30)) or "not installed"))
check("unit suite: every third-party module a part imports unguarded is a package CI installs for it "
      "(requirements.txt or requirements-bootstrap.txt), not just something the dev venv has",
      not _unknown30 and len(_base30) > 20 and {"flask", "werkzeug"} <= set(_dists30)
      and "flask" in _dists30["flask"], repr(sorted(_unknown30) or (len(_base30), _dists30.get("flask"))))


def _exempt30(handler):
    tree = _ast30.parse("try:\n    import yaml\nexcept %s:\n    pass\n" % handler if handler
                        else "try:\n    import yaml\nexcept:\n    pass\n")
    imp = next(n for n in _ast30.walk(tree) if isinstance(n, _ast30.Import))
    return id(imp) in _guarded30(tree)


check("unit suite: ...an import is exempt only under a handler that can catch ImportError — not "
      "under `except subprocess.TimeoutExpired` or `(OSError, json.JSONDecodeError)` (control)",
      [_exempt30(h) for h in ("ImportError", "(ValueError, ModuleNotFoundError)", "Exception", "",
                              "subprocess.TimeoutExpired", "(OSError, json.JSONDecodeError)")]
      == [True, True, True, True, False, False])
