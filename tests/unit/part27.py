"""Part 27 of the unit suite: the dependency and secret scanners judge what they claim to.

An audit of every CI config against its vendor's documentation (2026-10-03) found scanners that
passed while reading less than they said. Each block here pins one fix, and every check fails on
the tree before it:

- the dependency audit (security-code.yml) gained osv-scanner over every lockfile, gamedig's npm
  tree included, with a count that fails a lockfile read as empty; its one exemption is reasoned and
  expiring (tools/gamedig/osv-scanner.toml), and Dependency Review's allow-ghsas is held to it;
- pip-audit reads the pins as written (--disable-pip), fails a pin it cannot audit (--strict), and
  must have audited every pin: requirements-bootstrap.txt had been audited as zero packages;
- Dependency Review fails at any severity; every Dependabot entry has Renovate's release-age cooldown;
- the Semgrep job installs its lockfile and the packages it pins apart (mcp, wcmatch) with --no-deps,
  and pip check follows, tolerating only semgrep's own pins of those packages (the OpenTelemetry
  family, once pinned apart too, is held in part194);
- gitleaks runs its `git` command against an `[[allowlists]]` config, not the deprecated forms.

HOW IT RUNS. The workflows are read as text (PyYAML is not installed in CI's test environment), and
the two audit steps' run blocks are taken out of the workflow and run with bash -e, as the runner
runs them, with the scanner replaced by a stub that records its arguments and answers as told.
"""
import contextlib as _ctx27
import importlib.util as _ilu27
import json as _json27
import os
import re as _re27
import shutil as _shutil27
import subprocess as _sp27  # nosec B404 - runs bash on the workflow's own step, with stub scanners
import sys
import tempfile as _tf27

from unit.part01 import _r13d_window, _root, check
from unit.part06 import _ci_installs, _wf_run_block


def _read27(*parts):
    with open(os.path.join(_root, *parts), encoding="utf-8") as fh:
        return fh.read()


def _job27(text, job_id):
    """One job's text: from `  <id>:` to the next job at the same indent."""
    _m = _re27.search(r"^  %s:\n(?:(?:    .*|\s*)\n)*" % _re27.escape(job_id), text + "\n", _re27.M)
    return _m.group(0) if _m else ""


def _stub27(directory, name, body):
    """An executable Python stub called `name` in `directory`."""
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("#!%s\n%s" % (sys.executable, body))
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: an owner-only stub the suite runs itself
    os.chmod(path, 0o700)
    return path


def _run_step27(script, env):
    """A workflow run block, run as the runner runs one: `bash -e`, from the repository root."""
    _p = _sp27.run(["bash", "-e", "-c", script], cwd=_root, env=env, capture_output=True,  # nosec B603 B607 - bash on the workflow's own step
                   text=True, timeout=120, check=False)
    return _p.returncode, _p.stdout + _p.stderr


_SC27 = _read27(".github", "workflows", "security-code.yml")
_DA27 = _job27(_SC27, "dependency-audit")
check("dependency audit: the job was found, under its required name",
      "name: Dependency vulnerabilities (pip-audit)" in _DA27, _DA27[:200])


# ── pip-audit: the pins as written, every one of them, and a pin it cannot audit fails ────────────
# pip-audit 2.10.1 without --disable-pip resolves the file with `pip install --dry-run` in a venv
# whose pip it first upgrades to the newest. requirements-bootstrap.txt pins pip, the newest, so pip
# was "already installed" and the file was audited as ZERO packages, exit 0. Measured in
# python:3.11-slim before the fix: --no-deps and --strict --require-hashes both audited 0 of its 1;
# --disable-pip audited 1. --strict turns a pin PyPI cannot answer for from "skipped" into a failure.
_PA_STUB27 = r'''
import json, os, re, sys
args = sys.argv[1:]
with open(os.environ["P27_LOG"], "a") as fh:
    fh.write(json.dumps(args) + "\n")
mode = os.environ.get("P27_MODE", "all")
req = args[args.index("-r") + 1]
out = args[args.index("-o") + 1]
try:
    from packaging.markers import Marker
except ImportError:
    from pip._vendor.packaging.markers import Marker
# As pip-audit 2.10.1 reads them (_dependency_source/requirement.py): a pin whose environment
# marker is false on this Python is left out, with no skip_reason.
pins = [(n, v) for n, v, mk in re.findall(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)[ \t]*(?:;([^\\#\n]+))?",
                                          open(req).read(), re.M)
        if not mk.strip() or Marker(mk.strip()).evaluate()]
if mode == "strict":
    sys.stderr.write("ERROR:pip_audit._cli:x: Dependency not found on PyPI and could not be audited\n")
    sys.exit(1)
deps = [{"name": n, "version": v, "vulns": []} for n, v in pins]
rc = 0
if mode == "drop1" and req == "panel/install/requirements.txt":
    deps = deps[1:]
if mode == "skip1" and req == "panel/install/requirements.txt":
    deps[0] = {"name": deps[0]["name"], "skip_reason": "not on PyPI"}
if mode == "vuln" and req == "panel/install/requirements.txt":
    deps[0]["vulns"] = [{"id": "GHSA-p27a-fixd", "fix_versions": ["9.9"]},
                        {"id": "GHSA-p27b-nofx", "fix_versions": []}]
    rc = 1
json.dump({"dependencies": deps, "fixes": []}, open(out, "w"))
sys.exit(rc)
'''
_pa_tmp27 = _tf27.mkdtemp(prefix="lgsm-unit-p27-pa-")
try:
    _pa_run27 = ""
    try:
        _pa_run27 = _wf_run_block(_SC27, "Audit the panel's pins (pip-audit)")
    except StopIteration:
        pass
    check("pip-audit: the audit is one step, in the dependency-audit job",
          bool(_pa_run27) and "- name: Audit the panel's pins (pip-audit)" in _DA27)
    _stub27(_pa_tmp27, "pip-audit", _PA_STUB27)
    _pa_have_jq27 = _shutil27.which("jq") is not None
    check("pip-audit: jq is on PATH (the step reads pip-audit's JSON with it, as the runner does)",
          _pa_have_jq27)
    # The step's own marker reader, loaded by file: what it names is left out of the count.
    _pnh_spec27 = _ilu27.spec_from_file_location(
        "pins_not_here27", os.path.join(_root, ".github", "scripts", "pins_not_here.py"))
    _pnh27 = _ilu27.module_from_spec(_pnh_spec27)
    _pnh_spec27.loader.exec_module(_pnh27)
    _pa_off27 = {_f: _pnh27.pins_not_here(_read27(_f))
                 for _f in ("panel/install/requirements.txt", "panel/install/requirements-bootstrap.txt")}
    _pa_pins27 = {_f: len(_re27.findall(r"^[A-Za-z0-9._-]+==", _read27(_f), _re27.M))
                  - len(_pa_off27[_f]) for _f in _pa_off27}
    _pnh_sample27 = ('old==1.0 ; python_version < "3" \\\n    --hash=sha256:aa\n'
                     'new==2.0 ; python_version >= "3" \\\n    --hash=sha256:bb\n'
                     'bare==3.0 \\\n    --hash=sha256:cc\n# gone==9 ; python_version < "3"\n')
    try:
        _pnh_bad27 = _pnh27.pins_not_here('x==1 ; python_version <<< "3" \\\n    --hash=sha256:aa\n')
    except _pnh27.InvalidMarker:
        _pnh_bad27 = "raised"
    check("pip-audit: the marker reader names only a pin whose marker is false here, and raises on "
          "a marker it cannot evaluate (main() turns that into exit 1) (control)",
          _pnh27.pins_not_here(_pnh_sample27) == [("old==1.0", 'python_version < "3"')]
          and _pnh_bad27 == "raised", repr((_pnh27.pins_not_here(_pnh_sample27), _pnh_bad27)))
    # Sonar pythonsecurity:S8707: the file comes from argv, so only the two root lockfiles are
    # read, by name. A path (absolute, relative, through ..) to anything, even to one of them, is
    # refused with exit 2 before anything is opened.
    _pnh_refused27 = [_a for _a in ("../../etc/passwd", os.path.join(_root, "panel", "install", "requirements.txt"),
                                    "./requirements.txt", "tests/../requirements.txt", "", "requirements.txt",
                                    "./panel/install/requirements.txt")
                      if _pnh27.lockfile_path(_a) is not None]
    with open(os.devnull, "w", encoding="utf-8") as _null27, \
            _ctx27.redirect_stdout(_null27), _ctx27.redirect_stderr(_null27):
        _pnh_rcs27 = (_pnh27.main(["pins_not_here.py", "../../etc/passwd"]),
                      _pnh27.main(["pins_not_here.py", "panel/install/requirements.txt"]))
    check("pip-audit: the marker reader opens only panel/install/requirements.txt or requirements-bootstrap.txt, "
          "by that name, and refuses any other argument",
          not _pnh_refused27 and _pnh_rcs27 == (2, 0)
          and _pnh27.lockfile_path("panel/install/requirements.txt") == os.path.join(_root, "panel", "install", "requirements.txt"),
          repr((_pnh_refused27, _pnh_rcs27, _pnh27.lockfile_path("panel/install/requirements.txt"))))
    # `python` as the runner has it: this interpreter (setup-python's, with pip), so the step's
    # marker reader runs here exactly as there. P27_PYFAIL makes it fail.
    with open(os.path.join(_pa_tmp27, "python"), "w", encoding="utf-8") as _fh27:
        _fh27.write('#!/bin/sh\n[ -n "${P27_PYFAIL:-}" ] && exit 1\nexec %s "$@"\n' % sys.executable)
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: an owner-only stub the suite runs itself
    os.chmod(os.path.join(_pa_tmp27, "python"), 0o700)

    def _pa27(mode, **extra):
        _log = os.path.join(_pa_tmp27, "argv-%s.log" % mode)
        _env = dict(os.environ, PATH=_pa_tmp27 + ":" + os.environ.get("PATH", ""),
                    RUNNER_TEMP=_pa_tmp27, P27_LOG=_log, P27_MODE=mode, **extra)
        _rc, _out = _run_step27(_pa_run27, _env) if _pa_run27 else (None, "")
        _argv = ([_json27.loads(_l) for _l in open(_log, encoding="utf-8")]
                 if os.path.exists(_log) else [])
        return _rc, _out, _argv

    _rc, _out, _argv = _pa27("all")
    check("pip-audit: both lockfiles are audited with --strict --require-hashes --disable-pip, and "
          "nothing else is passed",
          [(_a[_a.index("-r") + 1], sorted(_t for _t in _a if _t.startswith("--")))
           for _a in _argv if "-r" in _a]
          == [(_f, ["--disable-pip", "--require-hashes", "--strict"])
              for _f in ("panel/install/requirements.txt", "panel/install/requirements-bootstrap.txt")], repr(_argv))
    check("pip-audit: a clean audit of every pin passes, and says how many it read",
          _rc == 0 and all("%s: audited %d of its %d pinned packages" % (_f, _n, _n) in _out
                           for _f, _n in _pa_pins27.items()) and min(_pa_pins27.values()) >= 1,
          "rc=%r pins=%r out=%r" % (_rc, _pa_pins27, _out[-600:]))
    # requirements.txt pinned dnspython twice, split at Python 3.11, until dnspython left the lock:
    # neither lockfile carries a marker now, so the audit counts every pin, and names none as
    # skipped. The reader's own handling of a marker is the control above.
    check("pip-audit: ...no pin is left out of the count as marked for another Python",
          _rc == 0 and _pa_off27 == {_f: [] for _f in _pa_off27} and "does not apply on this Python" not in _out,
          "off=%r out=%r" % (_pa_off27, _out[-600:]))
    _rc, _out, _argv = _pa27("all-pyfail", P27_PYFAIL="1")
    check("pip-audit: ...and markers it cannot evaluate fail the step, before pip-audit runs",
          _rc not in (0, None) and "could not evaluate its environment markers" in _out
          and _argv == [], "rc=%r argv=%r %s" % (_rc, _argv, _out[-400:]))
    _rc, _out, _ = _pa27("drop1")
    check("pip-audit: ...a pin the audit did not read fails the step, by file and count",
          _rc not in (0, None) and ("audited %d of the %d packages pinned in panel/install/requirements.txt"
                                    % (_pa_pins27["panel/install/requirements.txt"] - 1,
                                       _pa_pins27["panel/install/requirements.txt"])) in _out, _out[-400:])
    _rc, _out, _ = _pa27("skip1")
    check("pip-audit: ...a pin reported as skipped counts as not read", _rc not in (0, None)
          and "NOT checked" in _out, _out[-400:])
    _rc, _out, _ = _pa27("vuln")
    check("pip-audit: a finding fails the step and is named with its fix, or the lack of one",
          _rc not in (0, None) and "GHSA-p27a-fixd (fixed in 9.9)" in _out
          and "GHSA-p27b-nofx (no fix yet)" in _out and "::error::" in _out, _out[-600:])
    _rc, _out, _ = _pa27("strict")
    check("pip-audit: a pin it could not audit (--strict's exit) fails the step", _rc not in (0, None)
          and "pip-audit failed on panel/install/requirements.txt" in _out, _out[-400:])
finally:
    _shutil27.rmtree(_pa_tmp27, ignore_errors=True)
check("pip-audit: no step anywhere still runs pip-audit --no-deps (it does not stop the resolution)",
      "pip-audit --no-deps" not in _SC27 and "pip-audit" in _SC27)


# ── osv-scanner: every lockfile in the repository, each read, at any severity ───────────────────
# What is a lockfile here: every package-lock.json, and every pip-compile output (its header says
# so), wherever it lives. A new one that the step does not pass to osv-scanner fails this.
_LOCK_SKIP27 = {".git", ".claude", ".venv", "venv", "node_modules", "data", "__pycache__"}
_locks27 = set()
for _dp, _dns, _fns in os.walk(_root):
    _dns[:] = [_d for _d in _dns if _d not in _LOCK_SKIP27]
    for _fn in _fns:
        _rel = os.path.relpath(os.path.join(_dp, _fn), _root)
        if _fn == "package-lock.json":
            _locks27.add(_rel)
        elif _fn.endswith(".txt"):
            with open(os.path.join(_dp, _fn), encoding="utf-8", errors="replace") as _fh27:
                if "autogenerated by pip-compile" in _fh27.read(4096):
                    _locks27.add(_rel)
check("osv-scanner: the repository's lockfiles were found (gamedig's, the panel's two, the CI "
      "tools')",
      {"tools/gamedig/package-lock.json", "panel/install/requirements.txt", "panel/install/requirements-bootstrap.txt",
       ".github/ci-requirements/pip-audit.txt"} <= _locks27, repr(sorted(_locks27)))

_OSV_STUB27 = r'''
import json, os, sys
args = sys.argv[1:]
with open(os.environ["P27_LOG"], "a") as fh:
    fh.write(json.dumps(args) + "\n")
mode = os.environ.get("P27_MODE", "")
for i, a in enumerate(args):
    if a != "--lockfile":
        continue
    v = args[i + 1]
    path = v.split(":", 1)[1] if v.startswith("requirements.txt:") else v
    if mode == "omit:" + path:
        continue
    n = 0 if mode == "zero:" + path else 3
    print("Scanned %s file and found %d package%s" % (os.path.join(os.getcwd(), path), n,
                                                       "" if n == 1 else "s"))
sys.exit(1 if mode == "rc1" else 0)
'''
_osv_tmp27 = _tf27.mkdtemp(prefix="lgsm-unit-p27-osv-")


def _r15d_is_osv_config(arg):
    """Is argv element `arg` osv-scanner's config flag, `-config`/`--config`, with or without `=`?"""
    return _re27.match(r"--?config(?:=|$)", arg) is not None


try:
    _osv_run27 = ""
    try:
        _osv_run27 = _wf_run_block(_SC27, "Audit every lockfile (osv-scanner)")
    except StopIteration:
        pass
    _stub27(_osv_tmp27, "osv-scanner", _OSV_STUB27)

    def _osv27(mode):
        _log = os.path.join(_osv_tmp27, "argv-%d.log" % len(os.listdir(_osv_tmp27)))
        _env = dict(os.environ, RUNNER_TEMP=_osv_tmp27, P27_LOG=_log, P27_MODE=mode)
        _rc, _out = _run_step27(_osv_run27, _env) if _osv_run27 else (None, "")
        _argv = ([_json27.loads(_l) for _l in open(_log, encoding="utf-8")]
                 if os.path.exists(_log) else [])
        _osv_every27[:] = _argv          # every invocation, for the --config check below
        return _rc, _out, (_argv[0] if _argv else [])

    _osv_every27 = []

    _rc, _out, _argv = _osv27("")
    _osv_vals27 = [_argv[_i + 1] for _i, _a in enumerate(_argv[:-1]) if _a == "--lockfile"]
    _osv_paths27 = {(_v.split(":", 1)[1] if _v.startswith("requirements.txt:") else _v)
                    for _v in _osv_vals27}
    check("osv-scanner: the step scans every lockfile in the repository",
          _argv[:2] == ["scan", "source"] and _osv_paths27 == _locks27
          and len(_osv_vals27) == len(_locks27),
          "missing=%r extra=%r argv=%r" % (sorted(_locks27 - _osv_paths27),
                                           sorted(_osv_paths27 - _locks27), _argv[:6]))
    # `--config <file>` overrides the per-directory osv-scanner.toml the exemption gates below read
    # (osv-scanner's configuration docs): an exemption there would be read by nothing here. In
    # EVERY invocation the step makes, and in both spellings: osv-scanner's flag parser (urfave/cli
    # v3) takes `-config` exactly as `--config`, which this read past (review 1011e).
    _osv_cfg27 = [_a for _inv in _osv_every27 for _a in _inv if _r15d_is_osv_config(_a)]
    check("osv-scanner: ...with no --config of its own, so the exemptions read below are its only ones",
          bool(_osv_every27) and not _osv_cfg27, repr((_osv_cfg27, _osv_every27)))
    _osv_cfg_ctl27 = [_a for _a in ("-config=/tmp/x.toml", "-config", "--config", "--config=x",
                                    "--lockfile", "--configx", "-c") if _r15d_is_osv_config(_a)]
    check("osv-scanner: ...the flag is read in its one- and two-dash spellings (control)",
          _osv_cfg_ctl27 == ["-config=/tmp/x.toml", "-config", "--config", "--config=x"],
          repr(_osv_cfg_ctl27))
    check("osv-scanner: ...each pip lockfile with the requirements.txt: parse-as prefix (it picks a "
          "parser by file name), the npm one by its own name",
          bool(_osv_vals27) and all(_v.startswith("requirements.txt:") != _v.endswith(".json")
                                    for _v in _osv_vals27), repr(_osv_vals27))
    check("osv-scanner: ...and with every lockfile read, a clean scan passes and says so",
          _rc == 0 and "osv-scanner read %d of %d lockfiles." % (len(_locks27), len(_locks27)) in _out,
          "rc=%r %s" % (_rc, _out[-400:]))
    _rc, _out, _ = _osv27("zero:.github/ci-requirements/pip-audit.txt")
    check("osv-scanner: a lockfile read as no packages fails the step, by name",
          _rc not in (0, None) and "read no packages from: .github/ci-requirements/pip-audit.txt" in _out,
          _out[-400:])
    _rc, _out, _ = _osv27("omit:tools/gamedig/package-lock.json")
    check("osv-scanner: ...and so does one it never reported reading",
          _rc not in (0, None) and "read no packages from: tools/gamedig/package-lock.json" in _out,
          _out[-400:])
    _rc, _out, _ = _osv27("rc1")
    check("osv-scanner: a finding (its exit 1) fails the step, after the count is printed",
          _rc == 1 and "osv-scanner read" in _out, "rc=%r %s" % (_rc, _out[-300:]))
finally:
    _shutil27.rmtree(_osv_tmp27, ignore_errors=True)

# Pinned and checksummed (part19's Renovate gate covers the marker); both osv steps run even when
# pip-audit failed, so a Python finding never hides an npm one.
_osv_inst27 = _r13d_window(_DA27, "- name: Install osv-scanner", "- name: Audit every lockfile")
check("osv-scanner: installed from the release tag and checked against its sha256 before it runs",
      _re27.search(r"OSV_SCANNER_VERSION: 'v[0-9.]+'\n\s+OSV_SCANNER_SHA256: '[0-9a-f]{64}'",
                   _osv_inst27) is not None
      and "releases/download/${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" in _osv_inst27
      and -1 < _osv_inst27.find("sha256sum -c -") < _osv_inst27.find('chmod +x "${RUNNER_TEMP}/osv-scanner"'),
      _osv_inst27[-500:])
_osv_steps27 = [_b for _b in _DA27.split("\n      - ") if "osv-scanner" in _b.split("\n")[0]]
check("osv-scanner: both its steps run even when pip-audit failed (if: !cancelled()), skipped only on "
      "a documentation-only pull request",
      len(_osv_steps27) == 2
      and all("\n        if: ${{ !cancelled() && steps.scope.outputs.docs_only != 'true' }}\n"
              in "\n" + _b for _b in _osv_steps27),
      repr([_b[:80] for _b in _osv_steps27]))
check("dependency audit: the workflow runs it on every pull request, on main and daily",
      _re27.search(r"^  pull_request:\n    branches: \[ main \]\n(?!    paths)", _SC27, _re27.M)
      is not None and "\n  schedule:\n    - cron:" in _SC27 and "\n  push:\n" in _SC27)


# ── the exemptions: reasoned, expiring, and the same list in Dependency Review ──────────────────
# osv-scanner reads osv-scanner.toml from the scanned file's own directory only (docs, v2.7.0). Read
# as text: the 3.10 CI leg has no tomllib.
def _ignored27(text):
    """[[IgnoredVulns]] entries as dicts of their id, ignoreUntil and reason (raw text)."""
    _out = []
    # TOML allows blanks inside the brackets and a trailing comment, and osv-scanner honours both:
    # `^\[\[IgnoredVulns\]\]\s*$` did not split on `[[IgnoredVulns]]  # why`, so such an entry was
    # never parsed — and an undated, unreasoned ignore read as "no exemptions".
    for _blk in _re27.split(r"^\s*\[\[\s*IgnoredVulns\s*\]\]\s*(?:#.*)?$", text, flags=_re27.M)[1:]:
        _blk = _re27.split(r"^\s*\[", _blk, flags=_re27.M)[0]
        _id = _re27.search(r'^id = "([^"]+)"\s*$', _blk, _re27.M)
        _until = _re27.search(r"^ignoreUntil = (\d{4}-\d{2}-\d{2})\s*$", _blk, _re27.M)
        _reason = _re27.search(r'^reason = (?:"""(.*?)"""|"([^"\n]*)")', _blk, _re27.M | _re27.S)
        _out.append({"id": _id and _id.group(1), "until": _until and _until.group(1),
                     "reason": _reason and (_reason.group(1) or _reason.group(2) or "").strip()})
    return _out


def _declared27(text, word):
    """How many non-comment lines of `text` name `word`: what a parser of it must have read."""
    return sum(1 for _l in text.splitlines() if word in _l.split("#", 1)[0])


def _r14d_overrides27(text):
    """Lines of `text` that suppress findings outside [[IgnoredVulns]].

    osv-scanner also honours [[PackageOverrides]] with `ignore = true` / `vulnerability.ignore =
    true` (its configuration docs), which needs no id, no date and no reason, so this project
    refuses that form outright.
    """
    return [_l.strip() for _l in text.splitlines()
            if _re27.search(r"PackageOverrides|^\s*(?:vulnerability\s*\.\s*)?ignore\s*=",
                            _l.split("#", 1)[0])]


_osv_cfgs27, _osv_unread27, _osv_overrides27 = {}, [], {}
for _lk in sorted(_locks27):
    _cfg = os.path.join(_root, os.path.dirname(_lk), "osv-scanner.toml")
    if os.path.exists(_cfg):
        with open(_cfg, encoding="utf-8") as _fh27:
            _osv_txt27 = _fh27.read()
        if _r14d_overrides27(_osv_txt27):
            _osv_overrides27[os.path.relpath(_cfg, _root)] = _r14d_overrides27(_osv_txt27)
        _osv_cfgs27[os.path.relpath(_cfg, _root)] = _ignored27(_osv_txt27)
        if _declared27(_osv_txt27, "IgnoredVulns") != len(_osv_cfgs27[os.path.relpath(_cfg, _root)]):
            _osv_unread27.append(os.path.relpath(_cfg, _root))
_osv_ign27 = [_e for _es in _osv_cfgs27.values() for _e in _es]
# No specific advisory is named: an exemption is meant to be REMOVED once its package moves out of
# range (GHSA-ch52 outlived #417's bump, pinned here by id, and would have let 4.2.0 pass both
# dependency gates). An empty list is a good state, not a broken read.
# "is read": as many entries parsed as the file declares. The list is empty today, so a parser that
# read nothing passed every check below; this names a declared entry it did not parse.
check("osv-scanner.toml: gamedig's sits beside its lockfile, and every entry it declares is read",
      "tools/gamedig/osv-scanner.toml" in _osv_cfgs27 and not _osv_unread27,
      repr((_osv_cfgs27, _osv_unread27)))
check("osv-scanner.toml: ...an entry headed with blanks or a trailing comment is read (control)",
      [_e["id"] for _e in _ignored27('[[IgnoredVulns]]  # why\nid = "GHSA-a"\n\n'
                                     '[[ IgnoredVulns ]]\nid = "GHSA-b"\n')] == ["GHSA-a", "GHSA-b"])
_osv_bad27 = [_e for _e in _osv_ign27
              if not _e["id"] or not _e["until"] or len(_e["reason"] or "") < 80]
check("osv-scanner.toml: every exemption has an id, an ignoreUntil date and a written reason",
      not _osv_bad27, repr(_osv_bad27))
check("osv-scanner.toml: exemptions are [[IgnoredVulns]] only — no [[PackageOverrides]] ignore, "
      "which carries no id, date or reason", not _osv_overrides27, repr(_osv_overrides27))
check("osv-scanner.toml: ...and the inline and table forms of that ignore are both seen (control)",
      len(_r14d_overrides27('[[PackageOverrides]]\nname = "x"\necosystem = "npm"\n'
                            'vulnerability.ignore = true\n')) == 2
      and _r14d_overrides27('[[PackageOverrides]]\nname = "x"\nignore = true\n') != []
      and _r14d_overrides27('[[IgnoredVulns]]\nid = "GHSA-a"  # PackageOverrides is refused\n') == [])
check("osv-scanner.toml: ...and an entry with no date, or no reason, is caught (control)",
      [_e["id"] for _e in _ignored27('[[IgnoredVulns]]\nid = "GHSA-x"\nreason = "%s"\n\n'
                                     '[[IgnoredVulns]]\nid = "GHSA-y"\nignoreUntil = 2027-01-01\n'
                                     % ("r" * 90))
       if not _e["until"] or len(_e["reason"] or "") < 80] == ["GHSA-x", "GHSA-y"])

_DR27 = _read27(".github", "workflows", "dependency-review.yml")
_dr_sev27 = _re27.findall(r"^\s+fail-on-severity: (\S+)\s*$", _DR27, _re27.M)
check("dependency review: fails a pull request that adds an advisory of any severity "
      "(fail-on-severity: low, the action's default)", _dr_sev27 == ["low"], repr(_dr_sev27))
_dr_allow27 = _re27.findall(r"^\s+allow-ghsas: (.+?)\s*$", _DR27, _re27.M)
_dr_ids27 = [_i.strip() for _i in ",".join(_dr_allow27).split(",") if _i.strip()]
# Every allow-ghsas the workflow declares is one the line regex above read: one written another way
# (a block list, a quoted key) read as none, and "every id is dated" passed over an empty list. No
# `config-file:` either: an allow list kept in a separate file is one this never opens.
check("dependency review: every allow-ghsas line it declares is read, and none hides in a config-file",
      _declared27(_DR27, "allow-ghsas") == len(_dr_allow27) and not _declared27(_DR27, "config-file"),
      "%d declared, %d read; config-file lines %d" % (
          _declared27(_DR27, "allow-ghsas"), len(_dr_allow27), _declared27(_DR27, "config-file")))


def _dr_unreviewed27(ids, entries):
    return [_i for _i in ids if _i not in {_e["id"] for _e in entries if _e["until"]}]


check("dependency review: every allow-ghsas id is a dated osv-scanner exemption (one triage)",
      not _dr_unreviewed27(_dr_ids27, _osv_ign27),
      repr((_dr_ids27, _dr_unreviewed27(_dr_ids27, _osv_ign27))))
check("dependency review: ...and an id with no osv-scanner entry is caught (control)",
      _dr_unreviewed27(["GHSA-p27z-dated", "GHSA-p27z-none"],
                       [{"id": "GHSA-p27z-dated", "until": "2027-01-01"}]) == ["GHSA-p27z-none"])


# ── Dependabot: every entry waits out Renovate's release-age floor ──────────────────────────────
# Only the npm entry had a cooldown; the panel's pip set, the CI tools' and the Actions had none.
# Read per entry, with comment lines dropped: the npm entry's COMMENT says "cooldown:", and a scan
# of raw text read the entry before it as covered.
def _db_uncooled27(text, days):
    _src = "\n".join(_l for _l in text.splitlines() if not _l.lstrip().startswith("#"))
    _bad = []
    for _blk in _re27.split(r"\n(?=  - package-ecosystem: )", _src)[1:]:
        _m = _re27.search(r"\n    cooldown:\n      default-days: (\d+)\n", _blk + "\n")
        if not _m or int(_m.group(1)) != days:
            _bad.append(" ".join(_blk.split()[:5]))
    return _bad


with open(os.path.join(_root, ".github", "renovate.json"), encoding="utf-8") as _fh27:
    _rn_age27 = _re27.fullmatch(r"(\d+) days", _json27.load(_fh27).get("minimumReleaseAge") or "")
_DB27 = _read27(".github", "dependabot.yml")
_db_n27 = len(_re27.findall(r"^  - package-ecosystem: ", _DB27, _re27.M))
check("dependabot: every entry has a cooldown of Renovate's minimumReleaseAge",
      _rn_age27 is not None and _db_n27 >= 5
      and not _db_uncooled27(_DB27, int(_rn_age27.group(1))),
      repr((_rn_age27 and _rn_age27.group(0), _db_n27,
            _rn_age27 and _db_uncooled27(_DB27, int(_rn_age27.group(1))))))
check("dependabot: ...and an entry whose only cooldown is in a comment is caught (control)",
      _db_uncooled27('updates:\n  - package-ecosystem: "pip"\n    directory: "/"\n'
                     '    #   cooldown:\n    #     default-days: 7\n', 7)
      == ['- package-ecosystem: "pip" directory: "/"'])



def _db_direct_only27(text, folders):
    """Return the `folders` whose pip entry lets the packages under the named ones stand still.

    By default Dependabot's version updates move only what the .in file names.
    """
    _by = {}
    for _blk in _re27.split(r"(?m)^(?=  - package-ecosystem: )", text)[1:]:
        _m = _re27.match(r'  - package-ecosystem: "pip"\n    directory: "([^"]+)"\n', _blk)
        if _m:
            _by[_m.group(1)] = _blk
    return [_f for _f in folders
            if '\n    allow:\n      - dependency-type: "all"\n' not in _by.get(_f, "")]


# The lock every panel installs. Not the B3 image's: an add-on's packages get no version-update pull
# requests at all (the daily image and dependency scans still report a flaw in them).
_DB_SHIPPED27 = ["/panel/install"]
check("dependabot: the panel's lock gets updates for every package in it, not only the ones its .in "
      "names (SQLAlchemy stood still at 2.0.54 past GHSA-r8f3-r58r-x62g)",
      _db_direct_only27(_DB27, _DB_SHIPPED27) == [], repr(_db_direct_only27(_DB27, _DB_SHIPPED27)))
check("dependabot: ...and an entry without it, with it in a comment, or not there at all is caught (control)",
      _db_direct_only27('updates:\n  - package-ecosystem: "pip"\n    directory: "/a"\n'
                        '  - package-ecosystem: "pip"\n    directory: "/b"\n'
                        '    # allow:\n    #   - dependency-type: "all"\n'
                        '  - package-ecosystem: "pip"\n    directory: "/d"\n'
                        '    allow:\n      - dependency-type: "all"\n', ["/a", "/b", "/c", "/d"])
      == ["/a", "/b", "/c"])


def _db_pr_limit27(text, folder):
    """Return the open-pull-requests-limit of `folder`'s pip entry, or None without one."""
    _m = _re27.search(r'\n    directory: "' + _re27.escape(folder) + r'"\n(?:(?!  - package-ecosystem: ).*\n)*?'
                      r'    open-pull-requests-limit: (\d+)\n', text)
    return int(_m.group(1)) if _m else None


check("dependabot: a new release of a package in the B3 add-on's image opens no pull request here",
      _db_pr_limit27(_DB27, "/panel/addon_images/b3") == 0, repr(_db_pr_limit27(_DB27, "/panel/addon_images/b3")))
check("dependabot: ...read from that entry alone, and the panel's own still opens them (control)",
      (_db_pr_limit27(_DB27, "/panel/install"), _db_pr_limit27(
          '    directory: "/a"\n    labels: []\n  - package-ecosystem: "pip"\n    directory: "/b"\n'
          '    open-pull-requests-limit: 3\n', "/a")) == (5, None))


# ── Semgrep: the lockfile, and mcp pinned apart ────────────────────────────────────────────────
# semgrep 1.183.0, the pinned release (1.179.0 to 1.182.x alike), declares mcp==1.29.0 exactly, and
# 1.29.0 has GHSA-84m7-p3x7-pcfv, so mcp is compiled out of semgrep.txt (--unsafe-package) and pinned in semgrep-mcp.txt, the two
# installed together with --no-deps. The same split was made for PyJWT in #375 and undone in #391;
# semgrep.in says when to undo this one.
_SG27 = _job27(_SC27, "sast-semgrep")
_sg_inst27 = [_t for _w, _t in _ci_installs if _w == "security-code.yml"
              and any(_x.startswith(".github/ci-requirements/semgrep") for _x in _t)]
_sg_txt27 = _read27(".github", "ci-requirements", "semgrep.txt")
_sg_mcp27 = _read27(".github", "ci-requirements", "semgrep-mcp.txt")
_sg_in27 = _read27(".github", "ci-requirements", "semgrep.in")
check("semgrep: the job installs semgrep.txt, semgrep-mcp.txt and semgrep-wcmatch.txt, "
      "hash-checked, wheels only, --no-deps",
      len(_sg_inst27) == 1
      and [_sg_inst27[0][_i + 1] for _i, _t in enumerate(_sg_inst27[0]) if _t == "-r"]
      == [".github/ci-requirements/semgrep.txt", ".github/ci-requirements/semgrep-mcp.txt",
          ".github/ci-requirements/semgrep-wcmatch.txt"]
      and {"--require-hashes", "--no-deps", "--only-binary"} <= set(_sg_inst27[0])
      and "-r .github/ci-requirements/semgrep-mcp.txt" in " ".join(_SG27.split()),
      repr(_sg_inst27))


def _sg_pins27(text):
    """{name: version} of a pip-compile lockfile's pins."""
    return {_m.group(1).lower(): _m.group(2)
            for _m in _re27.finditer(r"^([A-Za-z0-9._-]+)==(\S+) \\$", text, _re27.M)}


_sg_p27, _sg_mp27 = _sg_pins27(_sg_txt27), _sg_pins27(_sg_mcp27)
_sg_ver27 = tuple(int(_x) for _x in _re27.findall(r"\d+", _sg_mp27.get("mcp", "0"))[:3])
check("semgrep: mcp is compiled out of semgrep.txt by name, and semgrep-mcp.txt pins a fixed one "
      "(>= 1.30.0, GHSA-84m7-p3x7-pcfv) with hashes",
      _re27.search(r"^#    pip-compile (?!.*--allow-unsafe).*--unsafe-package=mcp ", _sg_txt27, _re27.M)
      is not None and "mcp" not in _sg_p27 and "semgrep" in _sg_p27
      and _re27.search(r"^mcp==\S+ \\\n    --hash=sha256:[0-9a-f]{64}", _sg_mcp27, _re27.M) is not None
      and _sg_ver27 >= (1, 30, 0) and "--unsafe-package=mcp" in _sg_in27,
      repr((_sg_mp27.get("mcp"), sorted(_sg_p27)[:3])))
# --no-deps would let the two files disagree: the same package at two versions fails the install,
# and semgrep-mcp.txt's -c line is what keeps them equal. Every package it pins besides mcp must be
# semgrep.txt's own version.
_sg_drift27 = sorted(_n for _n, _v in _sg_mp27.items() if _n != "mcp" and _sg_p27.get(_n) != _v)
check("semgrep: semgrep-mcp.txt is constrained by semgrep.txt, and pins nothing at another version",
      _re27.search(r"^-c semgrep\.txt$", _read27(".github", "ci-requirements", "semgrep-mcp.in"),
                   _re27.M) is not None and len(_sg_mp27) > 1 and not _sg_drift27, repr(_sg_drift27))
# wcmatch before 11.2 has GHSA-53pm-wgxf-c6qf and semgrep declares ~=8.3, so wcmatch (with bracex,
# which 11.2 needs newer) is compiled out of semgrep.txt and pinned in semgrep-wcmatch.txt.
_sg_wc27 = _read27(".github", "ci-requirements", "semgrep-wcmatch.txt")
_sg_wp27 = _sg_pins27(_sg_wc27)
_sg_wv27 = tuple(int(_x) for _x in _re27.findall(r"\d+", _sg_wp27.get("wcmatch", "0"))[:2])
_sg_wdrift27 = sorted(_n for _n, _v in _sg_wp27.items() if _n not in ("wcmatch", "bracex") and _sg_p27.get(_n) != _v)
check("semgrep: wcmatch and bracex are compiled out of semgrep.txt by name; semgrep-wcmatch.txt pins a fixed "
      "wcmatch (>= 11.2, GHSA-53pm-wgxf-c6qf) with hashes, constrained by semgrep.txt",
      all(_re27.search(r"^#    pip-compile (?!.*--allow-unsafe).*--unsafe-package=%s " % _n, _sg_txt27, _re27.M)
          for _n in ("bracex", "wcmatch")) and not {"wcmatch", "bracex"} & set(_sg_p27) and _sg_wv27 >= (11, 2)
      and all(_re27.search(r"^%s==\S+ \\\n    --hash=sha256:[0-9a-f]{64}" % _n, _sg_wc27, _re27.M) for _n in ("wcmatch", "bracex"))
      and "--unsafe-package=wcmatch" in _sg_in27 and not _sg_wdrift27
      and _re27.search(r"^-c semgrep\.txt$", _read27(".github", "ci-requirements", "semgrep-wcmatch.in"), _re27.M) is not None,
      repr((_sg_wp27, _sg_wdrift27)))
# --no-deps turns off pip's check that a lockfile is the whole closure; that is how the first
# semgrep workaround hid a vulnerable PyJWT. Two installs use it, each followed by a pip check that
# tolerates only what its lockfile's header names with --unsafe-package: complexity.yml, whose
# lockfile leaves out pylint-celery (sdist only), and the Semgrep job, which pins mcp apart.
_PC_STEP27 = "The installed tools are the whole closure, apart from what the lockfile leaves out"
_SG_PC_STEP27 = "The installed tools are the whole closure, apart from what the lockfile pins apart"
_CX27 = _read27(".github", "workflows", "complexity.yml")
# (The panel's own requirements.txt goes in --no-deps everywhere too, for dnspython; part193 holds
# those installs and the check after each.)
_nodeps27 = sorted(_w for _w, _t in _ci_installs if "--no-deps" in _t and "panel/install/requirements.txt" not in _t)


def _follows27(text, before, step):
    """True when the step named `step` comes after the --no-deps install and before `before`."""
    _n = "- name: " + step
    return (_n in text and "--no-deps\n" in text and before in text
            and text.index("--no-deps\n") < text.index(_n) < text.index(before))


check("workflows: --no-deps only in complexity.yml and the Semgrep job, and pip check follows each",
      _ci_installs and _nodeps27 == ["complexity.yml", "security-code.yml"]
      and [_t for _w, _t in _ci_installs if _w == "security-code.yml" and "--no-deps" in _t] == _sg_inst27
      and _follows27(_CX27, "complexity_gate.py --self-test", _PC_STEP27)
      and _follows27(_SG27, "- name: Semgrep scan", _SG_PC_STEP27),
      repr(_nodeps27))


def _pipcheck27(report):
    """complexity.yml's pip-check step, run with `python -m pip check` answering `report`."""
    if ("- name: " + _PC_STEP27) not in _CX27:
        return 99, "no such step"
    with _tf27.TemporaryDirectory() as _d:
        _bin = os.path.join(_d, "bin")
        os.mkdir(_bin)
        _stub27(_bin, "python", "import sys\nsys.stdout.write(%r)\nsys.exit(%d)\n"
                % (report, 0 if report.startswith("No broken") else 1))
        _env = dict(os.environ, PATH=_bin + os.pathsep + os.environ.get("PATH", ""))
        return _run_step27(_wf_run_block(_CX27, _PC_STEP27), _env)


_PC_CELERY27 = "prospector 1.19.1 requires pylint-celery, which is not installed.\n"
_pc_ok27 = _pipcheck27(_PC_CELERY27)
_pc_clean27 = _pipcheck27("No broken requirements found.\n")
_pc_missing27 = _pipcheck27("pylint 4.1.2 requires astroid, which is not installed.\n" + _PC_CELERY27)
_pc_version27 = _pipcheck27("pylint 4.1.2 has requirement astroid<=4.4,>=4.3.3, but you have astroid 3.0.0.\n")
check("complexity job: pip check passes the lockfile's own --unsafe-package omission, and a clean report",
      _pc_ok27[0] == 0 and _pc_clean27[0] == 0, repr((_pc_ok27, _pc_clean27)))
check("complexity job: ...and fails on any other missing or mismatched requirement, naming it",
      _pc_missing27[0] != 0 and "::error::" in _pc_missing27[1]
      and "requires astroid" in _pc_missing27[1].split("::error::", 1)[1]
      and _pc_version27[0] != 0 and "has requirement astroid" in _pc_version27[1].split("::error::", 1)[1],
      repr((_pc_missing27, _pc_version27)))


def _sg_pipcheck27(report):
    """The Semgrep job's pip-check step, run with `python -m pip check` answering `report`."""
    if ("- name: " + _SG_PC_STEP27) not in _SG27:
        return 99, "no such step"
    with _tf27.TemporaryDirectory() as _d:
        _bin = os.path.join(_d, "bin")
        os.mkdir(_bin)
        _stub27(_bin, "python", "import sys\nsys.stdout.write(%r)\nsys.exit(%d)\n"
                % (report, 0 if report.startswith("No broken") else 1))
        _env = dict(os.environ, PATH=_bin + os.pathsep + os.environ.get("PATH", ""))
        return _run_step27(_wf_run_block(_SG27, _SG_PC_STEP27), _env)


# The report pip check gives with semgrep-mcp.txt and semgrep-wcmatch.txt installed (measured in
# python:3.11-slim), built from the pins so a Dependabot bump of any of the files moves it too.
# The OpenTelemetry family is in semgrep.txt again (semgrep 1.188.0 asks for the fixed 1.45 line), so
# pip check reports nothing for it.
_SG_OTEL27 = ""
_SG_PIN27 = "semgrep %s has requirement mcp==1.29.0, but you have mcp %s.\n" % (
    _sg_p27.get("semgrep"), _sg_mp27.get("mcp")) + _SG_OTEL27 + (
    "semgrep %s has requirement wcmatch~=8.3, but you have wcmatch %s.\n" % (_sg_p27.get("semgrep"), _sg_wp27.get("wcmatch")))
_sg_ok27 = _sg_pipcheck27(_SG_PIN27)
# A clean report means semgrep no longer pins mcp, and another requirement means it needs a
# different one: both fail, so the split is undone or its record updated (review 1015c: any
# `semgrep … has requirement mcp…` against the pinned version passed, and so did a clean report).
_sg_clean27 = _sg_pipcheck27("No broken requirements found.\n")
_sg_newer27 = _sg_pipcheck27("semgrep %s has requirement mcp>=1.31.0, but you have mcp %s.\n" % (
    _sg_p27.get("semgrep"), _sg_mp27.get("mcp")) + _SG_OTEL27)
_sg_other27 = _sg_pipcheck27("semgrep %s has requirement mcp==1.29.0, but you have mcp 1.28.0.\n"
                             % _sg_p27.get("semgrep") + _SG_OTEL27)
_sg_gone27 = _sg_pipcheck27("semgrep %s requires mcp, which is not installed.\n" % _sg_p27.get("semgrep")
                            + _SG_OTEL27)
_sg_dep27 = _sg_pipcheck27("mcp %s requires httpx-sse, which is not installed.\n%s"
                           % (_sg_mp27.get("mcp"), _SG_PIN27))
check("semgrep job: pip check passes semgrep's own mcp pin, as semgrep-mcp.in records it, against the "
      "version semgrep-mcp.txt installs",
      _sg_ok27[0] == 0 and "# semgrep-pins: mcp==1.29.0" in _read27(".github", "ci-requirements", "semgrep-mcp.in"),
      repr(_sg_ok27))
check("semgrep job: ...and fails, naming the record, when semgrep stops pinning mcp (a clean report) or "
      "requires another version of it",
      all(_r[0] not in (0, 99) and "no longer reports semgrep pinning mcp" in _r[1].split("::error::", 1)[-1]
          for _r in (_sg_clean27, _sg_newer27)), repr((_sg_clean27, _sg_newer27)))
check("semgrep job: ...and fails on mcp at any other version, mcp missing, or any other missing "
      "requirement, naming it",
      all(_r[0] not in (0, 99) and "::error::" in _r[1] for _r in (_sg_other27, _sg_gone27, _sg_dep27))
      and "mcp 1.28.0" in _sg_other27[1].split("::error::", 1)[1]
      and "requires mcp, which" in _sg_gone27[1].split("::error::", 1)[1]
      and "requires httpx-sse" in _sg_dep27[1].split("::error::", 1)[1],
      repr((_sg_other27, _sg_gone27, _sg_dep27)))

# ── gitleaks: the `git` command, and the `[[allowlists]]` table ─────────────────────────────────
# v8.19.0 deprecated `detect` (hidden, still there), v8.25.0 replaced `[allowlist]`. A release that
# removed either would turn the required secret scan red, or worse, ignore the placeholders' table.
_GL27 = _read27(".github", "workflows", "security.yml")
_GL_BIN27 = "/tmp/gitleaks"  # nosec B108 - the path security.yml installs to; read as text, never written
_gl_src27 = _re27.sub(r"\\\n\s*", " ", "\n".join(_l for _l in _GL27.splitlines()
                                                  if not _l.lstrip().startswith("#")))
_gl_calls27 = [" ".join(_l.split()) for _l in _gl_src27.splitlines() if _GL_BIN27 + " " in _l]
# Three scans: a PR's range twice (the base's config, then its own; part37 holds why), and the full
# history of anything else.
check("gitleaks: every scan runs `gitleaks git` on the checkout, with a config, redacted, failing "
      "on a finding; the PR's two over the PR's range",
      len(_gl_calls27) == 3
      and all(_c.startswith(_GL_BIN27 + " git --config ")
              and _c.endswith(" --redact --verbose --exit-code 1 .") for _c in _gl_calls27)
      and sum(_c.startswith(_GL_BIN27 + " git --config .github/gitleaks.toml ") for _c in _gl_calls27) == 2
      and sum('--log-opts "${BASE_SHA}..${HEAD_SHA}"' in _c for _c in _gl_calls27) == 2,
      repr(_gl_calls27))
check("gitleaks: no deprecated command (detect, protect) is run",
      not _re27.search(_re27.escape(_GL_BIN27) + r" (detect|protect)\b", _gl_src27))
_GLT27 = "\n".join(_l for _l in _read27(".github", "gitleaks.toml").splitlines()
                   if not _l.lstrip().startswith("#"))
check("gitleaks: the config's allowlist is an [[allowlists]] table, not the deprecated [allowlist]",
      _re27.findall(r"^[ \t]*(\[\[?allowlists?\]\]?)[ \t]*$", _GLT27, _re27.M) == ["[[allowlists]]"],
      repr(_re27.findall(r"^[ \t]*(\[\[?allowlists?\]\]?)[ \t]*$", _GLT27, _re27.M)))
