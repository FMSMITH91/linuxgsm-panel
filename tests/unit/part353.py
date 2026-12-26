"""Part 353 of the unit suite: scheduled checks on outside sources, signing, the access logs' days and the docs' claims.

1. A scheduled job's check lands on main's newest commit, where the panels' update gate and deploy.yml read a
   failure as a broken release. The jobs that judge an outside source (the daily image scan, the release sources,
   the CDNs' lists) warn on their steps, never fail the check; no job carries continue-on-error, which leaves its
   check `failure`.
2. Signing: sign-release shows every value the add-on catalog changes before it asks (or before --yes signs), and
   signs that commit of `catalog`, never one that arrived meanwhile; a catalog that takes an image, a download or a
   followed release from a source the published one does not is signed only when that source is named. main reaches
   `catalog` as a pull request the Catalog job can judge, never as a push.
3. A release that follows an unsigned commit is judged from the last signed one: a fix that sat unsigned is offered.
4. "Keep access logs (days)" reaches the host: from the Security settings, through the proxy's configuration, into the
   settings of the journal that holds the logs.
5. What the docs and the delete-host dialog say is what the code does.

HOW IT RUNS. The workflow files are read as text with part29's readers, and a warning step's own block is run by
bash. The signing scripts run over part293's throwaway repository, key and stand-in GitHub CLI. The setting goes
through part12's app and part302's helper rig; nothing reaches a host (part12's tripwire is armed).
"""
import os
import re as _re353

from unit.part01 import _root, check, eq
from unit.part29 import _code29, _job29, _run29, _runbody29, _steps29, _wf29

# The jobs whose failure says something about an outside source, not about the commit their check lands on.
_OUTSIDE353 = (("addon-images.yml", "scan", ["apply", "plan", "scan"], "${{ env.WARN_ONLY == 'true' }}"),
               ("site-app-versions.yml", "versions", ["check"], "true"),
               ("cdn-ranges.yml", "ranges", ["check", "propose"], "true"))


# ── 1. scheduled checks on outside sources ──────────────────────────────────────────────────────
def _minutes353(text, indent):
    return [int(n) for n in _re353.findall(r"(?m)^ {%d}timeout-minutes: ([0-9]+)" % indent, text)]


def _step_ids353(steps):
    return [(_re353.findall(r"(?m)^ {8}id: (\S+)$", s) or [""])[0] for s in steps]


def _working353(steps):
    """The steps that run something, but the scope step (it only reads a pull request's file list) and the warning."""
    return [s for s in steps if "run:" in s and "id: scope" not in s and "::warning" not in s]


def _warns353(name, job, ids, value):
    """(ids of the job's working steps, those that only warn, its steps' time fits the job's, the warning printed)."""
    block = _code29(_job29(_wf29(name), job))
    steps = _steps29(block)
    work = _working353(steps)
    soft = [s for s in work if "\n        continue-on-error: %s\n" % value in s]
    say = "".join([s for s in steps if "::warning" in s][:1])
    out = _run29(["bash", "-c", _runbody29(say)]).stdout
    return (_step_ids353(work), _step_ids353(soft), sum(_minutes353("".join(work), 8)) < _minutes353(block, 4)[0],
            out.startswith("::warning title=") and [i for i in ids if i not in say and "steps.*.outcome" not in say] == [])


def _s353_schedules():
    folder = os.path.join(_root, ".github", "workflows")
    jobs = [n for n in sorted(os.listdir(folder)) if _re353.search(r"(?m)^ {4}continue-on-error:", _code29(_wf29(n)))]
    eq("scheduled checks: no job carries continue-on-error (its workflow run turns green, but its check stays "
       "`failure` on main's newest commit, which holds back every panel's update)", jobs, [])
    for name, job, ids, value in _OUTSIDE353:
        eq("scheduled checks (%s): each step that judges an outside source warns instead of failing the job's check, "
           "ends before the job would time out, and the run says so in a warning" % name,
           _warns353(name, job, ids, value), (ids, ids, True, True))
    code = _code29(_wf29("addon-images.yml"))
    check("scheduled checks (addon-images.yml): a pull request's scan, and a push's to `catalog`, still fails its "
          "check on a finding (control: only a run of main warns)",
          "WARN_ONLY: ${{ github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && github.ref == "
          "'refs/heads/main') }}" in code and code.count("continue-on-error:") == 3
          and code.count("WARN_ONLY:") == 1)


_s353_schedules()
