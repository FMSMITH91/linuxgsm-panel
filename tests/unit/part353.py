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
import json as _json353
import os
import re as _re353
import shutil as _sh353

from unit import part293 as _p293
from unit import part302 as _p302
from unit.part01 import _root, check, eq, skip
from unit.part12 import _P9_TRIPPED, _p9, _p9_arm, _p9_patch, _p9_restore_all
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


def _fits353(work, block):
    """Whether every working step has a limit of its own, all of them together inside the job's."""
    limits = [_minutes353(s, 8) for s in work]
    return all(limits) and sum(sum(m) for m in limits) < _minutes353(block, 4)[0]


def _warns353(name, job, ids, value):
    """(ids of the job's working steps, those that only warn, its steps' time fits the job's, the warning printed)."""
    block = _code29(_job29(_wf29(name), job))
    steps = _steps29(block)
    work = _working353(steps)
    soft = [s for s in work if "\n        continue-on-error: %s\n" % value in s]
    say = "".join([s for s in steps if "::warning" in s][:1])
    out = _run29(["bash", "-c", _runbody29(say)]).stdout
    return (_step_ids353(work), _step_ids353(soft), _fits353(work, block),
            out.startswith("::warning title=") and [i for i in ids if i not in say and "steps.*.outcome" not in say] == [])


def _s353_schedules():
    folder = os.path.join(_root, ".github", "workflows")
    jobs = [n for n in sorted(os.listdir(folder)) if _re353.search(r"(?m)^ {4}continue-on-error:", _code29(_wf29(n)))]
    eq("scheduled checks: no job carries continue-on-error (its workflow run turns green, but its check stays "
       "`failure` on main's newest commit, which holds back every panel's update)", jobs, [])
    for name, job, ids, value in _OUTSIDE353:
        eq("scheduled checks (%s): each step that judges an outside source warns instead of failing the job's check, "
           "has a limit that ends it before the job would time out, and the run says so in a warning" % name,
           _warns353(name, job, ids, value), (ids, ids, True, True))
    code = _code29(_wf29("addon-images.yml"))
    check("scheduled checks (addon-images.yml): a pull request's scan, and a push's to `catalog`, still fails its "
          "check on a finding (control: only a run of main warns)",
          "WARN_ONLY: ${{ github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && github.ref == "
          "'refs/heads/main') }}" in code and code.count("continue-on-error:") == 3
          and code.count("WARN_ONLY:") == 1)


# ── 2. the catalog is shown before it is signed ─────────────────────────────────────────────────
_BLUEMAP353 = "ghcr.io/bluemap-minecraft/bluemap"
_OTHER353 = "ghcr.io/someone-else/bluemap"
# part293's stand-in, which also moves `catalog` to a commit nobody was shown while sign-release publishes.
_MOVEGH353 = r'''#!/bin/bash
case "$1 $2" in
    "api --paginate") cat "${FAKEGH293_CHECKS}" ;;
    "release view") [ ! -s "${MOVE353}" ] || git --git-dir "${BARE353}" update-ref refs/heads/catalog "$(cat "${MOVE353}")"
                    exit 1 ;;
    *) exit 0 ;;
esac
'''


def _bluemap353(source, digit):
    """Today's catalog with BlueMap's image at `source`, its digest 64 times `digit`."""
    src = _json353.loads(_p293._read293(_p293._CATALOG293))
    return _p293._src293(dict(src, addons=dict(src["addons"], bluemap={"image": source + "@sha256:" + digit * 64})))


def _catalog353(rig, text):
    """Commit `text` as the catalog on the `catalog` branch and go back to main; the commit id."""
    _p293._git293("-C", rig["dev"], "fetch", "-q", "origin", "+refs/heads/catalog:refs/remotes/origin/catalog")
    _p293._git293("-C", rig["dev"], "checkout", "-q", "--detach", "refs/remotes/origin/catalog")
    sha = _p293._commit293(rig, {"panel/addon_images/catalog.json": text}, branch="catalog")
    _p293._git293("-C", rig["dev"], "checkout", "-q", "main")
    return sha


def _main353(rig, files):
    return _p293._commit293(rig, files)


def _release353(rig, sha, *flags, typed=None, **extra):
    argv = ["bash", os.path.join(_root, "tools", "sign-release.sh")] + (["--yes"] if typed is None else [])
    return _p293._run293(argv + list(flags) + [sha], cwd=rig["dev"], env=_p293._env293(rig, **extra),
                         input="" if typed is None else typed + "\n")


def _published353(rig):
    """(the published catalog's BlueMap image, the commit it came from)."""
    pub = _json353.loads(_p293._blob293(rig, "catalog/latest.json") or "{}")
    return (pub.get("addons", {}).get("bluemap", {}).get("image", ""),
            (_p293._blob293(rig, "catalog/latest.source") or " ").split()[-1:])


def _rig353():
    """A rig whose main and catalog are signed once, catalog holding BlueMap's image at digest aaaa."""
    rig = _p293._rig293()
    base = _main353(rig, {"panel/a.py": "A = 1\n"})
    _p293._git293("-C", rig["dev"], "push", "-q", "origin", base + ":refs/heads/catalog")
    _p293._checks293(rig["sb"], _p293._GREEN293 + _p293._CATGREEN293)
    _catalog353(rig, _bluemap353(_BLUEMAP353, "a"))
    first = _release353(rig, base)
    return rig, first.returncode == 0 and _published353(rig)[0].endswith("a" * 64)


def _order353(out, *marks):
    """Whether every mark is in `out`, in this order."""
    at = [out.find(m) for m in marks]
    return -1 not in at and at == sorted(at)


def _s353_shown():
    rig, ready = _rig353()
    cat = _catalog353(rig, _bluemap353(_BLUEMAP353, "b"))
    rel = _main353(rig, {"panel/a.py": "A = 2\n"})
    line = "bluemap.image: %s@sha256:%s -> %s@sha256:%s" % (_BLUEMAP353, "a" * 64, _BLUEMAP353, "b" * 64)
    no = _release353(rig, rel, typed="0" * 12)
    eq("sign-release: the catalog's changes (each value, old and new) are printed before the typed confirmation, and a "
       "wrong answer signs neither the release nor the catalog",
       (ready, _order353(no.stdout, line, "Type the first 12 characters"), no.returncode != 0,
        _published353(rig)[0][-64:], _p293._blob293(rig, "main/%s.sig" % rel)),
       (True, True, True, "a" * 64, None))
    yes = _release353(rig, rel)
    eq("sign-release --yes: the catalog's changes are printed before anything is signed, then that commit is published "
       "(control: a digest in the same repository needs no name)",
       (yes.returncode, _order353(yes.stdout, line, "--yes given", "sign-catalog: published"), _published353(rig)),
       (0, True, ("%s@sha256:%s" % (_BLUEMAP353, "b" * 64), [cat])))


def _s353_moved():
    rig, ready = _rig353()
    shown = _catalog353(rig, _bluemap353(_BLUEMAP353, "c"))
    unseen = _catalog353(rig, _bluemap353(_BLUEMAP353, "d"))
    _p293._git293("--git-dir", rig["bare"], "update-ref", "refs/heads/catalog", shown)
    _p293._write293(rig["gh"], _MOVEGH353)
    move = os.path.join(rig["sb"], "move")
    _p293._write293(move, unseen)
    rel = _main353(rig, {"panel/a.py": "A = 3\n", "docs/CHANGELOG.md": _CHANGELOG353 % ("A fix.", "")})
    r = _release353(rig, rel, MOVE353=move, BARE353=rig["bare"])
    tip = _p293._git293("--git-dir", rig["bare"], "rev-parse", "refs/heads/catalog")
    eq("sign-release: a commit that reaches `catalog` after its changes were shown is not signed; the one shown is",
       (ready, r.returncode, tip == unseen, _published353(rig)),
       (True, 0, True, ("%s@sha256:%s" % (_BLUEMAP353, "c" * 64), [shown])))


def _s353_new_source():
    rig, ready = _rig353()
    cat = _catalog353(rig, _bluemap353(_OTHER353, "e"))
    rel = _main353(rig, {"panel/a.py": "A = 4\n"})
    no = _release353(rig, rel)
    eq("sign-release --yes: a catalog whose image comes from another repository than the published one is not signed "
       "(the release is), and the output names the field, both repositories and the option that accepts it",
       (ready, no.returncode, _published353(rig)[0][-64:], _p293._blob293(rig, "main/%s.sig" % rel) is not None,
        "NEW SOURCE: addons.bluemap.image is now taken from %s (published: %s)" % (_OTHER353, _BLUEMAP353) in no.stdout,
        "--allow-source " + _OTHER353 in no.stdout, "will NOT be signed" in no.stdout),
       (True, 0, "a" * 64, True, True, True, True))
    direct = _p293._sign293(rig, cat, SIGN_CATALOG_BRANCH="catalog")
    wrong = _p293._sign293(rig, cat, "--allow-source", _BLUEMAP353, SIGN_CATALOG_BRANCH="catalog")
    typed = _p293._sign293(rig, cat, typed=cat[:12], SIGN_CATALOG_BRANCH="catalog")
    eq("sign-catalog: ...nor by itself, with --yes, with another source named or with the commit id typed",
       ([r.returncode != 0 for r in (direct, wrong, typed)], _published353(rig)[0][-64:]), ([True] * 3, "a" * 64))
    review = _p293._sign293(rig, cat, "--review", "--allow-source", _OTHER353, SIGN_CATALOG_BRANCH="catalog")
    kept = _published353(rig)[0][-64:]
    ok = _release353(rig, rel, "--allow-source", _OTHER353)
    eq("sign-release --allow-source <repository>: the same catalog is published once its new repository is named "
       "(control); --review alone signs nothing",
       (review.returncode, kept, ok.returncode, _published353(rig)),
       (0, "a" * 64, 0, ("%s@sha256:%s" % (_OTHER353, "e" * 64), [cat])))


# GitHub's half of the sync: refs, merges and pull requests, on the rig's own bare repository.
_SYNCGH353 = r'''#!/bin/bash
printf '%s\n' "$*" >> "${FAKEGH293_LOG}"
val() { local k="$1"; shift; for a in "$@"; do case "$a" in "$k="*) printf '%s' "${a#*=}" ;; esac; done; }
export GIT_DIR="${BARE353}"
case "$*" in
    "api --paginate"*) cat "${FAKEGH293_CHECKS}" ;;
    "release view"*) exit 1 ;;
    *"/git/refs "*) git show-ref -q --verify "$(val ref "$@")" && exit 1
                    git update-ref "$(val ref "$@")" "$(val sha "$@")" ;;
    *"/merges "*) b="refs/heads/$(val base "$@")"; h="$(val head "$@")"
                  tree="$(git merge-tree --write-tree "$b" "$h" 2>/dev/null)" || exit 1
                  git merge-base --is-ancestor "$h" "$b" \
                      || git update-ref "$b" "$(git commit-tree -p "$b" -p "$h" -m merge "${tree%%$'\n'*}")" ;;
    *"/pulls?"*) cat "${BARE353}/pull" 2>/dev/null; exit 0 ;;
    *"/pulls "*) echo 7 | tee "${BARE353}/pull" ;;
esac
'''


def _catalog_job353(rig, sha):
    """The Catalog job's "alone" step on commit `sha`: (passed, its error line)."""
    _p293._git293("-C", rig["dev"], "fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*")
    _p293._git293("-C", rig["dev"], "checkout", "-q", "--detach", sha)
    r = _p293._run293(["bash", "-c", _p293._catalog_step293()], cwd=rig["dev"], env=_p293._ENV293)
    _p293._git293("-C", rig["dev"], "checkout", "-q", "-f", "main")
    return r.returncode == 0, [ln for ln in r.stdout.split("::error::")[1:]]


def _s353_sync():
    rig, ready = _rig353()
    _p293._write293(rig["gh"], _SYNCGH353)

    def ref(name):
        return _p293._git293("--git-dir", rig["bare"], "rev-parse", "refs/heads/" + name)

    def holds(sha, branch="catalog-sync"):
        return _p293._run293(["git", "--git-dir", rig["bare"], "merge-base", "--is-ancestor", sha, "refs/heads/" + branch],
                             cwd=rig["dev"], env=_p293._ENV293).returncode == 0
    tip = ref("catalog")
    one = _main353(rig, {"panel/a.py": "A = 6\n"})
    r1 = _release353(rig, one, BARE353=rig["bare"])
    eq("sign-release (sync): main reaches `catalog` as a pull request from catalog-sync, `catalog`'s tip plus the release "
       "merged by GitHub; `catalog` itself is not moved, and the output says how to merge it",
       (ready, r1.returncode, ref("catalog") == tip, holds(tip), holds(one),
        "gh pr merge 7 --merge (never --squash)" in r1.stdout), (True, 0, True, True, True, True))
    cat = _catalog353(rig, _bluemap353(_BLUEMAP353, "f"))
    two = _main353(rig, {"panel/a.py": "A = 7\n"})
    r2 = _release353(rig, two, BARE353=rig["bare"])
    log = _p293._read293(os.path.join(rig["sb"], "gh.log"))
    eq("sign-release (sync): the next release brings the same open pull request up to date, with the newer main and what "
       "`catalog` gained since, and opens no second one",
       (r2.returncode, holds(cat), holds(two), len(_re353.findall("(?m)/pulls -f", log)), "#7" in r2.stdout),
       (0, True, True, 1, True))
    sync = ref("catalog-sync")
    _p293._git293("-C", rig["dev"], "fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*")
    _p293._git293("-C", rig["dev"], "checkout", "-q", "--detach", sync)
    extra = _p293._commit293(rig, {"panel/a.py": "A = 8\n"}, branch="catalog-extra")
    _p293._git293("-C", rig["dev"], "checkout", "-q", "main")
    squash = _p293._git293("--git-dir", rig["bare"], "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "commit-tree", "-p", cat, "-m", "squashed", sync + "^{tree}")
    _p293._git293("--git-dir", rig["bare"], "update-ref", "refs/heads/catalog-squash", squash)
    got = [_catalog_job353(rig, s) for s in (sync, extra, squash)]
    eq("catalog.yml: the Catalog job passes the sync pull request (every file but the catalog is main's) and fails one "
       "that also changes a file main brought, or that was squashed so main's files are no longer main's",
       ([g[0] for g in got], ["panel/a.py" in "".join(g[1]) for g in got]), ([True, False, False], [False, True, True]))
    _p293._git293("--git-dir", rig["bare"], "update-ref", "refs/heads/catalog", ref("catalog-sync"))
    os.remove(os.path.join(rig["bare"], "pull"))
    r3 = _release353(rig, two, BARE353=rig["bare"])
    check("sign-release (sync): with main already in `catalog` no pull request is opened (control)",
          r3.returncode == 0 and "pull request" not in r3.stdout + r3.stderr, r3.stdout[-300:] + r3.stderr[-300:])


def _s353_sync_conflict():
    rig, ready = _rig353()
    _p293._write293(rig["gh"], _SYNCGH353)
    tip = _p293._git293("--git-dir", rig["bare"], "rev-parse", "refs/heads/catalog")
    rel = _main353(rig, {"panel/addon_images/catalog.json": _bluemap353(_BLUEMAP353, "9")})
    r = _release353(rig, rel, BARE353=rig["bare"])
    eq("sign-release (sync): when main and `catalog` changed the same pin the release is signed all the same, `catalog` "
       "is not moved, and the output says to merge the two by hand on catalog-sync",
       (ready, r.returncode, _p293._blob293(rig, "main/%s.sig" % rel) is not None,
        _p293._git293("--git-dir", rig["bare"], "rev-parse", "refs/heads/catalog") == tip,
        "merge both into the branch catalog-sync by hand" in r.stderr, "gh pr merge" in r.stdout),
       (True, 0, True, True, True, False))


def _moved353(edit):
    """The sources sign-catalog asks about when today's catalog, edited by `edit`, follows today's."""
    src = _json353.loads(_p293._read293(_p293._CATALOG293))
    new = _json353.loads(_json353.dumps(src))
    edit(new)
    return [(s, f) for s, f, _was in _p293._AC293.new_sources(src, new)]


def _s353_sources():
    def php(doc):
        doc["sites"]["php"]["9.0"] = {"image": "docker.io/library/php@sha256:" + "1" * 64, "eol": "2031-12-31"}

    def digest(doc):
        doc["sites"]["static"]["image"] = "docker.io/nginx/nginx-unprivileged@sha256:" + "1" * 64
        doc["sites"]["recipes"]["drupal"].update(version="11.9.9", url="https://ftp.drupal.org/files/projects/drupal-11.9.9.tar.gz")

    def tunnel(doc):
        doc["sites"]["tunnel"]["cloudflare"]["image"] = "docker.io/library/php@sha256:" + "1" * 64

    def caddy(doc):
        asset = doc["sites"]["caddy"]["assets"]["amd64"]
        asset["url"] = asset["url"].replace("github.com/caddyserver/", "github.com/someone-else/")

    def drupal(doc):
        doc["sites"]["recipes"]["drupal"]["url"] = "https://downloads.example.invalid/drupal-11.9.9.tar.gz"

    def follow(doc):
        doc["upstream"]["releases"]["cloudflared"] = "someone-else/cloudflared"

    def module(doc):
        doc["sites"]["caddy_cache"]["module"] = "github.com/someone-else/cache-handler"

    eq("sign-catalog (sources): another registry or repository of an image (one the catalog uses elsewhere included), "
       "another site or GitHub repository of a download, a release followed in another repository and another cache "
       "module are each asked about",
       [_moved353(e) for e in (tunnel, caddy, drupal, follow, module)],
       [[("docker.io/library/php", "sites.tunnel.cloudflare.image")],
        [("github.com/someone-else/caddy", "sites.caddy.assets.amd64.url")],
        [("downloads.example.invalid", "sites.recipes.drupal.url")],
        [("someone-else/cloudflared", "upstream.releases.cloudflared")],
        [("github.com/someone-else/cache-handler", "sites.caddy_cache.module")]])
    eq("sign-catalog (sources): a new digest, a new release from the same site and a new PHP version from the "
       "repository the others use are not (control)", [_moved353(digest), _moved353(php)], [[], []])


def _s353_review_lines():
    ac = _p293._AC293
    old = {"sites": {"presets": {"x": ["1.0.0.0/24", "2.0.0.0/24"]}, "cert": "a" * 300, "steps": [{"type": "a"}]}}
    new = {"sites": {"presets": {"x": ["2.0.0.0/24", "3.0.0.0/24"]}, "cert": "b" * 300, "steps": [{"type": "\x1b[2K"}]}}
    got = ac.changes(old, new)
    text = "\n".join(got)
    eq("sign-catalog (review): every value that differs is shown in printable ASCII: what a list lost and gained, a "
       "long value in full, and an escape sequence written out, never sent to the terminal",
       ("removed 1.0.0.0/24; added 3.0.0.0/24" in text, "b" * 300 in text, got[-1], ac.changes(old, old)),
       (True, True, '  sites.steps.0.type: a -> "\\u001b[2K"', []))


# ── 3. a release that follows an unsigned commit ────────────────────────────────────────────────
_CHANGELOG353 = "# Changelog\n\n## [Unreleased]\n\n### 2026-03-04\n\n- **%s** It works again.\n%s"


def _s353_unsigned_before():
    rig, ready = _rig353()
    fix = _main353(rig, {"panel/a.py": "A = 5\n", "docs/CHANGELOG.md": _CHANGELOG353 % ("A fix.", "")})
    after = _main353(rig, {"tests/unit/t.py": "T = 1\n"})
    r = _release353(rig, after)
    eq("sign-release: a tests-only commit signed after an unsigned commit that changed the panel is a release (named, "
       "not marked tooling-only), so panels are offered the unsigned commit's change with it",
       (ready, r.returncode, _p293._blob293(rig, "main/%s.sig" % fix), _p293._blob293(rig, "main/%s.inherit" % after),
        bool(_p293._blob293(rig, "main/%s.name" % after))), (True, 0, None, None, True))
    tests = _main353(rig, {"tests/unit/t.py": "T = 2\n"})
    r = _release353(rig, tests)
    eq("sign-release: ...and a tests-only commit right after a signed one is still marked tooling-only (control)",
       (r.returncode, _p293._blob293(rig, "main/%s.inherit" % tests) is not None,
        _p293._blob293(rig, "main/%s.name" % tests)), (0, True, None))


# ── 4. how long access logs are kept ────────────────────────────────────────────────────────────
def _journal353(text):
    """website-proxy-apply run by the helper on configuration `text`: (exit status, journald's settings, restarts)."""
    kept, doc = [], _json353.dumps({"caddyfile": text, "files": {}})

    def verb():
        with open(_p302._H302.WEB_JOURNAL_CONF, "w", encoding="utf-8") as fh:
            fh.write("[Journal]\nMaxRetentionSec=7day\n")           # what an older helper wrote
        rc = _p302._H302.do_website_proxy_apply(["reload"], doc)
        with open(_p302._H302.WEB_JOURNAL_CONF, encoding="utf-8") as fh:
            kept.extend(ln for ln in fh.read().split("\n") if ln.startswith("Max"))
        _p302._H302.do_website_proxy_apply(["reload"], doc)
        return rc
    rc, _out, calls, _conf, _tree = _p302._helper302(verb, {})
    return rc, kept, len([c for c in _p302._systemctl302(calls) if "journald" in c[-1]])


def _s353_log_days(st):
    texts = []
    _p9_patch(_p302._sw302, "proxy_apply",
              lambda remote, text, *a, **k: texts.append(text) or (True, _p302._sw302.OK_APPLIED))
    su = _p302._Client302(st.su.id)
    try:
        codes = [su.post("/websites/proxy/options", json={"options": {"access_log_days": n}}).status_code
                 for n in (30, 7)]
    finally:
        _p302._cfg302.update_config(_p302._forget302)
    first, last = (texts + ["\n\n", "\n\n"])[:2]
    eq("Security settings (POST /websites/proxy/options, Keep access logs): the days reach the host's journal settings, "
       "one file a day so whole files can be deleted on time, and its journal is restarted once, not at every apply",
       (codes, len(texts), _journal353(first)), ([200, 200], 2, (0, ["MaxRetentionSec=30day", "MaxFileSec=1day"], 1)))
    eq("Security settings (Keep access logs): back at 7 days the configuration names no days and the host keeps 7 "
       "(control)", ("access-log-days" in last, _journal353(last)),
       (False, (0, ["MaxRetentionSec=7day", "MaxFileSec=1day"], 1)))
    lines = first.split("\n")
    forged = "\n".join([lines[0], ""] + lines[2:] + ["# access-log-days 90", ""])
    eq("website-proxy-apply: only the configuration's second line sets the days (a line further down, a custom rule's, "
       "does not), and a number over 90 is not taken",
       [_journal353(x)[1][:1] for x in (forged, "\n".join([lines[0], "# access-log-days 99"] + lines[2:]))],
       [["MaxRetentionSec=7day"]] * 2)


def _run_app353():
    trips = len(_P9_TRIPPED)
    with _p9.app_context():
        st = None
        try:
            _p9_arm(who="part353")
            _p9_patch(_p302._sw302, "ports_apply", lambda *a, **k: (True, _p302._sw302.OK_PORTS))
            _p9_patch(_p302._sw302, "tunnel_apply", lambda *a, **k: (True, _p302._sw302.OK_TUNNEL))
            st = _p302._state302()
            _s353_log_days(st)
            eq("part353: nothing reached a host (part12's tripwire)", _P9_TRIPPED[trips:], [])
        finally:
            _p9_restore_all()
            if st is not None:
                _p302._cleanup302(st)


# ── 5. the docs and the dialog ──────────────────────────────────────────────────────────────────
def _doc353(*parts):
    with open(os.path.join(_root, *parts), encoding="utf-8") as fh:
        return fh.read()


def _s353_https_doc():
    text = _doc353("docs", "https.md")
    eq("https.md: the command that opens a Let's Encrypt certificate to the panel runs the root-owned installer, never "
       "a bare install.sh (the panel account's checkout) as root",
       (_re353.findall(r"sudo [^`]*bash install\.sh", text), "sudo PANEL_TLS_LE_NAMES=panel.example.com bash "
        "/usr/local/lib/linuxgsm-panel/install.sh" in text), ([], True))


def _s353_stale():
    dep = _wf29("deploy.yml")
    setup = dep.split("One-time setup to enable", 1)[-1].split("\non:", 1)[0]
    used = sorted(set(_re353.findall(r"vars\.([A-Z_]+)", dep)))
    eq("deploy.yml: its setup steps name every repository variable it reads, DEPLOY_HOST_KEY among them",
       ([v for v in used if v not in setup], "DEPLOY_HOST_KEY" in used), ([], True))
    curve = _re353.findall(r"generate_private_key\(ec\.SECP([0-9]+)R1\(\)\)", _doc353("panel", "services", "certs.py"))
    eq("THREAT-MODEL.md: the curve of the panel's own certificate is the one certs.py makes",
       (len(curve), _re353.findall(r"the panel's own TLS \(ECDSA P-([0-9]+)", _doc353("docs", "THREAT-MODEL.md"))),
       (1, curve))


def _s353_app_updates():
    apps = _doc353("docs", "websites.md")
    eq("docs: no line says the panel updates an installed web app (its Update renews the container, never the app's "
       "files)", ("keeps SMF current" in apps, "never the app's files" in apps,
                  "updates images and app cores" in _doc353("docs", "THREAT-MODEL.md")), (False, True, False))


def _s353_nightly():
    text = " ".join(_doc353(".github", "SECURITY.md").split())
    eq("SECURITY.md: a newer catalog is installed by the nightly window by default, not only when a person presses a "
       "button", ("nothing is installed until" in text, "the nightly window installs what the catalog names" in text),
       (False, True))


def _s353_delete_host():
    said = _re353.findall(r"'(Nothing on the host itself is changed[^'\n]*)'",
                          _doc353("panel", "static", "js", "manage_remotes.js"))
    missing = [lang for lang in ("es", "fr") if not said or said[0] not in
               _json353.loads(_doc353("panel", "translations", lang, "actions.json"))]
    eq("Delete remote (the dialog): it says before the click that the host's websites stay online with no more updates "
       "from the panel, in every language, and so do the two lists of what stays (install.md, SECURITY.md)",
       (len(said), "websites stay online" in "".join(said), missing,
        "**websites stay online.**" in _doc353("docs", "install.md"),
        "**Nor are websites:**" in _doc353(".github", "SECURITY.md")), (1, True, [], True, True))


_s353_schedules()
if _sh353.which("git") and _sh353.which("ssh-keygen"):
    os.makedirs(_p293._TMP293, exist_ok=True)      # part293 removed its scratch folder when it ended
    for _step353 in (_s353_shown, _s353_moved, _s353_new_source, _s353_sync, _s353_sync_conflict,
                     _s353_unsigned_before):
        _step353()
    _sh353.rmtree(_p293._TMP293, ignore_errors=True)
else:
    skip("signing: the catalog shown first, new sources named, unsigned commits before", "git or ssh-keygen is not installed")
_s353_sources()
_s353_review_lines()
_run_app353()
for _step353 in (_s353_https_doc, _s353_stale, _s353_app_updates, _s353_nightly, _s353_delete_host):
    _step353()
