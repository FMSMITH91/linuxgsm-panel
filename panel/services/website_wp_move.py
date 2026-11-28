"""Move a WordPress site into a folder of a domain, out of one, or to another address (website_folders, MOVING).

WordPress keeps its address in its database: home and siteurl, and every link, image and setting its posts,
widgets and options hold, some of them inside PHP-serialized values. Moving it means rewriting all of them,
which is wp-cli's `search-replace` (it unserializes and serializes again, so a length inside a serialized
value stays right; --precise does every value in PHP). The panel's routes run, as the site's account in a
one-off container of the panel's wp-cli image (websites_recipes.step_sh, the steps app administrator resets
run):

  1. the site's own backup (its databases dumped, then its files), the point a failure goes back to;
  2. WordPress's current address (`wp option get home`);
  3. search-replace of that address with the new one as a dry run, which changes nothing;
  4. the same for real, then home and siteurl set to the new address;
  5. the site's own server written again for its new folder.

A failure before step 4 changes nothing; one at step 4 or 5 restores the backup. GUIDs are not rewritten
(WordPress's own advice: a feed reader knows a post by it). WordPress derives its cookie path from home, and
the wp-config.php the panel writes sets none, so the new folder is the cookies' path with nothing more to do.

Both addresses reach the step as files of its read-only values folder, as every value a step takes does. Each
step prints its marks: WPMOVE_FROM=<home> and WPMOVE_DONE.
"""
import re

MARK_FROM = "WPMOVE_FROM="
MARK_DONE = "WPMOVE_DONE"
# An address WordPress could hold as home: http(s), no blank, no quote, at most 2000 characters.
URL_RE = re.compile(r"https?://[^\s'\"\\]{1,1990}\Z")
_WP = "wp --skip-plugins --skip-themes"
_HOME_SH = ("h=$(%s option get home 2>/dev/null) || exit 3; printf '%s%%s\\n' \"$h\"" % (_WP, MARK_FROM))
_REPLACE_SH = ("o=$(cat /run/panel-values/OLD_URL) && n=$(cat /run/panel-values/NEW_URL) || exit 3; "
               "%s search-replace \"$o\" \"$n\" --all-tables-with-prefix --precise --skip-columns=guid "
               "--report-changed-only --format=count%s >/dev/null || exit 4; %s echo %s")
_SET_HOME = ("%s option update home \"$n\" >/dev/null && %s option update siteurl \"$n\" >/dev/null || exit 5;"
             % (_WP, _WP))


def home_step():
    """The step that prints WordPress's current address (WPMOVE_FROM=<home>)."""
    return {"name": "wp-home", "type": "run-in-container", "image": "wpcli", "argv": ["sh", "-c", _HOME_SH]}


def replace_step(dry):
    """The search-replace step: a dry run that changes nothing (`dry`), or the real one with home and siteurl set."""
    sh = _REPLACE_SH % (_WP, " --dry-run" if dry else "", "" if dry else _SET_HOME, MARK_DONE)
    return {"name": "wp-move-dry" if dry else "wp-move", "type": "run-in-container", "image": "wpcli",
            "argv": ["sh", "-c", sh], "values": {"OLD_URL": "old_url", "NEW_URL": "new_url"}}


def home_of(out):
    """The address WordPress named in a home step's output, or "" when it printed none that could be one."""
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith(MARK_FROM) and URL_RE.match(line[len(MARK_FROM):]):
            return line[len(MARK_FROM):].rstrip("/")
    return ""


def done(out):
    """Whether a search-replace step printed its done mark."""
    return MARK_DONE in {line.strip() for line in (out or "").splitlines()}


def new_url(row):
    """The address WordPress moves to: https and the site's new address (its domain, and its folder when it has one)."""
    return "https://%s" % row.address
