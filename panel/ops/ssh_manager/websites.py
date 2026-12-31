"""A host's websites over the root helper and as each site's own account: the layer the Websites routes call.

Every call returns (ok, text), where text is a fixed sentence for the page (or key=value lines a
caller parses: site_probe, proxy_status, php_effective), never a command's raw output with a secret
in it. Writes as a site's account go through _core.shell_as_game_user after
routes._shared.game_account_write_refusal (an account the host cannot confirm is not root-capable is
refused); the helper's website-* verbs refuse any account it did not make itself. Secrets (the proxy
token, the object cache's password, an app's variables, the tunnel token, an installer's passwords)
travel on stdin only, never on a command line.

EVERY HOST THE PANEL MANAGES
    The website verbs need the root helper (root-owned units, nftables, the proxy binary). The panel's own
    host has it from install.sh; a managed host gets this panel's own copy, placed and kept current by
    websites_host (ready_refusal), and a host that cannot run websites is refused in words with the fix
    (host_refusal). Writes as a site's account are the same shells on every host, over SSH on a managed one.

Not one of the package's _MODULES (its generic names must not shadow another submodule's through the
package's __getattr__): import it by name, `from panel.ops.ssh_manager import websites`. Its names must
still differ from every other submodule's (a unit gate): hence site_probe, not probe (databases has one).
"""
import json
import re
import secrets as _secrets

from panel.ops.ssh_manager import _core


def _ws():
    """panel.services.websites, imported when first used (ops sits below services)."""
    from panel.services import websites as mod
    return mod


def _wp():
    """panel.services.websites_proxy, imported when first used."""
    from panel.services import websites_proxy as mod
    return mod


def _wh():
    """ssh_manager.websites_host: a managed host's helper, placed and asked."""
    from panel.ops.ssh_manager import websites_host as mod
    return mod


NO_HELPER = ("This host's panel helper is missing or out of date. Run install.sh again as root, then try "
             "again.")
MISSING_GATE = "This website has no proxy token yet. Save its settings again, then try again."
NO_IMAGE = "The signed catalog offers no image for this website's kind and version."
NO_PODMAN = ("Websites need Podman, and the panel could not install it on this host. Check the host's internet "
             "connection and its package sources, then try again. Nothing was made.")
REFUSED = "The panel refused the request."
OK_STARTED = "The website was started."
OK_STOPPED = "The website was stopped."
OK_REMOVED = "The website and its account were removed."
REMOVED_HOME_LEFT = ("The website and its account were removed, but its folder {folder} could not be deleted from the host. "
                     "Its files are still there: delete that folder on the host yourself.")
ACCOUNT_TAKEN = ("The host already has a website account of the name this website would get, with another website's files "
                 "in it, so nothing was installed and nothing there was changed. Delete this website here, then add it again.")
ACCOUNTS_UNREAD = "The host's website accounts could not be read, so nothing was made. Check the host, then try again."
OK_PROXY = "The web proxy was installed."
OK_CACHE_BUILD = "The web proxy with the page cache was built and installed."
# The helper says which part failed (failed=build|check|install); each part has its own sentence, the reason and
# the build's last lines go to the panel's log only (OWASP Error Handling Cheat Sheet).
CACHE_BUILD_FAILED = ("The web proxy with the page cache could not be built, so the plain one was kept. The panel's "
                      "log has the build's last lines.")
CACHE_CHECK_FAILED = ("The web proxy with the page cache was built, but the new program failed its check, so the plain "
                      "one was kept. The panel's log has the reason.")
CACHE_INSTALL_FAILED = ("The web proxy with the page cache could not be installed, so the plain one was kept. The "
                        "panel's log has the reason.")
CACHE_BUSY = "The web proxy with the page cache is already being built on this host. It is installed when that build is done."
CACHE_FAILURES = {"build": CACHE_BUILD_FAILED, "check": CACHE_CHECK_FAILED, "install": CACHE_INSTALL_FAILED,
                  "busy": CACHE_BUSY}
OK_APPLIED = "The web proxy's configuration was checked and applied."
BAD_CONFIG = "The web proxy refused the new configuration, so the running one was kept: {why}"
NOT_STARTED = "The web proxy did not start with the new configuration, so the previous one was put back: {why}"
NO_BIND = ("This host has no address of its own outside its loopback and its tailnet, so the web proxy has "
           "nowhere to listen. Nothing was changed.")
PORT_BUSY = "Port {port} on {address} is already used by {program}, so the web proxy cannot listen there. Nothing was changed."
OK_PROXY_STOPPED = "The web proxy was stopped: nothing listens on ports 80 and 443."
FAILED = "That did not work on the host. Try again; if it keeps failing, look at the site's log."
OK_PORTS = "Ports 80 and 443 are set for the web proxy's exposure mode."
OK_TUNNEL = "The tunnel connector was updated."
TUNNEL_REFUSED = ("Cloudflare refused the tunnel's token, so no visitor gets through. Copy this tunnel's token from "
                  "Cloudflare's dashboard, paste it again, then apply.")
TUNNEL_FAILED = ("The tunnel connector did not start on the host. Check its token, and that the host can reach the "
                 "internet, then apply again.")
TUNNEL_NOT_REMOVED = ("The old tunnel connector could not be stopped and removed on the host, so it may still be connected "
                      "to Cloudflare. Check that the host answers, then apply again.")
OK_GUARD = "The egress guard is on: websites cannot reach this host's other addresses."
OK_QUOTA = "The website's disk quota is set."
NO_QUOTA = "This host's file system has no user quotas, so the panel measures the website's disk use instead."
OK_PHP = "The website's PHP settings were written and it was restarted."
OK_PURGED = "This website's page cache was emptied. Nothing was restarted; other websites kept theirs."
PURGE_FAILED = ("The page cache could not be emptied: the web proxy's page cache did not answer. A superadmin can apply "
                "the web proxy again from the Websites page.")
OK_BUILT = "The app was built."
OK_BUILT_STARTED = "The app was built and started."
BUILD_FAILED = ("The app's install and build command failed, so the running app was left as it was. Check the "
                "command and the app's files, then try again.")
OK_INSTALLED = "The website's files and units were written."
OK_KEPT_STOPPED = "The change is in place. The website is stopped, and stays stopped until you start it."
OK_ENV_WRITTEN = "The app's variables were written."
OK_WAITING = ("The app's account and folders are ready, and it waits for its files: upload them on the Files tab, then "
              "press Save and rebuild on the App tab, which installs its packages and starts it.")
OK_ENV = "The app's variables were written and it was restarted."
OK_STEP = "Step done."
NOT_IN_SETTINGS = ("The app's settings file does not hold this database's current password, so the password was not "
                   "changed: the site keeps working.")
STEP_DETAIL = "{why} The host said: {detail}."
# A line an install step's own shell prints (never an installer's): a mark, or one of its key=value lines.
_OWN_LINE_RE = re.compile(r"(SITE_[A-Z_]{1,40}|(error|check|page|code)=[^\x00-\x1f]{1,200})\Z")
PROXY_COMMENT = "lgsmpanel-websites"
PORTS = ("80", "443")


def _mark(out):
    """The FAIL_MARKS sentence for the first mark `out` holds, else FAILED."""
    for key, sentence in _ws().FAIL_MARKS.items():
        if key in (out or ""):
            return sentence
    return FAILED


def _host_said(out):
    """Whether `out` is a host's refusal (no helper, or a managed host that cannot run websites), shown as it is."""
    return out == NO_HELPER or _wh().is_refusal(out)


def _helper(remote, verb, args=(), timeout=120, doc=None):
    """(ok, out) of a helper verb on the site's host; (False, the host's refusal) when it cannot run it.

    The panel's own host runs its installed helper; a managed host runs this panel's own copy, placed and
    checked first (websites_host.ready_refusal), the verb's document on stdin there too.
    """
    if not _core.is_local_server(remote):
        why = _wh().ready_refusal(remote)
        if why:
            return False, why
        return _wh().helper_verb(remote, verb, args, timeout=timeout, doc=doc)
    if not _core.helper_present():
        return False, NO_HELPER
    if doc is None:
        out, _err, rc = _core.run_privileged(remote, verb, list(args), timeout=timeout)
        return rc == 0, out or ""
    # A verb that reads a document on stdin (privileged_websites.STDIN_VERBS): the helper, that stdin.
    from panel.security import privileged as _priv
    out, err, rc = _core._exec_local_argv(_priv.helper_argv(verb, list(args)), timeout=timeout, stdin_text=doc)
    return rc == 0, "\n".join(x for x in (out, err) if x).strip()


def _as_site(remote, account, sh, timeout=120, stdin_text=None):
    """(ok, out) of shell `sh` run as the site's account, after the write refusal check (on any host)."""
    from panel.routes._shared import game_account_write_refusal   # imported here: routes sit above ops
    why = game_account_write_refusal(remote, account)
    if why:
        return False, str(why)
    out, _err, rc = _core.shell_as_game_user(remote, account, sh, timeout=timeout, stdin_text=stdin_text)
    return rc == 0, out or ""


def host_refusal(remote):
    """Why `remote` cannot run websites (a sentence with the fix), or None: the panel's own host always can.

    A managed host is asked (websites_host.ready_refusal), and this panel's helper placed there when it can.
    """
    return None if _core.is_local_server(remote) else _wh().ready_refusal(remote)


def runs_websites(remote):
    """Whether `remote` can run websites now (host_refusal says why not)."""
    return host_refusal(remote) is None


def _secret(value):
    from panel.core.config import decrypt_secret
    return decrypt_secret(value or "") or ""


def _ids(remote, site):
    """((uid, gid), probe dict) of the site's account, or (None, probe) when unread."""
    ok, out = _as_site(remote, site.account, _ws().probe_sh(site.account, site), timeout=60)
    probe = _ws().parse_probe(out) if ok else {}
    ids = (probe["uid"], probe["gid"]) if probe.get("uid") is not None and probe.get("gid") is not None else None
    return ids, probe


def _egress_hosts(site):
    """The hosts the site's egress proxy may reach: an app's build hosts; a PHP app's own (websites.egress_hosts).

    A PHP app always gets its APP_EGRESS_HOSTS, so a signed catalog published before a host was added there (its
    recipe lists fewer) still lets the app's own checks through.
    """
    from panel.services import websites_catalog as _wc
    if site.kind == "app":
        return _wc.runtimes().get(site.runtime, {}).get("egress", [])
    return _ws().egress_hosts(site)


def _site_bundle(site, ids, probe, db=None):
    """(stdin bundle of the site's files, image, None), or (None, None, refusal) with no token or no image.

    A ValueError from building the files (a value the panel's own checks should have refused) is raised.
    """
    token = _secret(site.proxy_secret)
    if not _ws()._TOKEN_RE.match(token):
        return None, None, MISSING_GATE
    image = _ws().image_for(site)
    if not image:
        return None, None, NO_IMAGE
    db_port, relay_target = _ws().db_forward(site, *(db or (None, None)))
    net = _ws().network(site, db_port, splice=probe.get("splice", False))
    cache_pw = _secret(site.object_cache_secret) if site.object_cache else None
    files = _ws().site_files(site, ids, net, token, cache_password=cache_pw, image=image,
                             egress_hosts=_egress_hosts(site), cpu=probe.get("cpu_delegated", False))
    if relay_target:
        files.update({"%s/%s" % (_ws().USER_UNIT_DIR, k): v for k, v in _ws().db_relay_units(site, relay_target).items()})
    return _ws().bundle(files), image, None


def _host_runtime(remote):
    """(os VERSION_ID, podman --version) of the host, read as the panel's own account."""
    out, _err, _rc = _core.run_command(remote, '. /etc/os-release 2>/dev/null; echo "os=${VERSION_ID:-}"; '
                                       'echo "podman=$(podman --version 2>/dev/null | head -n 1)"', timeout=30, sudo=False)
    kv = _ws()._ad.kv_lines(out)
    return kv.get("os", ""), kv.get("podman", "")


def _apt_podman(remote):
    """apt-install Podman and its two helpers, as add-ons do (universe added once when apt cannot find them)."""
    packages = list(_ws()._ad.PACKAGES)
    if _core.run_privileged(remote, "apt-install", packages, timeout=900)[2] == 0:
        return True
    _core.run_privileged(remote, "apt-add-repo", ["universe"], timeout=300)
    _core.run_privileged(remote, "apt-update", [], timeout=300)
    out, err, rc = _core.run_privileged(remote, "apt-install", packages, timeout=900)
    if rc != 0:
        _core._log.warning("websites: Podman could not be installed: %s", " ".join((err or out or "").split())[-300:])
    return rc == 0


def runtime_ready(remote):
    """Why this host cannot run a website now (a sentence), or "": Podman is installed first when missing.

    Asked BEFORE anything is made for a site, so a host that cannot run one is refused with nothing left.
    """
    why = host_refusal(remote)
    if why:
        return why
    os_version, podman = _host_runtime(remote)
    why = _ws().runtime_refusal(os_version, podman)
    if why or podman:
        return why
    if not _apt_podman(remote):
        return NO_PODMAN
    os_version, podman = _host_runtime(remote)
    return _ws().runtime_refusal(os_version, podman) if podman else NO_PODMAN


def _no_progress(_part):
    """Stand in for install's `progress` when nobody follows it."""
    return None


_WS_NAME = r"ws([1-9][0-9]{0,8})"


def host_accounts(remote):
    """The website accounts and home folders `remote` has: {"accounts": {n}, "homes": {n}, "ports": {port}}, or None unread.

    `n` is the number in ws<n>. `ports` are the TCP ports something listens on there. Read as the panel's own login,
    so it needs no helper (an older one on a managed host answers the same); a list that did not arrive whole (no
    root in it, no last line) is None, never "no accounts".
    """
    out, _err, rc = _core.run_command(
        remote, 'getent passwd | cut -d: -f1 | sed "s/^/account=/"; for d in /home/ws[1-9]*; do [ -e "$d" ] && '
        'echo "home=${d##*/}"; done; LC_ALL=C ss -Htln 2>/dev/null | awk \'{print "port=" $4}\'; echo accounts=read',
        timeout=30, sudo=False)
    lines = (out or "").split()
    if rc != 0 or "account=root" not in lines or not lines or lines[-1] != "accounts=read":
        return None

    def numbers(pattern):
        return {int(m.group(1)) for m in (re.fullmatch(pattern, ln) for ln in lines) if m}
    return {"accounts": numbers("account=" + _WS_NAME), "homes": numbers("home=" + _WS_NAME),
            "ports": numbers(r"port=\S*:([0-9]{1,5})")}


def _hold_account(site, held):
    """Store on `site` whether its account is its own (committed): before the account is made, and once it is gone."""
    from panel.db.models import db
    site.account_held = held
    if held is None:
        site.account = None      # another site's: no action of this one may name it (files, logs, stop, remove)
    db.session.commit()


def _first_refusal(remote, site):
    """Why a site that never had an account may not be given its own now (a sentence), or None.

    An account or home folder of that name belongs to another website: one the panel's database lost (a restored
    backup, a panel installed again). Its account is then taken off this site's row.
    """
    if not site.account:
        return ACCOUNT_TAKEN
    got = host_accounts(remote)
    if got is None:
        return ACCOUNTS_UNREAD
    if int(site.account[2:]) in got["accounts"] | got["homes"]:
        _hold_account(site, None)
        return ACCOUNT_TAKEN
    return None


def _first_account(remote, site):
    """Make the account of a site that never had one: (ok, the helper's lines or a sentence).

    The host had none of that name (_first_refusal), so from here on one is this install's: that is stored before the
    helper is asked, and a create that failed, or whose answer never came, is undone (OWASP Multi Tenant Security
    Cheat Sheet, 7: onboarding is all or nothing). An account the helper calls `present` was made by something else
    since: it is refused and never removed.
    """
    _hold_account(site, True)
    try:
        ok, out = _helper(remote, "website-account-create", [site.account])
    except Exception:  # noqa: BLE001 - the answer was lost: the account may be there
        _core._log.warning("website %s: making its account raised", site.id, exc_info=True)
        ok, out = False, FAILED
    if "account=present" in out.splitlines():
        _hold_account(site, None)
        return False, ACCOUNT_TAKEN
    if not ok:
        _undo_account(remote, site)
    return ok, out if ok or _host_said(out) else FAILED


def _undo_account(remote, site):
    """Remove the account a failed first install made; the log says when it could not be."""
    undone, _t = remove(remote, site)
    _core._log.warning("website %s: the failed install was %s", site.id, "undone" if undone else "NOT undone")


def install(remote, site, db=None, start_it=True, restart=True, progress=None):
    """Create the site's account and folders, pull its image, write its unit and start it.

    `db` is (host, port) of the site's database as the host sees it, or None. Podman is made ready
    first (runtime_ready); an install that fails after it made the account removes that account again
    (remove), so a failed first install leaves no account, folder or unit behind. An account that was
    already there (an update, a settings change) is never removed by a failure. A site's FIRST install
    (account_held False) refuses an account or home of that name on the host: it is another website's
    (_first_refusal). A runtime app with no
    files yet is installed and not started (OK_WAITING): its first start could only fail. `start_it`
    False writes everything and starts nothing (an app's rebuild starts it after its build). `restart` False
    starts what is not running and leaves a running site alone (a unit only added beside it, the object cache).
    `progress`, when given, is called with the name of each part as it begins (INSTALL_PARTS: the account and
    folders, the image built or pulled, the container started), for the add dialog's steps.
    """
    progress = progress or _no_progress
    progress("account")
    ok, out = _account_ready(remote, site)
    if not ok:
        return False, out
    ok, said = _install_made(remote, site, db, start_it, restart, progress)
    if not ok and "account=created" in out.splitlines():
        _undo_account(remote, site)
    return ok, said


def _account_ready(remote, site):
    """The site's account on its host, made on its first install: (ok, the helper's lines or a sentence)."""
    first = getattr(site, "account_held", None) is False or not site.account
    why = runtime_ready(remote) or (_first_refusal(remote, site) if first else None)
    if why:
        return False, why
    ok, out = _first_account(remote, site) if first else _helper(remote, "website-account-create", [site.account])
    return ok, out if ok or out == ACCOUNT_TAKEN or _host_said(out) else FAILED


INSTALL_PARTS = ("account", "image", "container")


def _install_made(remote, site, db, start_it=True, restart=True, progress=_no_progress):
    """Run install's steps once the account exists: (ok, sentence)."""
    ids, probe = _ids(remote, site)
    if ids is None:
        return False, FAILED
    why = _ws().runtime_refusal(probe.get("os", ""), probe.get("podman", ""))
    if why:
        return False, why
    try:
        stdin, image, refused = _site_bundle(site, ids, probe, db)
    except ValueError:
        # The reason stays in the panel's log; the page gets the generic sentence (OWASP Error Handling).
        _core._log.warning("website %s: its files could not be built from its settings", site.id, exc_info=True)
        return False, FAILED
    if refused:
        return False, refused
    # A PHP site builds its image on a first install (minutes on a small host): install_sh's timeout allows for it.
    progress("image")
    ok, out = _as_site(remote, site.account, _ws().install_sh(site.account, site, image), timeout=1800, stdin_text=stdin)
    if not ok:
        return False, _mark(out)
    quota_set(remote, site)
    cpu_limit(remote, site, probe)
    if site.kind == "app" and _ws().MARK_APP_EMPTY in out.split():
        # Installed, not started: the app's files come next (a start now would fail, and undo the install).
        return True, OK_WAITING
    if not start_it:
        return True, OK_INSTALLED
    progress("container")
    return start_unless_stopped(remote, site, restart=restart)


def cpu_limit(remote, site, probe=None):
    """Where the site's CPU limit is enforced: (ok, websites.CPU_MODES key) — container, account or none.

    The container's own --cpus where the host delegates the cpu controller to the account (written in its
    unit); else the helper limits the account's whole user slice. Never silently unlimited: "none" is said.
    """
    if probe is None:
        _ids_got, probe = _ids(remote, site)
    if probe.get("cpu_delegated"):
        return True, "container"
    ok, _out = _helper(remote, "website-cpu-limit", [site.account, str(int(site.cpu_milli))], timeout=60)
    return ok, "account" if ok else "none"


def start(remote, site, restart=False):
    """Start the site's container (`restart`: restart it, so a running one takes its rewritten unit)."""
    ok, out = _as_site(remote, site.account, _ws().start_sh(site.account, site, restart), timeout=180)
    return (True, OK_STARTED) if ok else (False, _mark(out))


def stopped_meanwhile(site):
    """Whether someone stopped `site` since its row was read: its state as the database has it now, or a Stop running.

    A long step (an image build, a restore) keeps the row it began with, and Stop never waits for it.
    """
    from sqlalchemy.orm import object_session
    from panel.db.models import Website
    from panel.services import website_claims
    session = object_session(site) if isinstance(site, Website) else None
    if session is None:
        return False
    now = session.query(Website.state).filter(Website.id == site.id).scalar()
    return now == "stopped" or website_claims.stop_pressed(site.id)


def start_unless_stopped(remote, site, restart=False):
    """Start `site` after a long step, unless it was stopped meanwhile: then it stays stopped (OK_KEPT_STOPPED).

    Asked right before the start and once after it: a Stop that landed while the start ran is carried out again.
    """
    if stopped_meanwhile(site):
        return True, OK_KEPT_STOPPED
    ok, said = start(remote, site, restart=restart)
    if ok and stopped_meanwhile(site):
        stop(remote, site)
        return True, OK_KEPT_STOPPED
    return ok, said


def stop(remote, site):
    """Stop the site's container, and keep it stopped when its host starts again (websites.stop_sh)."""
    ok, out = _as_site(remote, site.account, _ws().stop_sh(site.account, site), timeout=120)
    return (True, OK_STOPPED) if ok else (False, _mark(out))


def remove(remote, site):
    """Stop and remove the site's container, its unit and its account.

    A site that has no account of its own (its first install never got one: account_held False, or the account taken
    off its row) has nothing on the host: one of that name there is another website's and is left alone.
    """
    held = getattr(site, "account_held", None)
    if held is False or not site.account:
        return True, OK_REMOVED
    _as_site(remote, site.account, _ws().remove_sh(site.account, site), timeout=180)
    ok, out = _helper(remote, "website-account-remove", [site.account], timeout=180)
    if not ok:
        return False, out if _host_said(out) else FAILED
    folder = "/home/%s" % site.account
    if held:
        _hold_account(site, False)
    if "home=left" in out.splitlines():
        from panel.core import i18n
        return True, i18n.Sentence(REMOVED_HOME_LEFT, folder=folder)
    return True, OK_REMOVED


def site_probe(remote, site):
    """Read the site's state (one SSH round trip): (ok, probe_sh's key=value lines)."""
    return _as_site(remote, site.account, _ws().probe_sh(site.account, site), timeout=60)


def recent_requests(remote, site):
    """How many connections the web proxy holds open to the site now (its port on 127.0.0.1), or None when unread.

    The proxy keeps an idle connection to a site open for a while after its last request (Caddy's reverse proxy
    keep-alive, two minutes by default), so a count above 0 means the site answered a visitor in the last
    minutes: the nightly window leaves it for the next night (services/updates_auto). Read with ss as the
    site's account (sockets of the host's network are listed to any account), in the C locale.
    """
    ok, out = _as_site(remote, site.account, "LC_ALL=C ss -Htn state established '( sport = :%d )' | wc -l"
                       % int(site.port), timeout=30)
    words = (out or "").split()
    return int(words[-1]) if ok and words and words[-1].isdecimal() else None


WP_NOT_RUNNING = "The website is not running, so WordPress could not be told its new address. Start it, then try again."


def wp_set_address(remote, site, domain):
    """Set WordPress's home and siteurl to https://<domain> in the site's running container: (ok, sentence)."""
    ok, out = _as_site(remote, site.account, _ws().wp_address_sh(site.account, domain), timeout=60)
    if ok and _ws().WP_URL_MARK in (out or ""):
        return True, ""
    if _host_said(out):
        return False, out
    if "no such container" in (out or "").lower() or "is not running" in (out or "").lower():
        return False, WP_NOT_RUNNING
    return False, FAILED


def proxy_install(remote):
    """Install the pinned web proxy binary and its service on the host."""
    from panel.services import websites_catalog as _wc
    ok, out = _helper(remote, "website-proxy-status", timeout=30)
    if not ok:
        return False, out
    arch = "arm64" if "aarch64" in _host_machine(remote) else "amd64"
    asset = _wc.caddy_asset(arch)
    if not asset:
        return False, NO_IMAGE
    ok, out = _helper(remote, "website-proxy-install", [asset["version"], arch, asset["sha256"]], timeout=900)
    return (True, OK_PROXY) if ok else (False, out if _host_said(out) else FAILED)


def cpu_note(mode):
    """The site card's sentence for where the CPU limit is enforced (cpu_limit's mode)."""
    modes = _ws().CPU_MODES
    return modes.get(mode, modes["none"])


def proxy_install_cache(remote):
    """Build and install the web proxy with the page cache module, from the signed catalog's pins."""
    from panel.services import websites_catalog as _wc
    pins = _wc.pins("caddy_cache")
    ok, out = _helper(remote, "website-proxy-install-cache",
                      [pins["caddy"], pins["builder"], pins["base"], pins["version"]], timeout=1900)
    if ok:
        return True, OK_CACHE_BUILD
    if _host_said(out):
        return False, out
    # The helper's reason and the build's last lines (public pins and Go's output) go to the panel's log only.
    _core._log.warning("web proxy page cache build failed: %s", " | ".join(out.splitlines()[-24:])[-3000:])
    cause = next((ln[7:] for ln in out.splitlines() if ln.startswith("failed=")), "build")
    return False, CACHE_FAILURES.get(cause, CACHE_BUILD_FAILED)


def _host_machine(remote):
    out, _err, _rc = _core.run_command(remote, "uname -m", timeout=15, sudo=False)
    return out or ""


def apply_doc(text, sites=(), proxy=None):
    """website-proxy-apply's stdin: the configuration and the certificate files it names (operators' own, the CA).

    In tunnel mode render() names no certificate (the tunnel's provider serves HTTPS), so no operator's key is
    sent to the host: the helper's prune then removes any left from before.
    """
    files = {}
    tunnel = proxy is not None and proxy.exposure_mode == "tunnel"
    for site in () if tunnel else sites:
        for d in site.domains or []:
            src = _wp().cert_source(d)
            if src is not None and "%s.crt" % src[0] not in files:     # a site's one pair is sent once
                files["%s.crt" % src[0]] = src[1]
                files["%s.key" % src[0]] = _secret(src[2])
    if proxy is not None and proxy.origin_pull_mtls:
        from panel.services import websites_catalog as _wc
        files["origin-pull-ca.pem"] = _wc.origin_pull_ca("cloudflare")
    return json.dumps({"caddyfile": text, "files": files, "guard": guard_doc(proxy)})


def guard_doc(proxy):
    """The guard's part of the apply (services/websites_guard.doc), with the panel's login whitelist never banned."""
    from panel.core.config import load_config
    from panel.services import websites_guard as _wg
    return _wg.doc(proxy, list(load_config().get("security_whitelist", []) or []))


def proxy_apply(remote, text, sites=(), proxy=None, start_it=False):
    """Validate and apply a rendered proxy configuration, keeping the previous one on failure.

    The helper enables and restarts the proxy either way (`start_it` is kept for its callers) and says
    applied=yes only when the proxy is really running afterwards. Its refusals come back as sentences
    in plain words; the helper's own lines go to the panel's log, never to the page (OWASP Error
    Handling Cheat Sheet).
    """
    ok, out = _helper(remote, "website-proxy-apply", ["start" if start_it else "reload"], timeout=180,
                      doc=apply_doc(text, sites, proxy))
    if ok:
        note_page_cache(remote, text, sites)
        note_guard(remote, out)
        return True, OK_APPLIED
    if _host_said(out):
        return False, out
    _core._log.warning("web proxy apply refused: %s", " | ".join(out.splitlines())[-2400:])     # detail= is the whole line
    return False, apply_refusal(out)


# site id -> the page cache text last written into that WordPress site's files by this process.
_PAGE_CACHE_NOTED = {}


def page_cache_noted(site_id):
    """Whether this process has written site `site_id`'s page cache state into its files."""
    return site_id in _PAGE_CACHE_NOTED


def note_page_cache(remote, text, sites, force=False):
    """Write each WordPress site's page cache state, as the configuration `text` has it, into its files.

    Site Health's page cache test reads it (the loopback plugin): WordPress's own test looks for caching headers on
    requests that never pass the proxy. Written as the site's account (PAGE_CACHE_FILE, no secret), and only when it
    changed since this process last wrote it, or always with `force` (the site's files may have been written again
    since). A write that fails is logged and the apply still stands; the panel's next pass writes it again
    (routes/websites.page_cache_tick).
    """
    cached = _wp().cached_sites(text)
    for site in sites:
        if site.kind != "wordpress" or not site.account:
            continue
        value = _ws().page_cache_text(cached.get(site.id))
        if not force and _PAGE_CACHE_NOTED.get(site.id) == value:
            continue
        sh = _ws()._ENV + "umask 077; mkdir -p %s || exit 1; " % _ws()._q(_ws().RUN_DIR) + _ws().write_files_sh()
        ok, _out = _as_site(remote, site.account, sh, timeout=60,
                            stdin_text=_ws().bundle({_ws().PAGE_CACHE_FILE: value}))
        if ok:
            _PAGE_CACHE_NOTED[site.id] = value
        else:
            _core._log.warning("page cache state not written for website %s", site.id)


def _plain(why):
    """A helper error line in plain words: an older helper's raw JSON log record becomes its message."""
    why = (why or "").strip()
    if why.startswith("{"):
        try:
            rec = json.loads(why)
        except ValueError:
            rec = {}
        why = ": ".join(str(rec[k]) for k in ("msg", "error") if isinstance(rec, dict) and rec.get(k)) or ""
    return why[:200] or FAILED


def _after(lines, key):
    """What follows `key` on each of `lines` that starts with it."""
    return [ln[len(key):] for ln in lines if ln.startswith(key)]


def apply_refusal(out):
    """The sentence for website-proxy-apply's refusal lines (bind=none, busy=, valid=no, applied=no)."""
    from panel.core import i18n
    lines = (out or "").splitlines()
    kv = _ws()._ad.kv_lines(out)
    busy = [b.split(" ", 2) for b in _after(lines, "busy=")]
    errors = _after(lines, "error=")
    if kv.get("bind") == "none":
        return NO_BIND
    if busy and len(busy[0]) == 3:
        return i18n.Sentence(PORT_BUSY, port=busy[0][0], address=busy[0][1], program=busy[0][2])
    if not errors:
        return FAILED
    return i18n.Sentence(NOT_STARTED if kv.get("applied") == "no" else BAD_CONFIG, why=_plain(errors[-1]))


# remote id -> what the last apply or stop said of the guard: {"guard": "on"|"off", "fail2ban": "yes"|"no"|"absent"}.
GUARD_STATE = {}


def note_guard(remote, out):
    """Keep what the helper's apply or stop printed of the guard (guard=, fail2ban=) for the host's card."""
    kv = _ws()._ad.kv_lines(out)
    if kv.get("guard") in ("on", "off"):
        GUARD_STATE[remote.id] = {"guard": kv["guard"], "fail2ban": kv.get("fail2ban", "")
                                  if kv.get("fail2ban") in ("yes", "no", "absent") else ""}


GUARD_LIST_FAILED = "The host's list of blocked visitors could not be read. Try again."
OK_RELEASED = "{ip} is no longer blocked."


# The last second of the year 9999: datetime reads no later one, and no ban or certificate has one.
LAST_EPOCH = 253402300799


def _number(text, most):
    """The whole number from 0 to `most` that `text` spells, or None (the length first: int() refuses a huge one)."""
    return int(text) if text.isascii() and text.isdecimal() and len(text) <= len(str(most)) and int(text) <= most else None


def _guard_ban(parts):
    """One ban= line: `jail` and `host` as printed (comma-joined when the ban names more than one), and as lists."""
    ok = len(parts) == 5 and parts[2].isdecimal() and parts[3].isdecimal()
    return {"ip": parts[0], "jail": parts[1], "jails": parts[1].split(","), "at": _number(parts[2], LAST_EPOCH),
            "until": _number(parts[3], LAST_EPOCH), "host": parts[4], "hosts": parts[4].split(",")} if ok else None


# The highest event number: the helper takes one of at most 12 digits (v_guard_seq).
LAST_SEQ = 999999999999


def _guard_event(parts):
    seq = _number(parts[0], LAST_SEQ) if len(parts) == 6 and parts[1].isdecimal() else None
    return (seq, _number(parts[1], LAST_EPOCH), parts[2], parts[3], parts[4], parts[5]) if seq is not None else None


def parse_guard_list(out):
    """website-guard-list's lines: (entries [{ip, jail, at, until, host}], events [(seq, at, kind, ip, jail, host)], last).

    `last` is the number of the newest event in the host's file, None from a helper that does not print it. A time out
    of range is None and the ban is still listed and audited (OWASP Logging Cheat Sheet, "Event collection": a
    malformed field does not discard the event); a malformed line is left out.
    """
    entries, events, last = [], [], None
    for line in (out or "").splitlines():
        key, _sep, rest = line.partition("=")
        got = _guard_ban(rest.split()) if key == "ban" else _guard_event(rest.split()) if key == "event" else None
        if got is not None:
            (entries if key == "ban" else events).append(got)
        elif key == "last":
            last = _number(rest, LAST_SEQ)
    return entries, events, last


def guard_list(remote, after=0):
    """(ok, parse_guard_list's answer or a sentence): the blocked visitors and the ban events after number `after`."""
    ok, out = _helper(remote, "website-guard-list", [str(int(after))], timeout=45)      # under the helper's read deadline
    if not ok:
        return False, out if _host_said(out) else GUARD_LIST_FAILED
    return True, parse_guard_list(out)


def guard_release(remote, ip):
    """Unban `ip` on the host: fail2ban lifts it (and its firewall ban) and the proxy's deny list drops it."""
    from panel.core import i18n
    ok, out = _helper(remote, "website-guard-release", [ip], timeout=60)
    if ok and "released=yes" in out:
        return True, i18n.Sentence(OK_RELEASED, ip=ip)
    return False, out if _host_said(out) else FAILED


GUARD_CHANGED = "The ban on {ip} changed while you asked (another website's visitors were counted too). Look at the list again."


def guard_release_if(remote, entry):
    """Unban the ban `entry` (the list's) only if its entry still names its jails and sites, and only in those jails.

    (ok, sentence, changed): `changed` when the host's entry was no longer the one checked, and nothing was lifted.
    """
    from panel.core import i18n
    ok, out = _helper(remote, "website-guard-release-if", [entry["ip"], entry["jail"], entry["host"]], timeout=60)
    if ok and "released=changed" in out:
        return False, i18n.Sentence(GUARD_CHANGED, ip=entry["ip"]), True
    if ok and "released=yes" in out:
        return True, i18n.Sentence(OK_RELEASED, ip=entry["ip"]), False
    return False, out if _host_said(out) else FAILED, False


def proxy_stop(remote):
    """Stop the web proxy (the last enabled site went offline)."""
    ok, out = _helper(remote, "website-proxy-stop", timeout=120)
    note_guard(remote, out)
    return (True, OK_PROXY_STOPPED) if ok else (False, out if _host_said(out) else FAILED)


def proxy_status(remote, proxy=None):
    """The web proxy's state and each domain's certificate state: (ok, key=value lines).

    With the host's `proxy` row in tunnel mode, also the connector's unit state, read as its account:
    `tunnel=<ActiveState>` and `tunnel_restarts=<NRestarts>` (tunnel=unknown when it cannot be read).
    """
    ok, out = _helper(remote, "website-proxy-status", timeout=60)
    if ok and proxy is not None and proxy.exposure_mode == "tunnel" and proxy.tunnel_provider:
        out = (out or "").rstrip("\n") + "\n" + _tunnel_state(remote)
    return ok, out


def _tunnel_state(remote):
    """`tunnel=`, `tunnel_restarts=` and `tunnel_link=` lines of the connector's user unit, read as the tunnel's account.

    tunnel_link is what cloudflared last said of its connection to Cloudflare in its log (_tunnel_link_sh):
    connected, refused, or empty when its log says neither or cannot be read.
    """
    unit = _ws().unit_service(_ws().TUNNEL_UNIT)
    sh = (_ws()._ENV + "printf 'tunnel=%%s\\ntunnel_restarts=%%s\\n' \"$(systemctl --user show -p ActiveState --value %s)\" "
          "\"$(systemctl --user show -p NRestarts --value %s)\"; " % (unit, unit) + _tunnel_link_sh(unit))
    ok, out = _as_site(remote, _ws().TUNNEL_ACCOUNT, sh, timeout=30)
    lines = [ln for ln in (out or "").splitlines() if ln.startswith(("tunnel=", "tunnel_restarts=", "tunnel_link="))]
    return "\n".join(lines) + "\n" if ok and lines else "tunnel=unknown\n"


# What cloudflared logs (its connection/observer.go and supervisor/tunnel.go, supervisor.go, subcommands.go): a
# connection to Cloudflare's edge registered, or the edge refusing the tunnel (a token of no tunnel, a wrong secret),
# or the token refused before any connection. With a well-formed token Cloudflare refuses, cloudflared keeps running
# and retries for about two minutes, so the unit reads active with no restart all that time: only its log tells.
TUNNEL_START_LINE = "Starting tunnel"
TUNNEL_UP_LINE = "Registered tunnel connection"
TUNNEL_REFUSED_LINES = ("Register tunnel error from server side", "initial tunnel connection failed",
                        "Unauthorized", "tunnel token is not valid", "Tunnel token is not valid")


def _grep_lines(lines):
    return "grep -F %s" % " ".join("-e %s" % _ws()._q(x) for x in lines)


def _tunnel_link_sh(unit):
    """Shell printing `tunnel_link=connected|refused|` from the newest of those lines in the connector's last 400."""
    return ("l=$(journalctl --user -q -u %s -n 400 -o cat --no-pager 2>/dev/null | %s | tail -n 1); "
            "case \"$l\" in *%s*) k=connected;; '') k=;; *) k=refused;; esac; printf 'tunnel_link=%%s\\n' \"$k\""
            % (unit, _grep_lines((TUNNEL_UP_LINE,) + TUNNEL_REFUSED_LINES), _ws()._q(TUNNEL_UP_LINE)))


def _cert_line(certs, line):
    """Record one `cert=<domain> issuer= not_after=` line in `certs`, keeping the later date for a domain."""
    parts = dict(p.split("=", 1) for p in line.split() if "=" in p)
    until = _number(parts.get("not_after", ""), LAST_EPOCH)
    if until is None:
        return
    seen = certs.get(parts["cert"])
    if seen is None or until > seen["not_after"]:
        certs[parts["cert"]] = {"issuer": parts.get("issuer", ""), "not_after": until}


def parse_proxy_status(out):
    """proxy_status's lines as {installed, version, active, certs: {domain: {issuer, not_after}}, cert_errors}.

    The helper prints the served certificate of each domain; should a domain still come twice (an older
    helper printed every issuer's), the later not_after wins, never simply the last line.
    """
    got = {"installed": False, "version": "", "active": "unknown", "cache": False, "certs": {}, "tunnel": "",
           "tunnel_restarts": 0, "tunnel_link": "", "cert_errors": {}}
    for line in (out or "").splitlines():
        if line.startswith("cert="):
            _cert_line(got["certs"], line)
        elif line.startswith("cert_error="):
            _cert_error_line(got["cert_errors"], line)
        elif "=" in line:
            _status_value(got, *line.split("=", 1))
    return got


def _status_value(got, key, value):
    """One key=value line of proxy_status into `got` (parse_proxy_status's): a known key with a value of its shape."""
    if key in ("installed", "version", "active", "cache", "tunnel"):
        got[key] = (value == "yes") if key in ("installed", "cache") else value[:40]
    elif key == "tunnel_link" and value in ("connected", "refused"):
        got[key] = value
    elif key == "tunnel_restarts" and value.isdecimal():
        got[key] = int(value)


def _cert_error_line(errors, line):
    """Add one `cert_error=<domain> <reason>` line to `errors` ({domain: reason}, printable, at most 200 characters)."""
    dom, _sep, why = line[len("cert_error="):].partition(" ")
    why = "".join(c for c in why.strip() if c.isprintable())[:200]
    if dom and why:
        errors[dom] = why


def wanted_rules(proxy, enabled):
    """[(from cidr or None, port)] ports 80/443 should be open for: none in tunnel mode or with no site enabled."""
    if not enabled or proxy is None or proxy.exposure_mode == "tunnel":
        return []
    if proxy.exposure_mode == "public":
        return [(None, p) for p in PORTS]
    return [(cidr, p) for cidr in _wp().allow_list(proxy) for p in PORTS]


# Ports 80/443 in the firewall (ports_apply). ufw ADDS a rule that differs from one already there only in its
# comment or action by REPLACING that rule, and a delete by spec with no comment removes the matching rule whatever
# its comment says. ports_apply added and deleted by spec, so it took over the panel's (or SSH's) own `443/tcp` rule,
# relabelled as the websites', and the delete after a failed apply or the last site going offline removed it. Now
# it reads under one hold of the host's ufw lock, adds only where no rule decides the port yet, and deletes only its
# own labelled rules, by number and naming each one (the game-port pattern in hosts.py).
PORT_LEFT = "Port {port} was left to the firewall rule already deciding it: {rules}."
PORT_HELD = ("Port {port} is also the panel's or SSH's port on this host, so the websites cannot use it and its "
             "firewall rules were not changed.")
PORT_HELD_KEPT = ("The websites' firewall rule for port {port} was left in place: {port} is also the panel's or SSH's "
                  "port on this host. Remove it on the host's Network tab if nothing needs it.")
PORTS_PROXIED = ("The panel is set to sit behind a reverse proxy (trust_proxy), which may serve it on ports 80 and "
                 "443, so the websites did not change those ports' firewall rules. Open them on the host's Network "
                 "tab if the sites need them and nothing else uses them.")
UFW_OFF = ("UFW is not active on this host, so it filters nothing and its stored rules cannot be read here: no rule "
           "for ports 80 and 443 was added or removed, and any it stores apply again when UFW is turned on.")
PORTS_MOVED = ("The host's firewall changed while the websites' rules were being removed, so some may still be "
               "there. Try again.")
# A port item of a ufw rule's port column: one port, or a lo:hi range (several are comma-separated).
_PORT_ITEM_RE = re.compile(r"^\s*(\d{1,5})(?::(\d{1,5}))?\s*\Z")
# How many times a delete may meet a rule that moved (a `ufw` typed on the host) before ports_apply gives up, and
# how many deletes one apply makes at most (an allow list's networks, each for two ports in up to two families).
_MOVED_TRIES = 3
_DELETE_BOUND = 1024


def _src_key(text):
    """A rule source as ufw stores it ("any" for anywhere): hosts._r15a_src_key, ufw's own normalisation.

    The allow list holds canonical networks ("203.0.113.7/32"), while ufw stores and lists a /32 or /128
    source bare and a /0 as "Anywhere": compared as typed, every apply added a rule ufw skipped as existing
    and then deleted it, so a single address on the list was cut off on every second apply.
    """
    from panel.ops.ssh_manager import hosts as _hosts
    return _hosts._r15a_src_key(text)


def _ufw_groups(out):
    """(numbered rules, rule groups) of `ufw status numbered` output, as firewall.remote_ufw_status reads them."""
    from panel.ops.ssh_manager import firewall as _fw
    rules = []
    for line in (out or "").splitlines():
        m = _fw._UFW_NUMBERED_RE.match(line)
        if m:
            rules.append({"num": m.group(1), "detail": re.sub(r"\s{2,}", "  ", m.group(2).strip())})
    return rules, _fw._group_ufw_rules(rules)


def _is_own(g):
    """Whether rule group `g` is one of the websites' own: their label on an inbound TCP ALLOW for 80 or 443."""
    return (g.get("comment") == PROXY_COMMENT and g.get("action") == "ALLOW" and g.get("direction") == "IN"
            and not g.get("is_iface") and g.get("proto_label") == "TCP" and str(g.get("port_num")) in PORTS)


def _own_key(g):
    """(source as ufw stores it, port) of one of the websites' own rule groups."""
    return _src_key(g.get("src")), str(g.get("port_num"))


def _names_port(port_col, port):
    """Whether a rule's port column (one port, a range, a list) names `port`."""
    for item in str(port_col or "").split(","):
        m = _PORT_ITEM_RE.match(item)
        if m and int(m.group(1)) <= port <= int(m.group(2) or m.group(1)):
            return True
    return False


def _decides(g, key):
    """Whether rule group `g`, not the websites', decides a TCP connection from key's source to key's port.

    Inbound, on no interface, from the same source as ufw stores it, naming the port alone, in a range or a
    list, over TCP or both protocols: a rule the websites' add would replace in place, or one met first.
    """
    src, port = key
    if _is_own(g) or g.get("is_iface") or g.get("direction") != "IN" or g.get("proto_label") not in ("TCP", "BOTH"):
        return False
    return _src_key(g.get("src")) == src and _names_port(g.get("port_num"), int(port))


def _rule_text(g):
    """A rule group as the page shows it: `443/tcp ALLOW from Anywhere # LinuxGSM Panel`."""
    text = "%s %s from %s" % (g.get("port_label"), g.get("action"), g.get("src") or "Anywhere")
    return text + (" # %s" % g["comment"] if g.get("comment") else "")


def _add_verb(src, port):
    """The ufw verb and arguments that add the websites' rule for `port` from `src` (None: from anywhere)."""
    if src is None:
        return "ufw-allow-proto-port", ["tcp", port, PROXY_COMMENT]
    return "ufw-allow-from-port", [src, port, "tcp", PROXY_COMMENT]


def _own_web_ports(remote):
    """The ports of 80 and 443 the panel or SSH answers on at `remote` (hosts.protected_host_ports): in doubt, both."""
    from panel.ops.ssh_manager import firewall as _fw
    from panel.ops.ssh_manager import hosts as _hosts
    try:
        ports = set(_hosts.protected_host_ports(remote)) | set(_fw._fwa_panel_ports(remote)[0])
    except Exception:
        _core._log.warning("websites: the panel's and SSH's ports could not be read", exc_info=True)
        return set(PORTS)
    return {p for p in PORTS if int(p) in ports}


def _behind_proxy(remote):
    """Whether the panel says it sits behind a reverse proxy on `remote` (its own host, trust_proxy): in doubt, yes."""
    if not _core.is_local_server(remote):
        return False
    from panel.core.config import load_config
    from panel.ops.ssh_manager import firewall as _fw
    try:
        return _fw._config_unreadable() or bool(load_config().get("trust_proxy"))
    except Exception:
        return True


def ports_apply(remote, proxy, enabled):
    """Open or close ports 80/443 for the host's exposure mode: to all, to the allow list only, or not at all.

    Order (brief 1.3): rules are added before the proxy starts and removed after it stops (the
    caller's order), and the labelled rules the mode no longer wants are deleted here, so a list that
    changed converges in one call. Every rule the websites add is labelled PROXY_COMMENT.

    The read and every write are made under one hold of the host's ufw lock. A (source, port) another
    rule already decides is left to that rule and named, never re-added (which would replace it); only
    the websites' own labelled rules are deleted, by number, each naming the rule it means. Ports 80 and
    443 are left alone where they are also the panel's or SSH's (PORT_HELD), or where the panel sits
    behind a reverse proxy that may hold them (PORTS_PROXIED). Sources compare as ufw stores them. With
    ufw off nothing is changed, and the answer says so (UFW_OFF) instead of saying the ports are set.
    """
    want = {(_src_key(f) if f else "any", p): f for f, p in wanted_rules(proxy, enabled)}
    proxied = _behind_proxy(remote)
    held = set(PORTS) if proxied else _own_web_ports(remote)
    clash = sorted({p for _s, p in want if p in held}, key=int)
    if clash and not proxied:
        from panel.core import i18n
        return False, i18n.Sentence(PORT_HELD, port=clash[0])
    with _core.ufw_lock(remote):
        notes = _ports_locked(remote, want, held)
    return notes if isinstance(notes, tuple) else _ports_said(notes, proxied)


def _ports_locked(remote, want, held):
    """ports_apply's read and writes, the host's ufw lock held: the notes to say, or (ok, sentence) when it stopped."""
    out, _err, rc = _core.run_privileged(remote, "ufw-status", ["numbered"], timeout=45)
    if rc != 0:
        return False, FAILED
    from panel.ops.ssh_manager import firewall as _fw
    if not _fw._ufw_is_active(out):
        # An inactive ufw lists none of its stored rules: nothing here can be seen, so nothing is added (blind,
        # an add could replace a stored rule) or said to be closed (the stored allows apply again when it is on).
        return True, UFW_OFF
    notes = _ports_add(remote, out, want, held)
    return (False, FAILED) if notes is None else notes + _ports_delete(remote, want, held)


def _ports_add(remote, out, want, held):
    """Add the wanted rules no rule decides yet, from `out` (the read): the notes to say, or None when an add failed."""
    from panel.core import i18n
    _rules, groups = _ufw_groups(out)
    have = {_own_key(g) for g in groups if _is_own(g)}
    notes, refused = [], set()
    for key in sorted(want, key=lambda k: (int(k[1]), k[0])):
        got = None if key in have else _port_add_one(remote, groups, key, want[key], held)
        if got is False:
            return None
        if got == "held":
            refused.add(key[1])
        elif got:
            notes.append(got)
    return [i18n.Sentence(PORT_HELD, port=p) for p in sorted(refused, key=int)] + notes


def _port_add_one(remote, groups, key, src, held):
    """Add one wanted (source, port) the websites have no rule for, where no rule decides it.

    -> "held" (a held port), the note naming the rules deciding it, None once added, or False when the add failed.
    """
    from panel.core import i18n
    if key[1] in held:
        return "held"
    deciders = [g for g in groups if _decides(g, key)]
    if deciders:
        return i18n.Sentence(PORT_LEFT, port=key[1], rules="; ".join(_rule_text(g) for g in deciders))
    verb, args = _add_verb(src, key[1])
    return None if _core.run_privileged(remote, verb, args, timeout=60)[2] == 0 else False


def _ports_delete(remote, want, held):
    """Delete the websites' own labelled rules the mode no longer wants, highest number first: the notes to say.

    Each is read again first, and deleted by number naming the rule it means (ufw-delete-num-if), so a rule
    that moved since (a `ufw` typed on the host) is not deleted in its place. Rules on a held port stay.
    """
    from panel.core import i18n
    kept, moved = set(), 0
    for _ in range(_DELETE_BOUND):
        step, ports = _delete_next(remote, want, held)
        kept |= ports
        if step in ("done", "failed"):
            return [FAILED] if step == "failed" else [i18n.Sentence(PORT_HELD_KEPT, port=p)
                                                      for p in sorted(kept, key=int)]
        moved += step == "moved"
        if moved >= _MOVED_TRIES:
            break
    return [PORTS_MOVED]


def _delete_next(remote, want, held):
    """Read the rules and delete the highest-numbered labelled one the mode no longer wants -> (step, held ports kept).

    The step: "done" (none left), "failed" (the read failed), "deleted", or "moved" (it changed on the host).
    """
    out, _err, rc = _core.run_privileged(remote, "ufw-status", ["numbered"], timeout=45)
    if rc != 0:
        return "failed", set()
    rules, groups = _ufw_groups(out)
    nums, kept = _unwanted(groups, want, held)
    if not nums:
        return "done", kept
    n = max(nums)
    text = next(" ".join(r["detail"].split()) for r in rules if r["num"] == str(n))
    return ("deleted" if _delete_num_if(remote, n, text) == 0 else "moved"), kept


def _unwanted(groups, want, held):
    """(rule numbers of the websites' own rules the mode no longer wants, off a held port; the held ports kept)."""
    gone = [g for g in groups if _is_own(g) and _own_key(g) not in want]
    kept = {g["port_num"] for g in gone if g["port_num"] in held}
    return [n for g in gone if g["port_num"] not in held for n in g["nums"]], kept


def _delete_num_if(remote, n, text):
    """Delete ufw rule `n` only if it still reads `text`: the exit code (privileged.UFW_RULE_MOVED when it moved)."""
    _out, err, rc = _core.run_privileged(remote, "ufw-delete-num-if", [n, text], timeout=60)
    if rc == 2 and "unknown verb" in (err or ""):
        # A panel-host helper installed before the verb existed: the plain delete, still under the ufw lock.
        rc = _core.run_privileged(remote, "ufw-delete-num", [n], timeout=60)[2]
    return rc


def _ports_said(notes, proxied):
    """ports_apply's answer once its writes are done: OK_PORTS, or that with what was left and why."""
    from panel.core import i18n
    stopped = next((n for n in notes if n in (FAILED, PORTS_MOVED)), None)
    if stopped is not None:
        return False, stopped
    notes = _proxied_notes(notes) if proxied else notes
    return True, (i18n.Sentences(OK_PORTS, *notes) if notes else OK_PORTS)


def _proxied_notes(notes):
    """Behind a reverse proxy, one PORTS_PROXIED in place of the per-port notes of the ports left alone."""
    held = [n for n in notes if getattr(n, "template", None) in (PORT_HELD, PORT_HELD_KEPT)]
    return [PORTS_PROXIED] + [n for n in notes if n not in held] if held else notes


def _tunnel_ids(remote):
    """(uid, gid) of the tunnel connector's account, or None."""
    ok, out = _as_site(remote, _ws().TUNNEL_ACCOUNT, _ws()._ENV + 'echo "uid=$(id -u)"; echo "gid=$(id -g)"', timeout=30)
    kv = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln) if ok else {}
    if kv.get("uid", "").isdecimal() and kv.get("gid", "").isdecimal():
        return int(kv["uid"]), int(kv["gid"])
    return None


def _tunnel_token_ok(token):
    return bool(token) and len(token) <= 4096 and not any(c in token for c in "\r\n\x00 ")


def _tunnel_remove(remote, acct, unit):
    """Stop the tunnel connector and take its unit and token off the host: (ok, sentence).

    Stopping alone left the unit in place, wanted by the account's user manager, which runs from boot: the
    connector was back at the next reboot, holding its connection with the token still on the disk. The files go
    first, so a connector that will not stop now is still not started again. A host that never had the account has
    no connector.
    """
    out, _err, rc = _core.run_command(remote, "if id -u -- %s >/dev/null 2>&1; then echo account=yes; else "
                                      "echo account=no; fi" % _ws()._q(acct), timeout=30, sudo=False)
    if rc == 0 and "account=no" in (out or ""):
        return True, OK_TUNNEL
    files = '"$HOME"/%s/%s.container "$HOME"/tunnel/token' % (_ws().QUADLET_DIR, _ws().TUNNEL_UNIT)
    ok, out = _as_site(remote, acct, _ws()._ENV + (
        "rm -f -- %s || exit 1; systemctl --user stop %s 2>/dev/null; systemctl --user daemon-reload || exit 1; "
        "case \"$(systemctl --user show -p ActiveState --value %s)\" in inactive|failed) echo tunnel=removed ;; "
        "*) exit 1 ;; esac" % (files, unit, unit)))
    return (True, OK_TUNNEL) if ok and "tunnel=removed" in out else (False, TUNNEL_NOT_REMOVED)


def tunnel_apply(remote, proxy):
    """Start or restart the outbound tunnel connector for exposure mode 'tunnel', or remove it for any other."""
    acct, unit = _ws().TUNNEL_ACCOUNT, _ws().unit_service(_ws().TUNNEL_UNIT)
    if proxy is None or proxy.exposure_mode != "tunnel" or not proxy.tunnel_provider:
        return _tunnel_remove(remote, acct, unit)
    token = _secret(proxy.tunnel_token_enc)
    if not _tunnel_token_ok(token):
        return False, "The tunnel token is missing or not one line. Paste it again."
    ok, out = _helper(remote, "website-account-create", [acct])
    ids = _tunnel_ids(remote) if ok else None
    if ids is None:
        return False, out if _host_said(out) else FAILED
    # The connector's image is built on the host from its pinned program (websites.tunnel_build), as its account.
    b = _ws().tunnel_build(proxy.tunnel_provider)
    if b is None:
        return False, NO_IMAGE
    files = {"%s/%s.container" % (_ws().QUADLET_DIR, _ws().TUNNEL_UNIT): _ws().tunnel_quadlet(proxy, ids, b["tag"]),
             "tunnel/token": token, _ws().BUILD_FILE: _ws().containerfile(b["folder"])}
    # The start limit is cleared first (as start_sh does for a site): a connector that failed five times in its
    # window (a bad token, the network down) was refused by systemd until the window passed.
    sh = (_ws()._ENV + _ws().write_files_sh(True) + _ws().image_build_sh(b)
          + "systemctl --user daemon-reload && { t0=$(date +%%s); systemctl --user reset-failed %s 2>/dev/null; "
            "systemctl --user restart %s; } && %s" % (unit, unit, _tunnel_settle_sh(unit)))
    ok, out = _as_site(remote, acct, sh, timeout=1800, stdin_text=_ws().bundle(files))
    return (True, OK_TUNNEL) if ok else (False, _tunnel_failure(out))


# How long an apply watches the connector after its restart, once a second. It is updated as soon as cloudflared
# logs a registered connection (about a second with a good token). It failed when the unit stops being active or
# systemd restarts it (a malformed token: cloudflared exits at once), or when the window ends with no connection
# registered: with a well-formed token Cloudflare refuses, cloudflared logs the refusal at once but keeps running
# and retrying for about two minutes, so the unit's state alone said "updated". Where the connector's log cannot be
# read (no journal for the account), the unit staying active for the whole window is all there is to go on.
TUNNEL_SETTLE_S = 20


def _tunnel_settle_sh(unit):
    """Shell that watches the connector for up to TUNNEL_SETTLE_S seconds after the apply's restart (at $t0).

    It succeeds once the connector's log since $t0 has a registered connection, or, with no cloudflared line to
    read (no journal for the account), when the unit stayed active with no restart. It fails, printing
    tunnel=<state> restarts=<n>, once the unit is not active or was restarted; tunnel=refused when the window ends
    after cloudflared logged a refusal; tunnel=unconnected when it logged neither.
    """
    show = "systemctl --user show -p %%s --value %s" % unit
    log = "journalctl --user -q -u %s --since \"@$t0\" -o cat --no-pager 2>/dev/null" % unit
    return ("n0=$(%s); ok=1; up=0; log=; i=0; while [ $i -lt %d ]; do sleep 1; i=$((i+1)); st=$(%s); n=$(%s); "
            "[ \"$st\" = active ] && [ \"$n\" = \"$n0\" ] || { ok=0; echo \"tunnel=$st restarts=$n\"; break; }; "
            "log=$(%s); case \"$log\" in *%s*) up=1; break;; esac; done; "
            "case \"$log\" in *%s*) ;; *) log=;; esac; "
            "if [ $ok = 1 ] && [ $up = 0 ] && [ -n \"$log\" ]; then ok=0; "
            "if printf '%%s\\n' \"$log\" | %s -q; then echo tunnel=refused; else echo tunnel=unconnected; fi; fi; "
            "[ $ok = 1 ]" % (show % "NRestarts", TUNNEL_SETTLE_S, show % "ActiveState", show % "NRestarts", log,
                             _ws()._q(TUNNEL_UP_LINE), _ws()._q(TUNNEL_START_LINE), _grep_lines(TUNNEL_REFUSED_LINES)))


def _tunnel_failure(out):
    """The sentence for a failed tunnel apply: Cloudflare's refusal, a mark's own (a failed build), else TUNNEL_FAILED.

    Never the connector's log itself: only which of its known lines it held.
    """
    if "tunnel=refused" in (out or "").splitlines():
        return TUNNEL_REFUSED
    said = _mark(out)
    return TUNNEL_FAILED if said == FAILED else said


def egress_guard(remote):
    """Load the egress guard that keeps site containers off the host's other local addresses."""
    ok, out = _helper(remote, "website-egress-guard", ["on"], timeout=60)
    return (True, OK_GUARD) if ok else (False, out if _host_said(out) else FAILED)


# remote id -> whether its file system has user quotas, as website-quota-set last answered in this process.
HAS_QUOTAS = {}


def quota_set(remote, site):
    """Set the site account's disk quota where the file system has quotas on (HAS_QUOTAS records which)."""
    ok, out = _helper(remote, "website-quota-set", [site.account, str(int(site.disk_mb))], timeout=60)
    if ok:
        HAS_QUOTAS[getattr(remote, "id", None)] = "quota=unavailable" not in out
    if ok and "quota=unavailable" in out:
        return True, NO_QUOTA
    return (True, OK_QUOTA) if ok else (False, out if _host_said(out) else FAILED)


def _rewrite_and_restart(remote, site, files):
    """Write `files` and restart the site; one that is stopped only gets the files (try-restart starts nothing)."""
    verb = "try-restart" if site.state == "stopped" else "restart"
    may = "" if site.state == "stopped" else _ws().may_start_sh()
    sh = (_ws()._ENV + _ws().write_files_sh() + "%ssystemctl --user daemon-reload; systemctl --user %s %s"
          % (may, verb, _ws().unit_service(_ws().UNIT)))
    return _as_site(remote, site.account, sh, timeout=180, stdin_text=_ws().bundle(files))


def _restarted(site, said):
    """The sentence of a rewrite that worked: `said`, or that the site is still stopped."""
    return OK_KEPT_STOPPED if site.state == "stopped" else said


def php_apply(remote, site):
    """Write the site's php.ini and restart its container gracefully (a stopped one stays stopped)."""
    if site.kind not in _ws().KINDS_PHP:
        return False, REFUSED
    ok, out = _rewrite_and_restart(remote, site, _ws().php_files(site))
    return (True, _restarted(site, OK_PHP)) if ok else (False, _mark(out))


def php_effective(remote, site):
    """The PHP settings in effect inside the site's container (php -i), for the form to show: (ok, {key: value})."""
    ok, out = _as_site(remote, site.account, _ws().php_effective_sh(site.account), timeout=60)
    return ok, _ws().parse_effective(out) if ok else {}


def cache_purge(remote, site):
    """Empty this site's page cache at the proxy, without a restart: the cache's own API, the site's domains only.

    The helper reaches the API on the proxy's admin socket (root only; see website-proxy-apply purge), so every
    other site keeps its cache and its visitors' connections.
    """
    domains = sorted({d.domain for d in site.domains or [] if re.fullmatch(r"[a-z0-9.-]{1,253}", d.domain or "")})
    if not domains:
        return True, OK_PURGED
    ok, out = _helper(remote, "website-proxy-apply", ["purge"], timeout=60, doc=json.dumps({"purge": domains}))
    if ok:
        return True, OK_PURGED
    if _host_said(out):
        return False, out
    _core._log.warning("page cache purge refused: %s", " | ".join(out.splitlines())[-300:])
    return False, PURGE_FAILED


_BUILD_RC_RE = re.compile(r"build_rc=(\d{1,3})")
_NPM_CODE_RE = re.compile(r"npm (?:error|ERR!) code ([A-Z][A-Z0-9_]{1,30})")


def build_cause(out):
    """Why a build failed, in values of a fixed shape: its exit status and npm's error code, when it gave them."""
    lines = (out or "").splitlines()
    rc = next((m.group(1) for m in map(_BUILD_RC_RE.fullmatch, reversed(lines)) if m), None)
    code = next((m.group(1) for m in map(_NPM_CODE_RE.fullmatch, lines) if m), None)
    return ("exit status %s" % rc if rc else "no exit status") + (", npm code %s" % code if code else "")


def app_build(remote, site):
    """Run the app's install/build step in its container (the build-time egress allow list only).

    (True, OK_WAITING) while the app has no files. A failed build's output names the project and its private
    registries, so it stays in the site account's own build.log: the panel's log gets the exit status and the
    package manager's error code (OWASP Logging Cheat Sheet, "Data to exclude"), the page gets a sentence.
    """
    ids, _probe = _ids(remote, site)
    if ids is None:
        return False, FAILED
    ok, out = _as_site(remote, site.account, _ws().build_sh(site.account, site, ids), timeout=1800)
    if ok and _ws().MARK_APP_EMPTY in out.split():
        return True, OK_WAITING
    if not ok:
        _core._log.warning("website %s: the app's build failed (%s); its output is in build.log in the site account's "
                           "conf folder on the host", site.id, build_cause(out))
    return (True, OK_BUILT) if ok else (False, BUILD_FAILED)


def app_rebuild(remote, site):
    """Build the app from its current files, then restart it: (ok, sentence); OK_WAITING while it has no files."""
    ok, said = app_build(remote, site)
    if not ok or said == OK_WAITING:
        return ok, said
    ok, said = start(remote, site, restart=True)
    return (True, OK_BUILT_STARTED) if ok else (False, said)


def env_apply(remote, site, restart=True):
    """Write the app's environment file (0600, as the site's account, content on stdin) and restart it.

    `restart` False writes it only (an app's rebuild restarts it after its build).
    """
    try:
        files = {_ws().CONF + "/app.env": _ws().env_file(site)}
    except ValueError:
        return False, REFUSED
    if not restart:
        ok, out = _as_site(remote, site.account, _ws()._ENV + _ws().write_files_sh() + "echo written", timeout=60,
                           stdin_text=_ws().bundle(files))
        return (True, OK_ENV_WRITTEN) if ok else (False, _mark(out))
    ok, out = _rewrite_and_restart(remote, site, files)
    return (True, _restarted(site, OK_ENV)) if ok else (False, _mark(out))


def _step_values(site, step):
    """(the step without its secrets, values_for()'s dict) from a step that carries the job's `secrets`.

    The install job passes the generated or typed admin details and the new database's name and password in
    step["secrets"]; they become the placeholder values and travel on stdin only (websites_recipes).
    """
    step = dict(step)
    sec = step.pop("secrets", None) or {}
    from panel.services import websites_recipes as _wr
    domains = [d.domain for d in sorted(site.domains or [], key=lambda d: (not d.is_primary, d.id or 0))]
    admin = {"user": sec.get("admin_user", ""), "email": sec.get("admin_email", ""),
             "password": sec.get("admin_password", ""), "site_name": site.name}
    db = {"name": sec.get("db_name", ""), "user": sec.get("db_user", ""), "password": sec.get("db_password", "")}
    return step, _wr.values_for(site, db=db, admin=admin if sec.get("admin_user") else None, domains=domains)


def app_install_step(remote, site, step, values=None, recipe=None):
    """Run one install step of the site's app recipe; (ok, text). create-database is the caller's (Databases code).

    `values` is websites_recipes.values_for()'s dict, or the step carries the job's `secrets` (the admin
    details and the database's) and they are turned into it here; `recipe` defaults to the site's catalog
    recipe. The account's ids and the site's network are added for a container step. Every secret goes on
    the step's stdin, never on a command line.
    """
    from panel.services import websites_recipes as _wr
    from panel.services import websites_catalog as _wc
    if step["type"] == "create-database":
        return True, OK_STEP
    if "secrets" in step:
        try:
            step, values = _step_values(site, step)
        except ValueError:
            return False, REFUSED
    values = dict(values or {})
    recipe = recipe or _wc.recipe(site.app_recipe) or {}
    if _in_container(step) and not _container_values(remote, site, recipe, values):
        return False, FAILED
    body, stdin = _wr.step_sh(site.account, site, step, values, recipe=recipe, token=_secret(site.proxy_secret))
    ok, out = _as_site(remote, site.account, body, timeout=1800, stdin_text=stdin)
    return (True, OK_STEP) if ok else (False, step_failure(site, step, out))


def step_failure(site, step, out):
    """The sentence for a failed install step, with the panel's own reason when its shell printed one.

    The step's own lines (the panel's marks and its `error=`, `check=`, `page=`, `code=` lines; only the marks
    of a container step, whose output is the container's) go to the panel's log, and the panel's file writer's
    reason to the page. An installer's or a container's own output never does, as it may echo a value it was
    handed (OWASP Logging Cheat Sheet, "Data to exclude"; Error Handling Cheat Sheet: details server-side).
    """
    from panel.core import i18n
    own = _own_lines(step, out)
    _core._log.warning("website %s: install step %s failed: %s", site.id, step.get("name") or step.get("type"),
                       " | ".join(own)[-600:] or "no output of the panel's own")
    said = _mark(out)
    errors = [ln[len("error="):] for ln in own if ln.startswith("error=")] if "SITE_WRITE_FAILED" in own else []
    return i18n.Sentence(STEP_DETAIL, why=said, detail=errors[0]) if errors else said


def _own_lines(step, out):
    """The lines of a step's output that its own shell printed (_OWN_LINE_RE); only the marks of a container step."""
    marks_only = step.get("type") == "run-in-container"
    lines = (ln.strip() for ln in (out or "").splitlines())
    return [ln for ln in lines if _OWN_LINE_RE.match(ln) and (ln.startswith("SITE_") or not marks_only)]


def _in_container(step):
    """Whether a step runs a one-off container (a command, or verify-install's table count)."""
    return step["type"] == "run-in-container" or (step["type"] == "verify-install" and "tables" in step)


def _container_values(remote, site, recipe, values):
    """Add the account's ids and the site's network to `values` for a container step; False when unread."""
    ids, probe = _ids(remote, site)
    if ids is None:
        return False
    db_port = values.get("_db_port") or (3306 if recipe.get("database") else None)
    values.update(_uid=str(ids[0]), _gid=str(ids[1]),
                  _network=_ws().network(site, db_port, splice=probe.get("splice", False)))
    return True


def site_logs(remote, site):
    """The site's containers' last log lines (one SSH round trip): (ok, text)."""
    ok, out = _as_site(remote, site.account, _ws().logs_sh(site.account), timeout=60)
    return (True, out) if ok else (False, FAILED)


def app_undo_step(remote, site, step):
    """Undo one finished install step; (ok, text)."""
    body = _ws().undo_sh(site.account, site, step)
    if not body:
        return True, OK_STEP
    ok, _out = _as_site(remote, site.account, body, timeout=300)
    return (True, OK_STEP) if ok else (False, FAILED)


def _wp_cli(remote, site, step, values, db_port):
    """(ok, out) of a wp-cli step (services.website_app_admin) in the site's network, its values on stdin only."""
    from panel.services import websites_recipes as _wr
    values = dict(values, _db_port=db_port)
    if not _container_values(remote, site, {"database": True}, values):
        return False, ""
    body, stdin = _wr.step_sh(site.account, site, step, values)
    return _as_site(remote, site.account, body, timeout=600, stdin_text=stdin)


def wp_admins(remote, site, db_port=3306):
    """A WordPress site's administrators: (True, [logins]) or (False, sentence)."""
    return app_admins(remote, site, "wordpress", db_port)


def app_admins(remote, site, app, db_port=3306):
    """The administrators of `site`'s app (services.website_app_admin.APP_NAMES): (True, [names]) or (False, why)."""
    from panel.services import website_app_admin as _wa
    ok, out = _wp_cli(remote, site, _wa.app_list_step(app), {}, db_port)
    if "SITE_BUILD_FAILED" in (out or ""):
        return False, _mark(out)
    got = _wa.app_logins(app, out)
    return (True, got) if ok and got else (False, _wa.S_NOT_SET_UP if app == "wordpress" else _wa.S_APP_NOT_SET_UP)


def wp_admin_reset(remote, site, user, password, email="", db_port=3306):
    """Give WordPress administrator `user` `password` (and `email` when not ""): (ok, sentence)."""
    return app_admin_reset(remote, site, "wordpress", user, password, email, db_port)


def app_admin_reset(remote, site, app, user, password, email="", db_port=3306):
    """Give administrator `user` of `site`'s app `password` (and, WordPress only, `email`): (ok, sentence)."""
    from panel.services import website_app_admin as _wa
    _ok, out = _wp_cli(remote, site, _wa.app_reset_step(app), _wa.reset_values(user, password, email), db_port)
    if "SITE_BUILD_FAILED" in (out or ""):
        return False, _mark(out)
    return _wa.app_reset_answer(app, out)


def wp_home(remote, site, db_port=3306):
    """The address WordPress has now (its home option): (True, url) or (False, sentence)."""
    from panel.services import website_wp_move as _mv
    ok, out = _wp_cli(remote, site, _mv.home_step(), {}, db_port)
    if "SITE_BUILD_FAILED" in (out or ""):
        return False, _mark(out)
    url = _mv.home_of(out)
    return (True, url) if ok and url else (False, FAILED)


def wp_replace(remote, site, old, new, dry, db_port=3306):
    """Rewrite WordPress's address `old` to `new` in its database (a dry run when `dry`): (ok, sentence)."""
    from panel.services import website_wp_move as _mv
    ok, out = _wp_cli(remote, site, _mv.replace_step(dry), {"old_url": old, "new_url": new}, db_port)
    if "SITE_BUILD_FAILED" in (out or ""):
        return False, _mark(out)
    return (True, OK_STEP) if ok and _mv.done(out) else (False, FAILED)


def app_db_password(remote, site, files, before, old, new):
    """Put database password `new` where `old` is in the app's settings `files` (services.website_db_password).

    As the site's account, both passwords on stdin only. (ok, sentence); a file that does not hold `old` is
    NOT_IN_SETTINGS, and nothing was written then.
    """
    from panel.services import website_db_password as _wdp
    ok, out = _as_site(remote, site.account, _ws()._ENV + _wdp.rewrite_sh(files, before), timeout=120,
                       stdin_text=_wdp.rewrite_stdin(old, new))
    if ok and _wdp.MARK_DONE in (out or ""):
        return True, OK_STEP
    if _wdp.MARK_NOT_FOUND in (out or ""):
        return False, NOT_IN_SETTINGS
    return False, step_failure(site, {"name": "db-password", "type": "render-config"}, out)


def db_reaches(remote, site, values, prefix, db_port):
    """Whether the site's database answers `values`' password from the site's own network, its tables there.

    verify-install's table check (a one-off container of the site's image, every value from its read-only
    values folder) with the app's table prefix: (ok, sentence).
    """
    step = {"name": "db-check", "type": "verify-install", "tables": prefix}
    return app_install_step(remote, site, step, dict(values, _db_port=db_port))


def new_token():
    """A fresh proxy token or object-cache password: 48 URL-safe characters from the CSPRNG."""
    return _secrets.token_urlsafe(36)
