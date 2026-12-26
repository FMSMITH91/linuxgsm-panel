"""Authentication and permission management."""
import hmac
import re
import secrets
import threading
import time
from panel.core.clock import utcnow
from panel.core.http import _r23c_error_json
from panel.core.validation import canonical_ip, ip_network_or_none, unzoned_ip_address_or_none
from contextlib import suppress
from functools import wraps
from urllib.parse import quote

import base64
import bcrypt
from argon2 import PasswordHasher, Type as Argon2Type, extract_parameters
from argon2.exceptions import VerificationError
import hashlib
from flask import abort, current_app, flash, jsonify, redirect, request, url_for
from flask_login import LoginManager, current_user, user_loaded_from_cookie

from panel.db.models import AuditLog, GameServer, RemoteServer, User, Website, db
from panel.security import session_cookie as _session_cookie
from panel.security import account_guard as _account_guard

# The largest id SQLite can bind (a signed 64-bit INTEGER). A larger Python int is not "no such
# row" to the driver: binding it raises OverflowError, which every lookup below let straight through
# as a bare 500 — `/api/free-port?remote_id=99999999999999999999`, a bulk action's `ids`, a tag set's
# `tag_ids`. groups._MAX_ROW_ID bounds the group form's ids the same way; app.py's int URL converter
# bounds every `<int:…>` route with this.
R17C_MAX_ROW_ID = 2 ** 63 - 1


def _r17c_row_id(n):
    """`n` when it is an int a row id can be (1..R17C_MAX_ROW_ID), else None. A bool is not an id."""
    if isinstance(n, bool) or not isinstance(n, int):
        return None
    return n if 0 < n <= R17C_MAX_ROW_ID else None


def _r17c_get(model, ident):
    """db.session.get, with an int past SQLite's range read as no row rather than raising."""
    if isinstance(ident, int) and _r17c_row_id(ident) is None:
        return None
    return db.session.get(model, ident)


login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."


# ─── Permission constants ─────────────────────────────────────
VIEW_SERVERS = "view_servers"
VIEW_CONSOLE = "view_console"
# Not VIEW_CONSOLE: that one is a read-only view of a game's log. This is an interactive shell.
USE_TERMINAL = "use_terminal"
SEND_COMMAND = "send_command"
MODERATE_SERVER = "moderate_server"     # Umbrella: kick + ban + announce (grants all three below)
KICK_PLAYER = "kick_player"             # Kick players from the server
BAN_PLAYER = "ban_player"               # Ban players from the server
SAY_SERVER = "say_server"               # Announce a message in-game
RESTART_SERVER = "restart_server"
START_SERVER = "start_server"
STOP_SERVER = "stop_server"
UPDATE_SERVER = "update_server"
INSTALL_SERVER = "install_server"
UNINSTALL_SERVER = "uninstall_server"
MANAGE_SERVERS = "manage_servers"       # Add/remove game servers
# A server's files and its backups, each grantable on its own. Until these existed every one of
# them hung off MANAGE_SERVERS (files) or the superadmin flag (a game server's backups); data
# migration 3 (models._fpm_grant_file_permissions) gave every group holding MANAGE_SERVERS the two
# file permissions, so nobody gained or lost access on the upgrade.
VIEW_FILES = "view_files"               # Browse, read and download a server's files and configs
EDIT_FILES = "edit_files"               # Upload, save, rename, create and delete them
DOWNLOAD_BACKUP = "download_backup"     # Download a game server's backup archives
DELETE_BACKUP = "delete_backup"         # Delete them
RESTORE_BACKUP = "restore_backup"       # Restore the server from one (replaces its current files)
MANAGE_REMOTES = "manage_remotes"       # Add/edit/remove remote VPS nodes
# A server's MariaDB/MySQL databases: add, delete, restore, reset, and read their passwords. Granted
# to no group on upgrade (it reveals passwords); setting up a host's database server also needs
# MANAGE_REMOTES, and the admin login is superadmin-only.
MANAGE_DATABASES = "manage_databases"
# ...and the data inside them: change rows and run SQL statements in the Databases manager (always as
# the database's own account). Granted to no group by default; it is given with MANAGE_DATABASES,
# which browsing (and the manager itself) takes.
EDIT_DATABASE_DATA = "edit_database_data"
# A server's add-ons (panel/routes/addons.py): admin tools in rootless containers beside the game, run
# as its account. Installing one installs Podman on the host through the helper and reads the game's
# RCON password, so it is granted to no group by default; a superadmin holds every permission.
MANAGE_ADDONS = "manage_addons"
# ...and opening an installed add-on's own web page through the panel (routes/addon_web.py): IW4MAdmin's
# webfront, BlueMap's map. Granted to no group by default; Manage add-ons opens them too.
VIEW_ADDON_PAGES = "view_addon_pages"
# Websites (panel/services/websites_access.py). Every one is checked PER SITE: the user must hold it
# through a group that has the site (group_websites), so a permission alone reaches no site. None is
# granted to any group by default.
VIEW_WEBSITES = "view_websites"                 # see a site: status, domains, certificate state, logs
EDIT_WEBSITE_FILES = "edit_website_files"       # its files, SFTP folder and backups: runs code as the site
MANAGE_WEBSITE = "manage_website"               # run one site: start/stop, its domains, database, backups
CREATE_WEBSITES = "create_websites"             # add sites, up to a customer group's max_sites
MANAGE_WEBSITES = "manage_websites"             # administer sites: add/remove, kind, limits, enable, customers
MANAGE_USERS = "manage_users"           # Add/edit/remove users
MANAGE_GROUPS = "manage_groups"         # Add/edit/remove groups and permissions
VIEW_LOGS = "view_logs"
# NOT grantable: superadmin is User.is_superadmin, the flag. Kept only so an old stored group
# permission can be recognised and stripped; see strip_legacy_superadmin_grants().
SUPER_ADMIN = "super_admin"

ALL_PERMISSIONS = {
    VIEW_SERVERS: "View server status list",
    VIEW_CONSOLE: "View live console output",
    SEND_COMMAND: "Send commands to game server console",
    MODERATE_SERVER: "Moderate players — all of kick, ban & announce",
    KICK_PLAYER: "Kick players from a server",
    BAN_PLAYER: "Ban players from a server",
    SAY_SERVER: "Announce a message in-game",
    RESTART_SERVER: "Restart game servers",
    START_SERVER: "Start game servers",
    STOP_SERVER: "Stop game servers",
    UPDATE_SERVER: "Update game servers",
    INSTALL_SERVER: "Install new game servers",
    UNINSTALL_SERVER: "Uninstall game servers",
    MANAGE_SERVERS: "Add/remove game server instances",
    VIEW_FILES: ("View game server files — browse folders, and read and download files and configs, "
                 "including the passwords they hold"),
    EDIT_FILES: ("Change game server files — upload, edit, rename, create and delete files and "
                 "folders, and save config forms (give View game server files with it). With Restore a "
                 "game server from a backup, also upload a backup to restore"),
    DOWNLOAD_BACKUP: "Download a game server's backup archives",
    DELETE_BACKUP: ("Delete a game server's backup archives — a deleted backup is gone for good "
                    "and cannot be restored"),
    RESTORE_BACKUP: ("Restore a game server from a backup — replaces its current files; the most "
                     "destructive backup action. Uploading a backup to restore also needs Change game "
                     "server files: an uploaded archive can hold any file, including the scripts the "
                     "server runs"),
    MANAGE_REMOTES: "Add/edit/delete remote VPS nodes",
    MANAGE_DATABASES: ("Manage a server's databases: add, delete, restore and reset them, and see "
                       "their passwords"),
    EDIT_DATABASE_DATA: ("Change the data in a server's databases: edit rows and run SQL statements (give "
                         "Manage a server's databases with it)"),
    MANAGE_ADDONS: ("Manage a server's add-ons: install, start, stop and remove admin tools that run in "
                    "containers beside the game as its account, and read their logs"),
    VIEW_ADDON_PAGES: ("Open a server's add-on web pages (IW4MAdmin, BlueMap) through the panel, without "
                       "managing the add-ons"),
    VIEW_WEBSITES: ("See the websites in the group: their status, domains, certificate state and logs, "
                    "never their passwords or tokens"),
    EDIT_WEBSITE_FILES: ("Change a website's files — the file manager, archive upload, the site's SFTP folder, and "
                         "downloading and restoring its backups. A PHP or WordPress file runs as that site, so this "
                         "amounts to running code in the site's container"),
    MANAGE_WEBSITE: ("Run the websites in the group: start, stop and restart them, add, remove and check their "
                     "domains, take backups, and see and reset their database password"),
    CREATE_WEBSITES: ("Add new websites, up to the customer group's site limit; each new site joins the group"),
    MANAGE_WEBSITES: ("Administer websites: add and remove them, choose their kind and limits, put them online "
                      "(opens ports 80 and 443), update their software and add customers"),
    MANAGE_USERS: "Manage user accounts",
    MANAGE_GROUPS: "Manage groups and permissions",
    VIEW_LOGS: "View audit logs",
    # Last, and deliberately not folded into MANAGE_REMOTES: a shell is not "managing a host",
    # it is every capability the session's account has, at once. On a remote that account is
    # usually root, so this grant is the most powerful one in the table and should be given on
    # purpose rather than inherited from the permission that adds a VPS.
    USE_TERMINAL: ("Open a shell on a host — runs as the account the panel uses, which on most "
                   "installs can become root"),
}

ACTION_PERMISSION_MAP = {
    "restart": RESTART_SERVER,
    "start": START_SERVER,
    "stop": STOP_SERVER,
    "update": UPDATE_SERVER,
    # RESTART_SERVER, not VIEW_CONSOLE. LinuxGSM's `monitor` is not a status read: when a server
    # that should be running is not, it starts it again, and when the server's query check fails it
    # RESTARTS it (kicking everyone on it) — it is the command the auto-start/crash-recovery cron
    # runs. Mapped to the read-only console permission, a view-only moderator could restart a
    # server from the maintenance menu that the permission table says they may only watch. It
    # stays in READONLY_ACTIONS below only for how its output is shown; this map is asked first.
    "monitor": RESTART_SERVER,
    "install": INSTALL_SERVER,
    "uninstall": UNINSTALL_SERVER,
}


# ─── Helpers ──────────────────────────────────────────────────

# ─── Password hashing ─────────────────────────────────────────
# New hashes are Argon2id, the first choice of the OWASP Password Storage Cheat Sheet, at its
# minimum configuration: 19 MiB of memory (19456 KiB), 2 iterations, 1 lane. They are stored as the
# PHC string argon2-cffi writes (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`), which carries its
# own algorithm and parameters, so a later increase can still verify every hash written before it.
# The parameters are pinned here rather than taken from the library's defaults: a defaults change
# in an argon2-cffi upgrade must not silently change what the panel stores, or what it costs.
# One hash takes about 13 ms and 19 MiB on a desktop CPU; it runs off the eventlet hub.
#
# Two older formats still VERIFY, so nobody is locked out by the upgrade, and are replaced with an
# Argon2id hash the next time their owner signs in (needs_rehash, the login route):
#   * `sha256$<bcrypt>` — bcrypt (cost 12) over base64(SHA-256(password)). The SHA-256 step made
#     bcrypt's 72-byte input limit irrelevant; Argon2 has no such limit, so new hashes have no
#     pre-hash at all (OWASP warns against pre-hashing for bcrypt; Argon2 does not need it).
#   * a bare `$2b$...` — bcrypt over the raw password, from before that.
# At upgrade, data migration 4 (models._layer_legacy_password_hashes) wraps each of those in
# Argon2id: `layered$<sha256|raw>$<bcrypt salt>$<Argon2id of the bcrypt hash>` (OWASP Password
# Storage Cheat Sheet, "Upgrading Legacy Hashes", layering). A stolen database then holds no bare
# bcrypt hash; the owner's next sign-in still replaces it with a direct Argon2id hash.
ARGON2_TIME_COST = 2
ARGON2_MEMORY_KIB = 19456
ARGON2_PARALLELISM = 1
_ARGON2 = PasswordHasher(time_cost=ARGON2_TIME_COST, memory_cost=ARGON2_MEMORY_KIB,
                         parallelism=ARGON2_PARALLELISM, hash_len=32, salt_len=16,
                         encoding="utf-8", type=Argon2Type.ID)
_ARGON2_PREFIX = "$argon2id$"
# A stored hash names its own cost, and verifying it spends that cost. Every hash here was written
# by this panel, but a restored database is only as trustworthy as the backup it came from, so a
# hash that asks for more than four times the current parameters is refused rather than allowed to
# claim gigabytes of memory on a login.
_ARGON2_MAX_FACTOR = 4

# The longest password the panel will hash or compare, in UTF-8 bytes. Argon2 reads its whole
# input, so its time grows with the length (about 60 ms for a 50 MB password, the size of the
# largest request body the panel takes). A form field is already capped below this (Werkzeug's
# 500 kB form memory limit), so no password anyone could set is affected: this bounds the JSON
# paths, where a body near MAX_CONTENT_LENGTH would otherwise be hashed whole.
MAX_PASSWORD_BYTES = 1024 * 1024
_SHA256_PREFIX = "sha256$"
_LAYERED_PREFIX = "layered$"
_BCRYPT_SALT_LEN = 29          # `$2b$12$` and the 22-character salt: what bcrypt.hashpw takes as the salt


def _prehash(password):
    """SHA-256 of the password, base64'd — the input the `sha256$<bcrypt>` format hashed.

    Used only to VERIFY a stored `sha256$` hash; new hashes are Argon2id with no pre-hash. CodeQL
    flags this as py/weak-sensitive-data-hashing and it is a false positive: SHA-256 is not the
    password hash here, it is the LENGTH NORMALISER that format used so bcrypt always saw 44 bytes.
    Its output has one consumer, bcrypt.checkpw in _check_bcrypt — it is never stored, compared
    or returned. The credential at rest was bcrypt(sha256(pw)), salted, at cost 12, and is
    replaced with an Argon2id hash on its owner's next sign-in. base64, not the raw digest: a raw
    digest can contain a NUL, and bcrypt stops at one.

    The alert reopens whenever this function moves or its callers' flow changes (a changed flow is
    a new alert). Before dismissing it again, re-read this note and _check_bcrypt to confirm the
    digest still reaches only bcrypt.checkpw.
    """
    return base64.b64encode(hashlib.sha256((password or "").encode("utf-8")).digest())


def run_off_hub(fn, *args):
    """Run a CPU-bound call that never yields — a password hash — on a real OS thread under eventlet.

    The panel is one eventlet hub. A password hash is a native call that holds it for the whole
    computation, and every /login POST ran one, unauthenticated, including the dummy compare for
    an unknown username: a few hundred source addresses each spending their allowed failures kept
    the hub busy hashing, and every page, console stream and poller with it stalled. tpool hands
    the call to a worker thread and parks only the calling greenlet. Off eventlet (the test
    suites) it is a direct call; inside a tpool worker tpool runs it inline itself. manage.py IS
    patched (it imports app), so there this hop yields to the hub: which is why that CLI starts no
    background workers (app.NO_WORKERS_ENV).
    """
    try:
        import eventlet.patcher
        if eventlet.patcher.is_monkey_patched("thread"):
            from eventlet import tpool
            return tpool.execute(fn, *args)
    except ImportError:
        # No eventlet (tests, tools): there is no hub to keep free, so call it directly below.
        pass
    return fn(*args)


def _argon2_hash(secret):
    """Argon2id PHC string of `secret` at the pinned parameters."""
    return _ARGON2.hash(secret)


def _argon2_cost_ok(stored):
    """Whether a stored Argon2id hash is well formed and asks for no more than the allowed cost."""
    try:
        params = extract_parameters(stored)
    except ValueError:
        return False
    return (params.type is Argon2Type.ID
            and params.memory_cost <= ARGON2_MEMORY_KIB * _ARGON2_MAX_FACTOR
            and params.time_cost <= ARGON2_TIME_COST * _ARGON2_MAX_FACTOR
            and params.parallelism <= ARGON2_PARALLELISM * _ARGON2_MAX_FACTOR)


def _argon2_verify(stored, secret):
    """True if `secret` matches the Argon2id hash `stored`; False for a mismatch or a bad hash.

    The comparison inside libargon2 is constant-time. A hash whose cost is above the bound is
    refused before any memory is allocated for it.
    """
    if not _argon2_cost_ok(stored):
        return False
    try:
        return _ARGON2.verify(stored, secret)
    except (VerificationError, ValueError):
        return False


def _password_bytes(password):
    """The password as UTF-8, or None when it is not a string or is over MAX_PASSWORD_BYTES."""
    if not isinstance(password, str):
        return None
    raw = password.encode("utf-8")
    return raw if len(raw) <= MAX_PASSWORD_BYTES else None


def hash_password(password):
    """Hash a password as Argon2id (a PHC string; see the section note above).

    Raises ValueError for a password over MAX_PASSWORD_BYTES, which no form can submit.
    """
    raw = _password_bytes(password)
    if raw is None:
        raise ValueError("password is not a string or is over %d bytes" % MAX_PASSWORD_BYTES)
    return run_off_hub(_argon2_hash, raw)


def _check_bcrypt(password, stored):
    """Verify against one of the two bcrypt formats this panel wrote before Argon2id."""
    if stored.startswith(_SHA256_PREFIX):
        return run_off_hub(bcrypt.checkpw, _prehash(password),
                           stored[len(_SHA256_PREFIX):].encode())
    # Bcrypt over the raw password.
    raw = password.encode("utf-8")
    # Over 72 bytes against such a hash: whatever wrote it truncated to 72 (that is what bcrypt 4.x
    # did; 5.0 raises instead), so compare the same 72 bytes rather than refusing. This is the line
    # that lets an account stranded by the 4.x -> 5.0 upgrade sign in again — and it accepts
    # nothing a 4.x panel would not have accepted from the same person.
    return run_off_hub(bcrypt.checkpw, raw[:72], stored.encode())


def check_password(password, password_hash):
    """Verify a password against any of the stored formats.

    Returns False (never raises) if the stored hash is missing or malformed, or the password is not
    a string or is over MAX_PASSWORD_BYTES, so a bad DB row or request can't 500 the login.
    """
    stored = (password_hash or "").strip() if isinstance(password_hash, str) else ""
    raw = _password_bytes(password)
    if not stored or raw is None:
        return False
    try:
        if stored.startswith(_ARGON2_PREFIX):
            return run_off_hub(_argon2_verify, stored, raw)
        if stored.startswith(_LAYERED_PREFIX):
            return _check_layered(password, stored)
        return _check_bcrypt(password, stored)
    except (ValueError, TypeError):
        return False


def _bcrypt_input(kind, password):
    """What the legacy format `kind` ("sha256" or "raw") gave bcrypt for `password`."""
    return _prehash(password) if kind == "sha256" else password.encode("utf-8")[:72]


def layer_legacy_hash(stored):
    """`stored` (a bcrypt-era hash) wrapped in Argon2id, as the layered format; None for any other.

    The Argon2id input is the whole bcrypt hash string, so checking it needs the password: bcrypt
    is recomputed with the stored salt, then Argon2id verifies the result (_check_layered).
    """
    stored = stored.strip() if isinstance(stored, str) else ""
    kind, inner = ("sha256", stored[len(_SHA256_PREFIX):]) if stored.startswith(_SHA256_PREFIX) else ("raw", stored)
    if not (inner.startswith(("$2a$", "$2b$", "$2y$")) and len(inner) == 60):
        return None
    return "%s%s$%s$%s" % (_LAYERED_PREFIX, kind, inner[:_BCRYPT_SALT_LEN],
                           run_off_hub(_argon2_hash, inner.encode("ascii")))


def _check_layered(password, stored):
    """Verify a layered hash: bcrypt with its stored salt, then Argon2id over that bcrypt hash."""
    kind, _sep, rest = stored[len(_LAYERED_PREFIX):].partition("$")
    salt, phc = rest[:_BCRYPT_SALT_LEN], rest[_BCRYPT_SALT_LEN + 1:]
    if kind not in ("sha256", "raw") or rest[_BCRYPT_SALT_LEN:_BCRYPT_SALT_LEN + 1] != "$":
        return False
    inner = run_off_hub(bcrypt.hashpw, _bcrypt_input(kind, password), salt.encode("ascii"))
    return run_off_hub(_argon2_verify, phc, inner)


def needs_rehash(password_hash):
    """True if the stored hash should be replaced with an Argon2id hash at the current parameters.

    That is any bcrypt-era hash, and an Argon2id hash written with other parameters. A caller can
    then quietly upgrade it after a successful sign-in. The password is unchanged, so this is a
    re-encoding, not a reset.
    """
    stored = password_hash or ""
    if not stored.startswith(_ARGON2_PREFIX):
        return True
    try:
        return _ARGON2.check_needs_rehash(stored)
    except ValueError:
        return True


def hash_backup_code(code):
    """Argon2id hash of a normalised 2FA backup code, made off the hub like a password's."""
    return run_off_hub(_argon2_hash, code.encode("utf-8"))


def backup_code_matches(code, stored):
    """Whether a normalised backup code matches one stored hash: Argon2id, or bcrypt from before.

    Never raises. A bcrypt code is not rehashed: each is spent the first time it matches.
    """
    if not isinstance(stored, str) or not stored:
        return False
    raw = code.encode("utf-8")
    try:
        if stored.startswith(_ARGON2_PREFIX):
            return run_off_hub(_argon2_verify, stored, raw)
        return run_off_hub(bcrypt.checkpw, raw, stored.encode())
    except (ValueError, TypeError):
        return False


# An Argon2id hash of a random throwaway value. Comparing against it when a login's username doesn't
# exist (or is inactive) makes that path spend the same time as a real password check — hashing is
# deliberately slow, so skipping it would otherwise leak, by timing, whether an account exists
# (username enumeration).
#
# Computed LAZILY so it doesn't add a hash to every panel start/restart. init_auth() pre-warms it in
# the background, so it's ready before the first login without either delaying startup or making
# that first login abnormally slow.
_DUMMY_HASH = None
# ...and a bcrypt-era one (cost 12, the cost those formats were written at), for the same reason
# while any account still holds a bcrypt-era or layered hash: see login_password_check.
_DUMMY_BCRYPT = None
# Whether any account holds a hash that is not Argon2id: asked of the database at most once a
# minute. A stale "yes" costs a few logins one bcrypt each; a hash that comes back by a restore
# is seen within the minute, or at once when a login meets one.
_LEGACY_SEEN = {"at": None, "any": True}
_LEGACY_TTL = 60.0


def _dummy_hash():
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        # hash_password, not a bare argon2 call: the timing this exists to equalise must be the
        # timing of the REAL path.
        _DUMMY_HASH = hash_password(secrets.token_hex(16))
    return _DUMMY_HASH


def _dummy_bcrypt():
    global _DUMMY_BCRYPT
    if _DUMMY_BCRYPT is None:
        _DUMMY_BCRYPT = _SHA256_PREFIX + run_off_hub(
            bcrypt.hashpw, _prehash(secrets.token_hex(16)), bcrypt.gensalt(12)).decode("ascii")
    return _DUMMY_BCRYPT


def _legacy_hashes_present():
    """Whether any account's stored hash is not Argon2id (bcrypt-era or layered); True when unknown."""
    now = time.monotonic()
    if _LEGACY_SEEN["at"] is not None and now - _LEGACY_SEEN["at"] < _LEGACY_TTL:
        return _LEGACY_SEEN["any"]
    try:
        found = db.session.query(User.id).filter(
            ~User.password_hash.startswith(_ARGON2_PREFIX, autoescape=True)).first() is not None
    except Exception:  # noqa: BLE001 - no database to ask: spend the larger cost, never the smaller
        return True
    _LEGACY_SEEN.update(at=now, any=found)
    return found


def login_password_check(password, password_hash):
    """Whether `password` matches `password_hash`, spending the same work whatever the hash is.

    For the sign-in paths (the login form, the SFTP service). `password_hash` is None for a name
    with no active account. Every call runs one Argon2id verify, plus one bcrypt verify while any
    account still holds a bcrypt-era or layered hash (_legacy_hashes_present): an unknown name, an
    Argon2id account and a legacy one then take the same time, where the decoy alone (Argon2id,
    about 13 ms) answered an unknown name some 20 times faster than a bcrypt account (OWASP
    Authentication Cheat Sheet, "Authentication and Error Messages": the same processing whether
    or not the user exists).
    """
    stored = password_hash.strip() if isinstance(password_hash, str) else ""
    if not stored:
        check_password(password, _dummy_hash())
        ok, legacy = False, False
    else:
        ok, legacy = check_password(password, stored), not stored.startswith(_ARGON2_PREFIX)
    if legacy:
        _LEGACY_SEEN["any"] = True
        if not stored.startswith(_LAYERED_PREFIX):
            check_password(password, _dummy_hash())     # a bare bcrypt hash: its Argon2id half
    elif _legacy_hashes_present():
        check_password(password, _dummy_bcrypt())
    return ok


def dummy_password_check(password):
    """Run a throwaway compare to equalize login timing for a nonexistent or inactive user.

    Always returns False. The same work as login_password_check for that name.
    """
    login_password_check(password, None)
    return False


# Unambiguous alphabet (no 0/O/1/l/I) so hand-typed backup codes don't get confused.
_BACKUP_CODE_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"


def generate_backup_codes(n=8, length=10):
    """Generate `n` human-friendly one-time 2FA backup codes, formatted xxxxx-xxxxx.

    Returned in plaintext ONCE — only their Argon2id hashes are stored (User.set_backup_codes).
    """
    codes = []
    for _ in range(n):
        raw = "".join(secrets.choice(_BACKUP_CODE_ALPHABET) for _ in range(length))
        codes.append(raw[:length // 2] + "-" + raw[length // 2:])
    return codes


def backup_code_shaped(code, length=10):
    """Whether `code` could be one of generate_backup_codes()' codes.

    That is, `length` characters from the backup alphabet once the display dash and spaces are
    dropped (the same normalisation User.use_backup_code compares with).

    The login's 2FA step fell back to the backup codes after EVERY wrong entry, and trying them is
    one password hash per stored code — wasted work for a mistyped six-digit TOTP, which
    can never match anyway: 0 and 1 are not in the alphabet and it is the wrong length.
    """
    norm = (code or "").strip().lower().replace("-", "").replace(" ", "")
    return len(norm) == length and all(c in _BACKUP_CODE_ALPHABET for c in norm)


# ─── Two-factor auth (TOTP) ───────────────────────────────────
def generate_totp_secret():
    """A fresh base32 TOTP secret (what a new authenticator enrolment gets)."""
    import pyotp
    return pyotp.random_base32()


def totp_provisioning_uri(secret, username, issuer="LinuxGSM Panel"):
    """otpauth:// URI to encode in the enrolment QR code."""
    import pyotp
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def verify_totp(secret, code):
    """True if `code` is valid for `secret` now (verify_totp_step's window)."""
    return verify_totp_step(secret, code) is not None


def verify_totp_step(secret, code):
    """The TOTP timestep `code` matches for `secret`, or None if it matches none of them.

    The steps tried are this one and the one before it, for the time a code takes to be typed and sent (OWASP
    Multifactor Authentication Cheat Sheet, "TOTP Seeds and Validation Window": the current step and at most
    one previous). Not the next one: a phone whose clock runs ahead is told to check it, rather than every
    account accepting a third code.

    verify_totp() answers only yes/no, which is not enough to stop a replay: the same code stays
    valid for ~60 seconds, so a code observed once (a phishing proxy, a shoulder-surf, a leaked
    log) works again for the rest of its window. Returning WHICH step matched gives the caller
    something to record, so it can refuse a step it has already accepted.

    compare_digest rather than ==: the comparison is against a freshly derived code, so a timing
    difference here leaks digits of a code that is still live.
    """
    import pyotp
    entered = str(code or "").strip().replace(" ", "")
    if not secret or not entered:
        return None
    try:
        totp = pyotp.TOTP(secret)
        now = int(time.time())
        for delta in (0, -1):
            t = now + delta * totp.interval
            if hmac.compare_digest(str(totp.at(t)), entered):
                return t // totp.interval
    except Exception:
        return None
    return None


def get_user_permissions(user):
    """Get all permissions for a user (union of all their groups + superadmin)."""
    if user.is_superadmin:
        return set(ALL_PERMISSIONS.keys())

    perms = set()
    for group in user.groups or []:
        perms.update(group.get_permissions())
    return perms


def _groups_with_grants(user, commands=False):
    """The user's groups, with their host and game-server grants ALREADY LOADED.

    Group.servers and Group.game_servers are lazy relationships, so walking `user.groups` and
    touching them fires one query PER GROUP — two, here, one for each collection. That is an N+1
    on a dimension nothing was watching: tools/perf_bench.py sweeps SERVERS and holds groups at
    five, so the cost stayed invisible while /api/dashboard/metrics — which the dashboard POLLS —
    went from 9 queries for a user in 2 groups to 125 for a user in 60.

    Same fix, and the same reasoning, as the joinedload/selectinload already on get_user_servers'
    own query below: eager-load the collections so the count is flat. This changes only HOW the
    rows are fetched, never WHICH — the caller's logic is untouched, which matters because these
    two functions decide access.
    """
    from flask import has_app_context
    if not has_app_context():
        # No app context means no session to query with — a unit test holding a plain User, or a
        # worker outside one. `user.groups` is whatever the object already carries, which is
        # exactly what this function read before it started issuing a query, so the callers see
        # what they always saw. Missing this cost a CI cycle: the unit suite crashed on import at
        # the first can_access_remote() against an in-memory User.
        return list(user.groups or [])
    from panel.db.models import Group, user_groups
    from sqlalchemy.orm import selectinload
    # Memoised for the life of the app context. Both properties are needed and they pull opposite
    # ways: eager-loading kills the per-GROUP N+1, but re-running the query on every call
    # reintroduces the cost per CALL — and these helpers are called in loops (allowed_custom_commands
    # per command, the bulk action and the global-ban port per server). `user.groups` used to get
    # this for free, because a lazy relationship caches on the instance once loaded; that is the
    # property being preserved here, not a new trick.
    #
    # No staleness beyond what the session already has: a re-query inside the same session returns
    # the same identity-mapped rows. Scoped to the app context, so a background sweep that opens
    # its own gets its own, and nothing survives the request.
    _cache_key = ("_gwg", getattr(user, "id", None), bool(commands))
    _cache = None
    try:
        from flask import g as _flask_g
        _cache = _flask_g.__dict__.setdefault("_groups_with_grants_cache", {})
        if _cache_key in _cache:
            return _cache[_cache_key]
    except (RuntimeError, AttributeError):
        _cache = None          # outside an app context (a CLI or a worker) — just query
    opts = [selectinload(Group.servers), selectinload(Group.game_servers)]
    if commands:
        # Only the custom-command callers ask for this. Left out by default because the dashboard
        # poll goes through here and does not read it — one wasted query per request, every few
        # seconds, for a collection nobody looks at.
        opts.append(selectinload(Group.custom_commands))
    rows = (Group.query.join(user_groups, user_groups.c.group_id == Group.id)
            .filter(user_groups.c.user_id == user.id)
            .options(*opts).all())
    if _cache is not None:
        _cache[_cache_key] = rows
    return rows


def get_user_servers(user):
    """Get game servers a user has access to (superadmin = all)."""
    from sqlalchemy.orm import joinedload, selectinload
    # Eager-load each server's remote in the SAME query. Callers (dashboard, /api/servers) all
    # read gs.remote per server; without this, accessing it lazily fires one query per remote
    # (e.g. 50 extra queries at 50 hosts on every status poll).
    # Tags likewise: they render per row, so lazily they cost one query per server. selectinload
    # (not joinedload) because it is a many-to-many — one extra query total, no row multiplication.
    q = GameServer.query.options(joinedload(GameServer.remote),
                                 selectinload(GameServer.tags))
    if user.is_superadmin:
        return q.all()

    from sqlalchemy import or_
    remote_ids = set()   # whole-host grants (group.servers)
    game_ids = set()     # individual game-server grants (group.game_servers)
    for group in _groups_with_grants(user):
        for s in group.servers or []:
            remote_ids.add(s.id)
        for g in group.game_servers or []:
            game_ids.add(g.id)

    if not remote_ids and not game_ids:
        return []
    # A game server is visible if its host is granted OR the server itself is granted.
    return q.filter(or_(GameServer.remote_id.in_(list(remote_ids)),
                        GameServer.id.in_(list(game_ids)))).all()


def has_permission(user, perm):
    """Check if user has a specific permission."""
    if user.is_superadmin:
        return True
    return perm in get_user_permissions(user)


def can_access_server(user, game_server_id):
    """Check if user can access a specific game server.

    Access is granted either at the HOST level (the server's remote is in one of the user's groups)
    or at the individual GAME-SERVER level (the server itself is assigned to one of the user's
    groups). Superadmin = all.
    """
    if user.is_superadmin:
        return True
    # _r17c_get: an int past SQLite's range is no server — binding it raised OverflowError.
    gs = _r17c_get(GameServer, game_server_id)
    if not gs:
        return False
    for group in _groups_with_grants(user):
        for rs in group.servers or []:          # whole-host grant
            if rs.id == gs.remote_id:
                return True
        for g in group.game_servers or []:      # individual game-server grant
            if g.id == gs.id:
                return True
    return False


_MODERATION_PERM = {"kick": KICK_PLAYER, "ban": BAN_PLAYER, "say": SAY_SERVER}


def can_moderate_action(user, action):
    """Whether `user` may perform a moderation `action` ('kick' | 'ban' | 'say').

    Full console access (SEND_COMMAND) or the umbrella MODERATE_SERVER grant every action; otherwise
    the matching granular permission (kick_player / ban_player / say_server) is required. This does
    NOT check server access — pair it with can_access_server / @server_access_required.
    """
    if user.is_superadmin:
        return True
    perms = get_user_permissions(user)
    if SEND_COMMAND in perms or MODERATE_SERVER in perms:
        return True
    needed = _MODERATION_PERM.get(action)
    return bool(needed) and needed in perms


def _custom_command_scope_matches(cmd, game_server):
    """True if custom command `cmd` applies to `game_server`.

    A command's scope is all games, a game engine, or one specific game_type.
    """
    scope = cmd.scope_type or "all"
    if scope == "all":
        return True
    if scope == "game":
        return game_server.game_type == cmd.scope_value
    if scope == "engine":
        from panel.ops.ssh_manager import game_engine   # lazy: avoid import cycle at module load
        return game_engine(game_server.game_type) == cmd.scope_value
    return False


def custom_command_ids(user):
    """Ids of the custom commands `user` holds through their groups.

    A custom command is authorised by group membership ALONE (can_run_custom_command checks no
    permission), so for delegation it is a grant in its own right, next to permissions, hosts and
    game servers. grantable_groups and can_administer_user compared those three and not this, so a
    delegated admin could join a group made for a superadmin-authored command — `exec {}`,
    `sv_password {}` — or take over a member of one, and run it. The superadmin question is the
    caller's: a superadmin can run every command and is short-circuited before this is asked.
    """
    return {c.id for g in _groups_with_grants(user, commands=True)
            for c in (g.custom_commands or [])}


def can_run_custom_command(user, cmd, game_server):
    """Whether `user` may run custom command `cmd` on `game_server`.

    The command must be enabled, in scope for that game, on a server the user can access, and — for
    non-superadmins — assigned to one of the user's groups. The command TEMPLATE is
    superadmin-authored; only the argument is user-supplied and is validated separately before
    substitution.
    """
    if not cmd or not cmd.enabled:
        return False
    if not _custom_command_scope_matches(cmd, game_server):
        return False
    if not can_access_server(user, game_server.id):
        return False
    if user.is_superadmin:
        return True
    for group in _groups_with_grants(user, commands=True):
        for c in (group.custom_commands or []):
            if c.id == cmd.id:
                return True
    return False


def allowed_custom_commands(user, game_server):
    """The list of CustomCommand rows `user` may run on `game_server`.

    A superadmin sees every enabled, in-scope command; others see only those assigned to their
    groups.
    """
    from panel.db.models import CustomCommand
    out = []
    seen = set()
    if user.is_superadmin:
        candidates = CustomCommand.query.filter_by(enabled=True).all()
    else:
        candidates = []
        for group in _groups_with_grants(user, commands=True):
            candidates.extend(group.custom_commands or [])
    for cmd in candidates:
        if cmd.id in seen:
            continue
        if can_run_custom_command(user, cmd, game_server):
            seen.add(cmd.id)
            out.append(cmd)
    return out


def can_access_remote(user, remote_id):
    """Check if user can manage a specific remote host.

    Access is granted per host through group membership — the SAME model as game-server access — so
    having the MANAGE_REMOTES permission alone is not enough; the remote must be in one of the
    user's groups. Superadmin = all.
    """
    if user.is_superadmin:
        return True
    try:
        rid = int(remote_id)
    except (TypeError, ValueError, OverflowError):
        return False
    for group in _groups_with_grants(user):
        for rs in group.servers or []:
            if rs.id == rid:
                return True
    return False


def accessible_remote_ids(user):
    """Set of remote-host ids the user may manage (all of them for a superadmin)."""
    if user.is_superadmin:
        return {r.id for r in RemoteServer.query.all()}
    ids = set()
    for group in _groups_with_grants(user):
        for rs in group.servers or []:
            ids.add(rs.id)
    return ids


# ─── Decorators ───────────────────────────────────────────────

def _denial_wants_json():
    """True when the caller can only make sense of a JSON denial.

    These decorators used to flash + 302 unconditionally. For an in-page fetch that is worse than
    useless: it follows the redirect, gets 200 text/html, JSON-parsing fails, and the caller's
    fallback turns a REFUSED action into a success toast. Several routes worked around it with an
    inline check returning jsonify(...), 403 — this makes the decorators do the same thing, so the
    workaround stops being necessary.
    """
    if (request.path or "").startswith("/api/"):
        return True
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True            # base.html's fetch wrapper sets this on every in-page fetch
    if request.headers.get("Authorization", "").startswith("Bearer "):
        return True            # an API client with a stale token; a login page means nothing to it
    return "application/json" in (request.headers.get("Accept") or "")


def _deny(message, code):
    """A denial in the shape the caller can read.

    JSON for fetch/API, flash + redirect for a real browser navigation. A 401 also carries
    X-Auth-Required, the flag the page's fetch wrapper watches for — "not signed in" is the one
    denial the whole tab has to react to, not just the one widget that asked.
    """
    if _denial_wants_json():
        # _r23c_error_json: `error` as well as `message`, which a page's READ checks.
        resp = _r23c_error_json(message)
        resp.status_code = code
        if code == 401:
            resp.headers["X-Auth-Required"] = "1"
        return resp
    flash(message, "danger")
    return redirect(url_for("login") if code == 401 else url_for("index"))


def permission_required(*perms):
    """Decorator: require one of the listed permissions to access a route."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return _deny("Please sign in to continue.", 401)
            if current_user.is_superadmin:
                return f(*args, **kwargs)
            user_perms = get_user_permissions(current_user)
            if not any(p in user_perms for p in perms):
                return _deny("You do not have permission to do that.", 403)
            return f(*args, **kwargs)
        # Recorded so rbac_test can tell a SUPER_ADMIN-only route (which needs no per-server check,
        # because a superadmin can reach every server) from one that merely holds a permission.
        decorated_function._required_perms = tuple(perms)
        return decorated_function
    return decorator


def superadmin_required(f):
    """Decorator: require the is_superadmin FLAG.

    Replaces @permission_required(SUPER_ADMIN). That form also passed for anyone whose GROUP granted
    a "super_admin" permission, while every other superadmin gate — the nav, /users, the settings
    pages — tests the flag. The result was an account with real power (settings, notification
    credentials, host reboot) and no way to see or reach most of it.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            return _deny("Please sign in to continue.", 401)
        if not current_user.is_superadmin:
            return _deny("That area is for administrators only.", 403)
        return f(*args, **kwargs)
    decorated_function._required_perms = (SUPER_ADMIN,)   # rbac_test reads this
    return decorated_function


def server_access_required(f):
    """Decorator: require access to the specific server referenced in the route.

    A permission alone is NOT a grant for every server — get_game() is a bare get_or_404 — so any
    route taking <int:server_id> needs this as well as its permission decorator. rbac_test asserts
    that structurally via the marker below, which is why the marker exists rather than each route
    being probed one at a time (probing a destructive route on a real install would fire it).
    """
    # The check reads kwargs["server_id"]. On a route whose parameter is spelled anything else
    # that is None, and `if server_id is not None` then skips the check entirely — a decorator
    # that looks applied, passes rbac_test's structural marker, and grants everyone access to
    # everything. All 44 current routes name it correctly; this makes the 45th impossible rather
    # than silent, and it fires at import, not on the request that needed protecting.
    _params = f.__code__.co_varnames[:f.__code__.co_argcount]
    if "server_id" not in _params:
        raise TypeError(
            "server_access_required on %s, which takes %s — the check reads a `server_id` "
            "parameter and would silently pass for every request. Rename the route parameter to "
            "server_id, or check access inside the view." % (f.__name__, list(_params)))

    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            return _deny("Please sign in to continue.", 401)
        server_id = kwargs.get("server_id")
        if server_id is not None and not can_access_server(current_user, server_id):
            return _deny("You do not have access to that server.", 403)
        return f(*args, **kwargs)
    decorated_function._checks_server_access = True
    return decorated_function


# ─── Initialization ────────────────────────────────────────────

def _load_legacy_user(s):
    """The user a legacy cookie id (a plain "<user_id>", no epoch) names, or None to refuse it.

    Legacy cookie issued before epochs existed — accept by plain id (one-time, until they next log
    in and get an epoch-tagged cookie).

    ...and ONLY while the account's auth_epoch is still 0, the value every account had when such a
    cookie could be issued. This path checked is_active and the client binding and never the
    epoch, which is the one thing every account-recovery control works through: a password change,
    "sign out everywhere", an admin's reset and logout's fallback all bump it. So a pre-epoch
    remember cookie — the longest-lived credential the panel ever issued, captured before the
    upgrade — survived every one of them. An account whose epoch has moved has been told, by
    somebody, that every older cookie is dead; a cookie that names no epoch is one of those.
    """
    legacy = db.session.get(User, int(s)) if s.isdecimal() else None
    if legacy is None or not legacy.is_active or (legacy.auth_epoch or 0) != 0:
        return None                                  # see _user_for_cookie_id on is_active
    if not _session_binding_ok(bind_unbound=False):
        return None                                  # no row, so an unbound session has no proof
    return legacy


def _user_for_cookie_id(s):
    """The active user and session sid a "<user_id>:<auth_epoch>[:<sid>]" id names.

    Returns (user, sid), sid None for a cookie without one, or (None, None) when the id is malformed,
    names no user, carries a stale epoch, or names a deactivated account.
    """
    parts = s.split(":")
    uid, epoch = parts[0], parts[1]
    sid = parts[2] if len(parts) > 2 and parts[2] else None
    if not uid.isdecimal():
        return None, None
    user = db.session.get(User, int(uid))
    if user is None or str(user.auth_epoch or 0) != epoch:
        return None, None
    # Belt to flask-login's braces, NOT the thing that makes deactivation work. What makes it
    # work today is subtle enough to be worth writing down: this model is
    # `class User(UserMixin, db.Model)` with `is_active` declared as a Column, and
    # UserMixin.is_authenticated is `return self.is_active` (flask_login/mixins.py:17) — so
    # overriding the column silently overrides is_authenticated too, and @login_required
    # already refuses a deactivated account. Verified by running it, not by reading it.
    #
    # That is a load-bearing coincidence between a mixin property and a column name. If the
    # model ever declares its own is_authenticated, or drops UserMixin for a plain object, the
    # coupling disappears with no error anywhere and every open session of every deactivated
    # account starts working again — for up to remember_days, refreshed on each use. This line
    # is what keeps that from being silent, and it costs an attribute read.
    if not user.is_active:
        return None, None
    return user, sid


def live_session_user(cookie_id):
    """The active user login id `cookie_id` names while that sign-in is still live, else None.

    For a link bound to a sign-in (an add-on's page, routes/addon_web.py), asked on each of its
    requests, which carry no panel cookie: the account active and its auth epoch unchanged (a password
    change or "sign out everywhere" moves it), and that sign-in's session row still there (logout
    deletes it) and not expired. An id with no session (a Bearer API token's user, a cookie from before
    per-device sign-ins) is None: nothing would end it when the token is revoked or expires, or at
    logout (OWASP Session Management Cheat Sheet, "Session Expiration"). A database error is a None: a
    revocation check that could not look says no. Nothing is written (the sign-in's last use is the
    panel's pages' to note).
    """
    s = str(cookie_id or "")
    if ":" not in s:
        return None
    try:
        user, sid = _user_for_cookie_id(s)
        if user is None or not sid:
            return None
        from panel.db.models import UserSession
        sess = UserSession.query.filter_by(sid=sid, user_id=user.id).first()
        return None if sess is None or sess.is_expired(utcnow()) else user
    except Exception:
        db.session.rollback()
        with suppress(Exception):
            current_app.logger.warning("live_session_user: could not verify a sign-in, refusing", exc_info=True)
        return None


def _drop_expired_session(sess):
    """Delete an expired login-session row, best-effort."""
    try:
        db.session.delete(sess)
        db.session.commit()
    except Exception:
        db.session.rollback()   # the sweep can wait; the rejection cannot


def _touch_session(sess, now):
    """Throttled "last active" update (~5 min) of a login-session row; a background poll is not one."""
    if _session_cookie.background_request():
        return
    step = _session_cookie.reissue_seconds(current_app)
    if not sess.last_seen or (now - sess.last_seen).total_seconds() > step:
        sess.last_seen = now
        db.session.commit()


def _warm():
    """Compute the login-timing dummy hash on a real worker thread (eventlet's tpool) if there is one."""
    try:
        from eventlet import tpool
        tpool.execute(_dummy_hash)
    except Exception:
        _dummy_hash()


def _host_prefix_cookies(app):
    """Name the login cookies `__Host-…` when they are Secure (the panel is reached over HTTPS).

    OWASP Session Management Cheat Sheet, "Cookie Name Prefixes": a browser accepts a `__Host-`
    cookie only when it is Secure, has Path=/ and no Domain, so a sibling subdomain or a plain-HTTP
    page on the same host can neither set nor overwrite the login (cookie tossing / fixation). Over
    plain HTTP the cookies are not Secure and keep their names, so such an install keeps working.
    The first visit after this changes signs the browser in again once (the old name is ignored).
    """
    if not app.config.get("SESSION_COOKIE_SECURE"):
        return
    for key, default in (("SESSION_COOKIE_NAME", "session"), ("REMEMBER_COOKIE_NAME", "remember_token")):
        name = app.config.get(key) or default
        app.config[key] = name if name.startswith("__Host-") else "__Host-" + name
    for prefix in ("SESSION", "REMEMBER"):
        app.config[prefix + "_COOKIE_DOMAIN"] = None
        app.config[prefix + "_COOKIE_PATH"] = "/"


def _remembered_session_is_permanent(_sender, **_kw):
    """Mark a login restored from the "remember me" cookie permanent, as every other panel login is.

    flask-login restores it into a NON-permanent session that has no "_id", and its "strong" mode
    wipes exactly such a session on the next request and clears the remember cookie with it, so a
    remembered sign-in ended one click after its session cookie's idle timeout. Permanent, the
    session follows the idle lifetime like a password sign-in, and the binding to this client is
    the panel's own check (load_user: _session_row_binding_ok, then _session_binding_ok).
    """
    from flask import session
    session.permanent = True


def init_auth(app):
    # Registered BEFORE flask-login's own after-request step, so it runs after it (Flask runs them in
    # reverse): it replaces the remember cookie's deletion that step writes (session_cookie).
    app.after_request(_session_cookie.remember_deletion_with_attributes)
    login_manager.init_app(app)
    app.session_interface = _session_cookie.ThrottledCookieSessions()   # see that module
    _host_prefix_cookies(app)
    user_loaded_from_cookie.connect(_remembered_session_is_permanent, app)
    # Pre-compute the login-timing dummy hash so it's ready before the first login WITHOUT adding
    # it to startup or to the first failed-login timing. hash_password runs it on a real worker
    # thread via eventlet's tpool so the deliberately-slow hash doesn't block the event hub (a plain
    # green thread would, since the hash never yields). Falls back to a daemon thread off eventlet.
    try:
        import eventlet
        eventlet.spawn_n(_warm)
    except Exception:
        threading.Thread(target=_warm, daemon=True).start()
    # Session protection mode comes from app.config["SESSION_PROTECTION"] (set in
    # create_app from config, default "strong"). "strong" ties the session to a hash
    # of the client IP + User-Agent and refuses it from any other — so a cookie stolen
    # and replayed from a different machine is rejected. That is enforced HERE, by
    # _session_binding_ok in load_user, not by flask-login: flask-login downgrades "strong"
    # to "basic" for a permanent session, and every panel login is one (see its docstring).

    @login_manager.user_loader
    def load_user(user_id):
        # The id is "<user_id>:<auth_epoch>[:<session_sid>]" (see User.get_id). Reject the cookie if
        # the epoch no longer matches (sign-out-everywhere / password change bump auth_epoch — a
        # GLOBAL revoke), or if it carries a session sid that's no longer in the registry (a SINGLE
        # device was revoked). A missing sid = a legacy cookie from before per-session tracking;
        # accepted on the epoch alone until the user next logs in and is issued a sid.
        s = str(user_id)
        if ":" not in s:
            return _load_legacy_user(s)
        user, sid = _user_for_cookie_id(s)
        if user is None:
            return None
        if sid:
            try:
                from panel.db.models import UserSession
                sess = UserSession.query.filter_by(sid=sid, user_id=user.id).first()
                if sess is None:
                    return None                       # this device's session was revoked
                now = utcnow()
                if sess.is_expired(now):
                    # The login has been idle past its cookie's life, or signed in longer than its
                    # absolute lifetime (UserSession.is_expired). The Flask session cookie is
                    # already rejected by its own signed max_age, but flask-login's "remember me"
                    # cookie carries no timestamp at all — so without this check a remember cookie
                    # captured months ago still logged straight in. Drop the row as well: an expired
                    # session is not a session, and leaving it listed on the account page as active
                    # is exactly the wrong thing to tell someone checking for intruders.
                    _drop_expired_session(sess)
                    return None
                if _session_row_binding_ok(sess) is False:
                    # "strong": not the client that signed in. A stolen cookie looks exactly like
                    # this, so it is audited (Session Management Cheat Sheet, "Detecting Session ID
                    # Anomalies"; rate-limited in account_guard). A phone that changed network
                    # does too, so the session is refused for this request, not deleted.
                    _account_guard.note_denial("session_binding_mismatch",
                                               detail="IP or browser differs from sign-in", user=user)
                    return None
                user._sid = sid                       # keep it so get_id re-embeds it on cookie refresh
                _touch_session(sess, now)
            except Exception:
                db.session.rollback()
                # DENY this request. The handler used to fall through to `return user`, which
                # skipped BOTH checks above it — the revoked-device check and the remember-cookie
                # expiry — so a database error authenticated a cookie that had been revoked. For a
                # revocation check, "I could not look" has to mean no.
                #
                # The old comment feared locking a valid user out. It does not: load_user runs per
                # REQUEST and this returns None for this one only. The session cookie is untouched,
                # so a transient lock costs a redirect to the login page, not a logout — whereas
                # the other direction costs a revoked device staying live for as long as the
                # database is unhappy. Logged at warning, because a database that cannot answer
                # this is something the operator should see.
                # suppress(), not try/except/pass: same intent — logging must never be what
                # turns a deny into a 500, and load_user is reachable outside an app context —
                # without the shape every linter flags and every reader has to check for a
                # swallowed error that matters.
                with suppress(Exception):
                    current_app.logger.warning(
                        "load_user: could not verify session %s — denying this request",
                        (sid or "")[:8], exc_info=True)
                return None
        # With a sid, the row has already vouched for this client (or recorded none to check), so
        # an unbound session may be bound to it. Without one there is no row, and an unbound
        # session is exactly what a replayed remember cookie arrives in — see _session_binding_ok.
        if not _session_binding_ok(bind_unbound=bool(sid)):
            _account_guard.note_denial("session_binding_mismatch",
                                       detail="IP or browser differs from sign-in", user=user)
            return None                               # "strong": replayed from another client
        return user

    @login_manager.unauthorized_handler
    def _unauthorized():
        """What an unauthenticated request gets back; see _unauthorized_response."""
        return _unauthorized_response()

    @login_manager.request_loader
    def load_user_from_request(req):
        """Authenticate an API client by its bearer token; see _user_from_bearer."""
        return _user_from_bearer(req)


def _unauthorized_response():
    """What an unauthenticated request gets back.

    flask-login's default is always a redirect to /login. For a browser navigation that is
    right. For the panel's in-page fetches it is not: the redirect is followed, the login
    PAGE comes back with status 200, and the caller then tries to parse a chunk of HTML as
    JSON — which is why, once a cookie expired, a page left open didn't bounce to the login
    screen, it just threw errors on every click. Answer those callers with a machine-readable
    401 instead, flagged by a header so the client can redirect the whole tab in one place.
    """
    if _denial_wants_json():
        resp = jsonify({"success": False, "error": "auth_required",
                        "message": "Your session has expired — please log in again."})
        resp.status_code = 401
        resp.headers["X-Auth-Required"] = "1"
        resp.headers["Cache-Control"] = "no-store"
        return resp
    flash(login_manager.login_message, "info")
    target = url_for(login_manager.login_view)
    # Come back to the page they were on. Only a same-site path, rebuilt from what matched —
    # never the raw value — so this can't become an open redirect (same shape as /login's).
    nxt = request.full_path if request.method == "GET" else ""
    nxt = nxt[:-1] if nxt.endswith("?") else nxt
    # Same charset /login itself will accept back, so the round trip actually survives. No
    # nested quantifier (see /login's copy): `(?:[seg]+/?)*` backtracked exponentially on an
    # unauthenticated GET like /server/<30 digits>?! and stalled the whole eventlet hub.
    m = re.fullmatch(r"/(?:[A-Za-z0-9._~\-]+/)*[A-Za-z0-9._~\-]*(?:\?[A-Za-z0-9._~\-=&%]*)?",
                     nxt or "")
    if m and not nxt.startswith(target):
        target += "?next=" + quote(m.group(0), safe="")
    return redirect(target)


def _user_from_bearer(req):
    """Authenticate an API client via `Authorization: Bearer <token>` (for scripts/bots).

    This makes the REST API usable without a browser session. The token authenticates AS its
    owner and inherits exactly that user's RBAC permissions — nothing more. Returns None for a
    normal request so flask-login falls back to the session cookie (user_loader).

    Failed attempts are throttled per IP. /login has had a throttle for a long time; this
    path — the panel's OTHER way in — had none, so an attacker could try tokens as fast as
    the network allowed, and nothing anywhere recorded that it was happening.
    """
    header = req.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    ip = client_ip() or "unknown"
    if _token_auth_blocked(ip):
        # Return None rather than aborting: a blocked IP simply gets no token identity, and
        # flask-login still falls back to the session cookie — so throttling the token path
        # never locks a logged-in human out of the UI from the same address.
        _token_auth_note_blocked(ip)
        return None
    user = User.by_api_token(header[7:].strip())
    _token_auth_record(ip, ok=user is not None)
    return user


# ─── Authorization is decided after the body has arrived ─────────────────────────────────────
# A request's body is read when something first touches request.form, request.files or
# get_json(), and for most requests that is the VIEW — after @login_required, the permission
# decorators and the inline checks have all said yes. Under eventlet that read is a green socket
# read the client controls, so a client could send the headers, hold the body back, and wait while
# its token was revoked, its account deactivated or its group's permission removed. When the body
# landed the action ran anyway, on the answer given before any of that. csrf.protect() reads a FORM
# body in before_request, which closed this for a browser's form post by accident; a Bearer request
# with no cookie skips csrf.protect(), and a JSON body is never read by it at all, because the CSRF
# token of a fetch rides a header. So every API call and every in-page JSON fetch was open.
#
# The body of a signed-in request is therefore read HERE, before any check, and the identity the
# request has loaded is then forgotten, so the first check ahead loads it again — token, active
# flag, session, groups, permissions — from the rows as they are now. One place, not a re-check in
# each of the 80-odd views that read a body.
#
# get_data(parse_form_data=True) reads the body the way the view would. A form goes through
# werkzeug's parser, which spools a file part to a temporary file past 500 KB — exactly what the
# upload route's own request.files does — so an upload streams to disk instead of into memory.
# Anything else is read as bytes: MAX_CONTENT_LENGTH caps it, and the view's get_json() would have
# read the same bytes. A request that is not signed in is left alone. It has no authorization to go
# stale, and reading 50 MB for a client about to be answered 401 is not a cost anyone should be
# able to impose for free.

def _heldbody_forget_identity():
    """Drop what this request has loaded about who is asking, so the next check reads it afresh.

    expire_all() because a re-load does not by itself re-read. The session's identity map is weak,
    so once flask-login's copy is dropped the old User is usually freed and the next lookup builds
    a new one. But anything still holding it (a signal receiver, a log record, a traceback) makes
    the lookup hand back that same object, with its old is_superadmin and its old groups.
    """
    from flask import g as _flask_g
    _flask_g.pop("_login_user", None)                  # flask-login's per-request user
    _flask_g.pop("_groups_with_grants_cache", None)    # _groups_with_grants' per-request memo
    db.session.expire_all()                            # the rows behind both: flags, groups, grants


def _request_has_body():
    """Whether a body may follow this request's headers — one the view could read later.

    Content-Length alone missed a CHUNKED body. `Transfer-Encoding: chunked` carries no length, so
    content_length is None and authorize_after_body returned early, while the view's get_json()
    still read the body wherever the server de-chunks it (werkzeug's own server and gunicorn set
    wsgi.input_terminated, and werkzeug then hands the view the whole stream). The held-back-body
    window this hook closes was open again for anyone who chunked their request.

    Under the panel's own eventlet server it happened to be shut: eventlet de-chunks but does not
    set wsgi.input_terminated, so werkzeug gives the view an EMPTY stream for a request with no
    Content-Length. That is an accident of one server, not a property of this code. Reading the
    body when Transfer-Encoding is present costs nothing there (werkzeug reads the same empty
    stream the view would have) and is the read that matters everywhere else.
    """
    if request.content_length:
        return True
    env = request.environ
    return bool(env.get("wsgi.input_terminated") or env.get("HTTP_TRANSFER_ENCODING"))


def authorize_after_body():
    """before_request: read a signed-in request's body before anything authorizes it.

    See the note above. Registered right after the CSRF hook and before every other hook that
    reads current_user, so no decision about the request is made on the identity loaded here.
    """
    if not _request_has_body():
        return None                          # no body follows the headers: nothing to hold back
    if not current_user.is_authenticated:
        return None
    request.get_data(parse_form_data=True)
    _heldbody_forget_identity()
    return None


# ─── API-token brute-force throttle ───────────────────────────────────────────────────────────
# /login has been throttled for a long time; the bearer-token path had nothing, and it is the
# panel's other way in. Tokens are 192 bits, so guessing one is not realistic — but that is a
# property of the token length, not of this code, and an unthrottled authentication endpoint is
# still one. It also stops the panel being a free CPU sink: every attempt costs a SHA-256 and a
# database lookup.
#
# Deliberately more generous than the login limit (20 vs 8): a legitimate script with a stale
# token retries in a loop, and locking it out after 8 would turn a config mistake into an outage.
_TOKEN_FAILS = {}
_TOKEN_FAILS_LOCK = threading.Lock()
TOKEN_MAX_FAILS = 20
TOKEN_WINDOW = 300      # seconds


def throttle_key(ip):
    """The bucket a failed-auth throttle counts `ip` in.

    An IPv4 address is its own bucket. An IPv6 address is bucketed by its /64: that is the
    smallest block a site or a phone is normally handed, so one attacker holds 2^64 addresses
    and a per-ADDRESS limit gave them that many fresh buckets. An IPv4-mapped IPv6 address is the
    IPv4 address it maps. Anything that is not an address is returned unchanged.

    An IPv6 zone id is dropped: it is text after the address, not part of it. Kept, it survived the
    /64 whenever the host bits were zero ('2001:db8::%x/64'), so every new zone text was a new
    bucket — unlimited guessing for anyone who can choose the forwarded address.
    """
    import ipaddress
    addr = unzoned_ip_address_or_none(ip)
    if addr is None:
        return ip
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network("%s/64" % addr, strict=False))
    return str(addr)


def _token_auth_blocked(ip):
    """True when this IP has failed too many token authentications recently."""
    ip = throttle_key(ip)
    now = time.time()
    with _TOKEN_FAILS_LOCK:
        # Prune whole IPs whose failures have aged out. Without this the map grows one entry per
        # IP that ever mistyped a token — the same leak the login throttle had to fix.
        for k in [k for k, v in _TOKEN_FAILS.items() if not v or now - v[-1] >= TOKEN_WINDOW]:
            del _TOKEN_FAILS[k]
        recent = [t for t in _TOKEN_FAILS.get(ip, []) if now - t < TOKEN_WINDOW]
        if recent:
            _TOKEN_FAILS[ip] = recent
        return len(recent) >= TOKEN_MAX_FAILS


def _token_auth_record(ip, ok):
    """Record the outcome of a token authentication: clear the counter on success, count a miss."""
    ip = throttle_key(ip)
    with _TOKEN_FAILS_LOCK:
        if ok:
            _TOKEN_FAILS.pop(ip, None)
        else:
            _TOKEN_FAILS.setdefault(ip, []).append(time.time())


# The throttle alone kept a token brute force inside the panel: nothing reached data/auth.log, so
# fail2ban never banned it, the 7-day auto-block never counted it, and the Funnel ban gate (which
# follows fail2ban) never refused it — while a password guessed the same way met all three. So a
# request the throttle REFUSES is written there, as the "blocked" line the panel-login jail
# counts, exactly as /login writes one per refused attempt.
#
# Not each miss. A script with a stale token retries in a loop, and a firewall ban after five
# misses would turn a config mistake into an hour-long outage for its host — the reason the
# throttle allows 20 and not 8. A client still going after the throttle has refused it is not that.
_TOKEN_BLOCK_AUDITED = {}   # throttle key -> when that block was last written to the audit log


def _token_auth_note_blocked(ip):
    """Record that the throttle refused a token attempt from `ip`.

    One auth.log line per refusal (which fail2ban counts), one audit row per block window, and a
    prompt ban-gate refresh when it came through a proxy. Best-effort — nothing here may fail the
    request.
    """
    import logging
    # Logs the client address only; 'api token' is the event's name, not a credential.
    # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure
    logging.getLogger("panel.auth").warning(
        "panel api token blocked from %s", _ip_or_none(ip) or "unknown")
    key, now = throttle_key(ip), time.time()
    with _TOKEN_FAILS_LOCK:
        for k in [k for k, t in _TOKEN_BLOCK_AUDITED.items() if now - t >= TOKEN_WINDOW]:
            del _TOKEN_BLOCK_AUDITED[k]
        first = key not in _TOKEN_BLOCK_AUDITED
        if first:
            _TOKEN_BLOCK_AUDITED[key] = now
    if first:
        try:
            log_action(None, "api_token_blocked", actor="(API token)",
                       detail="rate-limited after %d failed token attempts" % TOKEN_MAX_FAILS,
                       success=False)
        except Exception:
            db.session.rollback()
            logging.getLogger(__name__).debug("api token block: audit failed", exc_info=True)
    # This refusal may be the one that has fail2ban ban `ip`; through a proxy (Tailscale Funnel)
    # the firewall never sees that client, so the panel's own gate picks the ban up in seconds.
    if request.headers.get("X-Forwarded-For"):
        from panel.security import banlist
        banlist.refresh_soon()


# ─── Audit Logging ─────────────────────────────────────────────

def _ip_or_none(value):
    """The value as a bare IP address string, or None if it is not one.

    Every consumer of client_ip() uses it as a KEY — the login throttle, the API-token throttle,
    the 7-day auto-block counts — and a key space is only bounded while the values are addresses.
    A header carrying anything else is not a client address the panel failed to parse; it is a
    client choosing its own bucket. Some proxies bracket an IPv6 literal and may append a port,
    so those are peeled before parsing rather than rejected.

    Parsing is not enough: ipaddress keeps an IPv6 zone id verbatim, so 'fe80::1%x panel login
    failed from 203.0.113.9' parsed and came back whole — into data/auth.log, where fail2ban then
    banned 203.0.113.9, into the audit trail and into admin alerts. A zone is refused here like any
    other text that is not an address (panel/core/validation.py). The proxy-reported client address
    is read by _forwarded_hop_address instead, which keys the address and drops the zone.
    """
    return canonical_ip(_forwarded_host_text(value))


def _forwarded_host_text(value):
    """A forwarded address with its brackets and port peeled (some proxies add them); "" if none."""
    text = (value or "").strip()
    if text.startswith("["):                       # [2001:db8::1] or [2001:db8::1]:443
        return text[1:].split("]", 1)[0]
    if text.count(":") == 1:                       # 203.0.113.9:443 — one colon means IPv4:port
        return text.split(":", 1)[0]
    return text


def _forwarded_hop_address(value):
    """The client address a PROXY reported, as a bare address string; None if it is not one.

    Like _ip_or_none, but an IPv6 zone id is DROPPED rather than refused. Apache's mod_proxy and
    Go's httputil.ReverseProxy write a link-local client into X-Forwarded-For with its zone
    (fe80::1%eth0). Refused, that client was keyed as the proxy: its failed logins went to
    data/auth.log and the audit trail under the proxy's address, and fail2ban and the auto-block
    banned the proxy, locking out everyone behind it. What is returned is built from the parsed
    number alone, so no zone text reaches any of those, and a zone full of text names the same
    client, and the same throttle bucket, as the bare address.
    """
    addr = unzoned_ip_address_or_none(_forwarded_host_text(value))
    return None if addr is None else str(addr)


def _peer_or_none(value):
    """The SOCKET PEER as a bare address string, or None if it is not one.

    Like _ip_or_none, but a zone id is dropped rather than refused: the kernel can report a
    link-local client with its interface attached (fe80::1%eth0), and that is still one real client
    to key — refusing it fell back to the raw text. A proxy's header is read by
    _forwarded_hop_address, which drops a zone the same way.
    """
    addr = unzoned_ip_address_or_none(value)
    return None if addr is None else str(addr)


# The kernel's socket tables, by address family. A module constant so a test can point it at a
# fixture; nothing else changes it.
_PROC_NET_TCP = {4: "/proc/net/tcp", 6: "/proc/net/tcp6"}


def _proc_net_address(addr, port):
    """`addr`:`port` spelled the way /proc/net/tcp{,6} prints it, or None if `addr` is not an IP.

    The kernel prints each 32-bit word of the address as the raw integer in HOST byte order, so
    127.0.0.1 is 0100007F on a little-endian machine; struct's native order reproduces that.
    """
    import ipaddress
    import struct
    try:
        packed = ipaddress.ip_address(addr).packed
    except ValueError:
        return None
    words = struct.unpack("=%dI" % (len(packed) // 4), packed)
    return "%s:%04X" % ("".join("%08X" % w for w in words), port)


def _unmapped(addr):
    """An IPv4-mapped IPv6 address (::ffff:a.b.c.d) as the IPv4 address it carries; else as given."""
    import ipaddress
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return addr
    return str(a.ipv4_mapped) if a.version == 6 and a.ipv4_mapped else addr


def _loopback_peer_uid(environ):
    """The uid that owns the CLIENT end of this loopback TCP connection, or None if unknown.

    Both ends of a loopback connection live in this host's own socket table, so the kernel can
    say who dialled: /proc/net/tcp{,6} lists each socket with its owner's uid. The client end is
    the row whose local address is our peer's address and port and whose remote address is the
    one we accepted on (eventlet's SERVER_NAME/SERVER_PORT are the accepted socket's own name).
    Anything that cannot be matched answers None, which callers treat as "not trusted".

    Only a row with a socket INODE is believed — one a live process owns. A client that writes
    its request and calls close() at once leaves an orphan (FIN_WAIT1), then a time-wait entry
    (FIN_WAIT2/TIME_WAIT), and the kernel prints uid 0 for every time-wait socket
    (get_timewait4_sock) and, on kernels that read the owner through the detached inode, for the
    orphan too. The panel still reads the buffered request, so "any local account, send and hang
    up" read as root and its forged X-Forwarded-For was believed. Every such row prints inode 0.
    The inode is the test rather than the state: a live socket is the only owner of its 4-tuple,
    so whatever state it is in, its uid is who dialled.

    Whole addresses, not port suffixes: a root-owned connection between two OTHER addresses can
    share both port numbers with this one, and the first row whose ports matched used to answer.
    """
    ends = _loopback_endpoints(environ)
    if ends is None:
        return None
    peer, peer_port, ours, our_port = ends
    # A panel bound dual-stack ('::') accepts an IPv4 client as ::ffff:127.0.0.1, but the CLIENT's
    # socket is IPv4 and its row is in /proc/net/tcp, not tcp6. Looking in tcp6 found nothing, so
    # Tailscale Serve dialling 127.0.0.1 was never trusted and every Serve user shared one
    # loopback throttle bucket — one attacker's failures locked all of them out.
    peer, ours = _unmapped(peer), _unmapped(ours)
    local, remote = _proc_net_address(peer, peer_port), _proc_net_address(ours, our_port)
    if local is None or remote is None:
        return None
    return _proc_net_owner_uid(_PROC_NET_TCP[6 if ":" in peer else 4], local, remote)


def _loopback_endpoints(environ):
    """(peer, peer_port, ours, our_port) of this connection, or None when a port is missing.

    The ORIGINAL socket names are read, where ProxyFix kept them: by the time this runs it may have
    rewritten REMOTE_ADDR from the very header the caller is trying to judge.
    """
    orig = environ.get("werkzeug.proxy_fix.orig") or {}
    peer = _orig_or_now(orig, environ, "REMOTE_ADDR")
    ours = _orig_or_now(orig, environ, "SERVER_NAME")
    try:
        peer_port = int(environ.get("REMOTE_PORT") or 0)
        our_port = int(_orig_or_now(orig, environ, "SERVER_PORT") or 0)
    except (TypeError, ValueError):
        return None
    if not peer_port or not our_port:
        return None
    return peer, peer_port, ours, our_port


def _orig_or_now(orig, environ, key):
    """environ[`key`] as ProxyFix found it (its saved original), else as it is now, else ""."""
    return orig.get(key) or environ.get(key) or ""


def _proc_net_owner_uid(table, local, remote):
    """The uid of the live socket in /proc/net `table` from `local` to `remote`, or None.

    A row is believed only when a socket INODE owns it (see _loopback_peer_uid for why).
    """
    try:
        with open(table) as fh:
            next(fh, None)                              # the header row
            for line in fh:
                cols = line.split()
                # 1 local address, 2 remote address, 7 uid, 9 inode ("0" = no owning socket)
                if len(cols) > 9 and cols[1] == local and cols[2] == remote and cols[9] != "0":
                    return int(cols[7])
    except (OSError, ValueError):
        return None
    return None


def _loopback_proxy_trusted():
    """May a LOOPBACK peer's X-Forwarded-For / X-Real-IP be believed on this request?

    Loopback used to be trusted outright, on the premise that the one thing dialling 127.0.0.1 is
    Tailscale Serve. It is not: every local account on the panel host can, the game-server users
    included, and the panel listens on loopback whatever bind_host says. A game account that got a
    shell could send a fresh X-Forwarded-For with every attempt — a new throttle bucket each time,
    so LOGIN_MAX_FAILS never triggered — or name the admin's home IP twenty times and have
    fail2ban and the auto-block firewall it off on every port.

    tailscaled runs as root. So the headers are believed from a loopback peer whose socket root
    owns, and from nobody else on loopback (a declared reverse proxy is trust_proxy's case, handled
    by the caller). Memoised per request: client_ip() is called more than once per request.
    """
    return _loopback_peer_uid_memo() == 0


def _loopback_peer_uid_memo():
    """_loopback_peer_uid for this request, read from /proc once per request."""
    try:
        from flask import g as _g
        cached = _g.get("_loopback_peer_uid")
        if cached is not None:
            return cached[0]
    except RuntimeError:
        _g = None
    uid = _loopback_peer_uid(request.environ)
    if _g is not None:
        _g._loopback_peer_uid = (uid,)
    return uid


# ── Who may be believed as a reverse proxy under trust_proxy (Aikido 745379296) ─────────────────
# trust_proxy used to mean "read X-Forwarded-For from ANY peer". So a panel that was also reachable
# directly — the auto bind picks 0.0.0.0 when Serve is not proxying, and bind_host is editable in
# the UI — believed whoever connected, and on the README's own layout (a proxy, bind 127.0.0.1)
# every local account on the host could dial loopback with a forged header: a popped game account
# included, the attacker _loopback_proxy_trusted exists to stop. A fresh header per attempt was a
# fresh throttle bucket (unlimited password guessing), and each failure went into auth.log under
# an address the attacker chose, for fail2ban and the auto-block to ban.
#
# Now the ORIGINAL socket peer must be in trusted_proxies (config.json; default loopback, which is
# every documented layout — nginx, Caddy and cloudflared on the panel's own host), and a loopback
# peer's socket must belong to root, to the panel's own account (which already owns everything the
# panel has), or to an account in trusted_proxy_users (default: whichever of these exist). What it
# costs a proxy that is not listed — on another machine, in a Docker bridge network, or running as
# another account — is that every client is keyed as the proxy: one shared throttle bucket, and a
# ban aimed at the proxy. So an ignored header is logged, once an hour per peer, naming the key.
_DEFAULT_TRUSTED_PROXIES = ("127.0.0.0/8", "::1/128")
_DEFAULT_PROXY_USERS = ("www-data", "nginx", "http", "caddy", "cloudflared")
_IGNORED_PROXY_WARN_EVERY = 3600
_ignored_proxy_warned = {}         # (peer, uid) -> when it was last logged; bounded below


def _trusted_proxy_networks(value):
    """config.json's trusted_proxies as ip_network objects; None means the loopback default.

    An entry with a zone id is ignored like any other that is not an address or network.
    """
    import logging
    if value is None:
        value = _DEFAULT_TRUSTED_PROXIES
    elif isinstance(value, str):
        value = [value]
    nets = []
    for pos, entry in enumerate(value, 1):
        net = ip_network_or_none(entry)
        if net is None:
            # Named by its place in the list, not echoed: the entry is in config.json already,
            # and a log line is no place for whatever text was typed there.
            logging.getLogger("panel.app").warning(
                "trusted_proxies: entry %d is not an address or network; ignored", pos)
        else:
            nets.append(net)
    return tuple(nets)


def _trusted_proxy_uids(value):
    """The uids whose loopback sockets may speak for a client.

    Root, the panel's own account, and config.json's trusted_proxy_users (names or uids; None
    means _DEFAULT_PROXY_USERS).
    """
    import logging
    import os
    import pwd
    uids = {0, os.getuid(), os.geteuid()}
    explicit = value is not None
    for pos, entry in enumerate(_DEFAULT_PROXY_USERS if value is None else
                                ([value] if isinstance(value, (str, int)) else value), 1):
        # A JSON true is an int to Python, and trusted uid 1 (daemon): it names no account.
        if isinstance(entry, bool):
            logging.getLogger("panel.app").warning(
                "trusted_proxy_users: entry %d is true/false, not an account; ignored", pos)
            continue
        if isinstance(entry, int) or str(entry).strip().isdecimal():
            uids.add(int(entry))
            continue
        try:
            uids.add(pwd.getpwnam(str(entry).strip()).pw_uid)
        except KeyError:
            if explicit:        # the defaults are a list of candidates, most absent on any host
                logging.getLogger("panel.app").warning(       # by position, as above
                    "trusted_proxy_users: entry %d names no account on this host; ignored", pos)
    return frozenset(uids)


def configure_proxy_trust(app, cfg):
    """Record, once at startup, which peers trust_proxy believes.

    Like trust_proxy itself (and the ProxyFix it installs), these are read from config.json and
    take effect on a restart.
    """
    app.config["_TRUSTED_PROXIES"] = _trusted_proxy_networks(cfg.get("trusted_proxies"))
    app.config["_TRUSTED_PROXY_UIDS"] = _trusted_proxy_uids(cfg.get("trusted_proxy_users"))


def _declared_proxy_trusted(addr, conf):
    """Under trust_proxy: is the socket peer `addr` (already unmapped) a proxy we were told of?

    The peer is judged, and logged, as the address it parses to (a zone dropped, as for any socket
    peer): never as the raw text, which is what reached the warning lines below.
    """
    nets = conf.get("_TRUSTED_PROXIES")
    if nets is None:
        nets = _trusted_proxy_networks(None)
    ip = unzoned_ip_address_or_none(addr)
    if ip is None:
        return False
    if not any(ip in n for n in nets):
        _note_ignored_proxy(str(ip))
        return False
    if not ip.is_loopback:
        return True
    # Loopback is where every local account can reach the panel, so WHO dialled decides.
    uids = conf.get("_TRUSTED_PROXY_UIDS")
    if uids is None:
        uids = _trusted_proxy_uids(None)
    uid = _loopback_peer_uid_memo()
    if uid is not None and uid in uids:
        return True
    _note_ignored_proxy(str(ip), local_uid=uid if uid is not None else "unknown")
    return False


def _note_ignored_proxy(addr, local_uid=None, declared=True):
    """Log that a forwarding header from `addr` was not believed.

    Once an hour per peer, and only when the request carried one (a direct client without headers
    is not news). `local_uid`: the peer IS in trusted_proxies (loopback) but this local account is
    not a proxy account. `declared` False: trust_proxy is off, and the peer is a loopback account
    other than root's (tailscaled), the only one believed then; trusted_proxies and
    trusted_proxy_users do nothing without trust_proxy, so the advice names neither. The debug
    report's "Forwarding headers ignored" count reads the same record.
    """
    import logging
    if not (request.headers.get("X-Forwarded-For") or request.headers.get("X-Real-IP")):
        return
    key, now = (addr, local_uid), time.monotonic()
    last = _ignored_proxy_warned.get(key)
    if last is not None and now - last < _IGNORED_PROXY_WARN_EVERY:
        return
    if len(_ignored_proxy_warned) >= 256:
        _ignored_proxy_warned.clear()       # bounded: a scan from many addresses cannot grow it
    _ignored_proxy_warned[key] = now
    log = logging.getLogger("panel.app")
    # The peer's address with CR and LF replaced: it comes off the request, and a line break in it
    # would forge a log line. Not left to %r, which neither CodeQL's nor Sonar's log-injection rule
    # takes as a sanitiser.
    shown = str(addr).replace("\r", " ").replace("\n", " ")
    if not declared:
        log.warning("ignoring X-Forwarded-For from %s (a local account, uid %s): without "
                    "trust_proxy only a root-owned loopback peer (tailscaled) is believed", shown,
                    local_uid)
    elif local_uid is None:
        log.warning("ignoring X-Forwarded-For from %s; add it to trusted_proxies in config.json if "
                    "it is your proxy", shown)
    else:
        log.warning("ignoring X-Forwarded-For from %s (a local account, uid %s); add that account "
                    "to trusted_proxy_users in config.json if it is your proxy", shown, local_uid)


def client_ip():
    """Real client IP of the connected user.

    This value keys the login throttle, the API-token throttle, the audit log, data/auth.log
    (which the panel-login fail2ban jail parses) and the 7-day auto-block counts. If a client can
    choose it, none of those work: password guessing is unlimited, and every ban lands on whatever
    address the attacker named instead.

    WHOM to trust and WHAT to read are two different questions, and only the first was being
    asked. The answer to the second was X-Forwarded-For's FIRST hop — the one element of that
    header a client always controls, because a proxy can only append to its right. Measured
    through the real /login with the README's own deployment (`trust_proxy: true` behind nginx):
    twenty failed logins from one client, each with a different X-Forwarded-For, were never
    rate-limited and left twenty separate throttle keys. With a constant value the same loop
    blocked at attempt 8, which is LOGIN_MAX_FAILS working exactly as designed.

    So:

      * the LAST X-Forwarded-For hop, not the first. That is what the nearest trusted proxy
        appended or set (`$proxy_add_x_forwarded_for`, Tailscale Serve, Caddy, cloudflared);
        everything to its left came from further out and may be invented.
      * then X-Real-IP, and only when there is no X-Forwarded-For at all.

        This order used to be the other way round, on the premise that `proxy_set_header`
        REPLACES, so a proxy that sets X-Real-IP has overwritten anything the client sent. That
        is true of the README's nginx block and of Caddy. It is NOT true of the transport this
        panel defaults to. Tailscale Serve is enabled automatically (`tailscale_auto_setup` is
        True in panel/core/config.py) and proxies to loopback, which makes `behind_proxy` True
        with no configuration at all — and its proxy code (tailscale's ipn/ipnlocal/serve.go,
        addProxyForwardedHeaders) sets only X-Forwarded-Host, X-Forwarded-Proto and
        X-Forwarded-For. It never sets or strips X-Real-IP, so a client-supplied one arrived
        verbatim and won, which is the same unlimited-guessing hole described above wearing a
        different header. X-Forwarded-For is the one header every proxy in play does set itself,
        and taking its last hop is unforgeable under all of them: nginx's
        `$proxy_add_x_forwarded_for` appends the real peer last, and Serve `Set`s the header
        outright. The README asks for both headers, so nginx is unaffected by the swap.

      * and neither unless the value parses as an IP address. A throttle key is only a throttle
        while the set of keys is bounded; an unparseable header would otherwise become a bucket
        of its own. An IPv6 zone id is dropped and the address kept (_forwarded_hop_address): a
        link-local client behind Apache or Go's reverse proxy arrives with one.
      * and neither unless the request reached us from a proxy at all — trust_proxy set, or a
        loopback peer whose socket ROOT owns (tailscaled; see _loopback_proxy_trusted — any local
        account can dial loopback). The ORIGINAL socket peer is used to decide, because ProxyFix
        has by then already rewritten request.remote_addr from the header we are trying to judge.

    Under trust_proxy the proxy has to be one we were told of: the socket peer in trusted_proxies
    (default loopback), and on loopback a socket that root, the panel's own account or a
    trusted_proxy_users account owns. A panel that also accepts direct connections no longer
    believes whoever reaches the port (see _declared_proxy_trusted).
    """
    if not request:
        return ""
    remote = request.remote_addr or ""
    # ProxyFix stores what it overwrote; without it this is just remote_addr.
    peer = (request.environ.get("werkzeug.proxy_fix.orig") or {}).get("REMOTE_ADDR") or remote
    if not _request_came_through_proxy(peer):
        # The SOCKET peer, never remote_addr: under trust_proxy ProxyFix has already rewritten
        # remote_addr from the very X-Forwarded-For just refused, so returning it keyed the spoofed
        # address after all.
        return _peer_or_none(peer) or peer
    forwarded = _forwarded_client_ip()
    if forwarded:
        return forwarded
    # The fallthrough is held to the same rule. Behind trust_proxy, ProxyFix has already copied the
    # last X-Forwarded-For hop into remote_addr WITHOUT parsing it, so when a proxy passes a
    # client's header through unappended, the "bogus-<n>" the branches above refused came straight
    # back here as the key: a fresh throttle bucket per attempt. An unparseable value falls back to
    # the socket peer that really connected (the proxy), which is an address and one bucket.
    return _ip_or_none(remote) or _peer_or_none(peer) or remote


def _request_came_through_proxy(peer):
    """Whether this request's forwarding headers may be read.

    Under trust_proxy, from a proxy it was told of (_declared_proxy_trusted); without it, from a
    root loopback peer (tailscaled). `peer` is the ORIGINAL socket peer, from before ProxyFix
    rewrote remote_addr.
    """
    try:
        conf = current_app.config
        declared = bool(conf.get("_TRUST_PROXY"))
    except Exception:
        return False             # outside an app context: trust nothing
    # A dual-stack bind ('::') reports an IPv4 peer as ::ffff:127.0.0.1. The plain test missed it,
    # so tailscaled's X-Forwarded-For was never believed there: every Serve and Funnel client was
    # keyed as ::ffff:7f00:1, fail2ban ignored that as loopback, and one attacker's failures
    # throttled every other client — the whole panel locked out by one Funnel visitor.
    addr = _unmapped(peer)
    if declared:
        return _declared_proxy_trusted(addr, conf)
    # Loopback is NOT a proxy by itself — any local account can dial it. Only a root-owned peer
    # (tailscaled) is; see _loopback_proxy_trusted. Any other loopback account's headers are
    # recorded as refused, as _declared_proxy_trusted records them under trust_proxy.
    if addr not in ("127.0.0.1", "::1"):
        return False
    if _loopback_proxy_trusted():
        return True
    uid = _loopback_peer_uid_memo()
    _note_ignored_proxy(addr, local_uid=uid if uid is not None else "unknown", declared=False)
    return False


def _forwarded_client_ip():
    """The client address the proxy reported, or None.

    X-Forwarded-For's LAST hop when it parses as an IP address, else X-Real-IP when that does (see
    client_ip for why that order). A zone id on either is dropped, not refused, and the address
    it is attached to is the client (see _forwarded_hop_address).
    """
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        hop = _forwarded_hop_address(xff.split(",")[-1])
        if hop:
            return hop
    return _forwarded_hop_address(request.headers.get("X-Real-IP"))


def session_fingerprint():
    """The client a session is bound to under "strong" protection: client_ip() + User-Agent.

    client_ip(), not flask-login's own identifier, which reads the FIRST X-Forwarded-For hop — the
    one part of that header a client always writes itself.

    The address at the granularity one client legitimately holds it, which is throttle_key's: an
    IPv6 client by its /64, a mapped IPv4 address as that IPv4. Temporary ("privacy") IPv6
    addresses rotate inside the /64 about daily and every new connection takes the newest, so
    binding the exact address signed IPv6 users out each time it rotated. A replayed cookie still
    has to come from the same /64 — the same LAN, as behind an IPv4 NAT — with the same User-Agent.
    """
    ua = request.headers.get("User-Agent", "") if request else ""
    return hashlib.sha256(("%s|%s" % (throttle_key(client_ip() or ""), ua))
                          .encode("utf-8", "replace")).hexdigest()[:32]


def _session_row_binding_ok(sess):
    """Is this request from the client login-session row `sess` was created for ("strong" only)?

    True or False, or None when the row records no client (written outside a request, or its
    address cannot be decrypted with this host's key) — the caller then falls back to the binding
    kept in the Flask session, _session_binding_ok.

    The Flask session's "_bind" cannot answer this for a REMEMBER cookie. Drop the session cookie,
    keep remember_token, and flask-login restores the login into a fresh, empty session: no
    "_bind", so _session_binding_ok bound it to whoever sent that first request. A remember cookie
    copied off a victim's machine therefore worked from any other one — the exact replay "strong"
    exists to refuse, on the credential that lives longest (remember_days). The login-session row
    has recorded the client since per-device sessions were added (_register_session stores its
    address and User-Agent at sign-in), and the row, unlike the session cookie, cannot be dropped
    by the client. So the sid the cookie carries is checked against the client its row names.

    The same fingerprint as session_fingerprint(), with the same leniency: an IPv6 client by its
    /64 (throttle_key), so a rotating privacy address is not a new client. The User-Agent is cut to
    the 300 characters the row keeps. A roaming client (a phone moving networks) is signed out on
    the move, exactly as "_bind" already signs it out — that is "strong"; "basic" is the setting
    for users who roam, and skips this.
    """
    try:
        if current_app.config.get("SESSION_PROTECTION") != "strong":
            return True
        from flask import has_request_context
        if not has_request_context():
            return True
    except RuntimeError:
        return True                    # no app context: nothing to bind against
    row_ip = str(sess.ip or "")
    if not row_ip:
        return None
    ua = (request.headers.get("User-Agent", "") or "")[:300]
    here = "%s|%s" % (throttle_key((client_ip() or "")[:64]), ua)
    there = "%s|%s" % (throttle_key(row_ip), str(sess.user_agent or ""))
    return hmac.compare_digest(here.encode("utf-8", "replace"), there.encode("utf-8", "replace"))


def _session_binding_ok(bind_unbound=True):
    """Whether this request's session is used from the client it was bound to ("strong" only).

    SESSION_PROTECTION="strong" was inert. flask-login only clears a session on an identifier
    mismatch when the session is NOT permanent — `if mode == "basic" or sess.permanent:` just marks
    it non-fresh — and every panel login sets session.permanent (so the idle lifetime applies),
    while nothing reads freshness. A copied cookie replayed from another IP and browser stayed
    signed in, although the settings page promised a re-check on an IP or device change.

    So the binding is kept in the session as "_bind" (set at login) and compared here. A session
    from before this check has none and is bound on its first request instead of being logged out
    by the upgrade (a login with a per-device sid only, now — see below). "basic" and off skip it.

    A session with no "_bind" is also what flask-login makes when it restores a login from the
    remember cookie, so binding on first use here would bind a replayed remember cookie to the
    replayer. For any login carrying a session sid, load_user asks _session_row_binding_ok first,
    which checks the client against the server-side row, and only then lets an unbound session be
    bound here.

    A login with NO sid — a cookie from before per-device sessions, "<id>:<epoch>" or a bare
    "<id>" — has no row to ask, and binding it on first use was the same hole: its remember cookie,
    replayed without the session cookie, was bound to the replayer. So load_user passes
    bind_unbound=False for those, and an unbound session is refused rather than bound. What that
    costs is one sign-in: a session that already carries its "_bind" keeps working, and the
    person whose session cookie had expired signs in again and gets a per-device login, which is
    checked against its row from then on. "basic" and off are unchanged.
    """
    try:
        if current_app.config.get("SESSION_PROTECTION") != "strong":
            return True
        from flask import has_request_context, session
        if not has_request_context():
            return True
    except RuntimeError:
        return True                    # no app context: nothing to bind against
    fp = session_fingerprint()
    bound = session.get("_bind")
    if not bound:
        if not bind_unbound:
            return False
        session["_bind"] = fp
        return True
    return hmac.compare_digest(str(bound), fp)


# The longest detail an audit row keeps. SQLite does not enforce a String(n) length, so every
# column here held whatever the caller passed — and several callers pass request text (a console
# command, a Pro service name): 5 MB per request was measured going straight into panel.db, with
# no rate limit and audit retention off by default. The longest legitimate details are operation
# messages that callers already cut to a few hundred characters.
_AUDIT_DETAIL_MAX = 8192


def _audit_cut(value, limit, marker="", visible=False):
    """`value` as text, cut to `limit` characters (then `marker` appended) when longer.

    visible=True (every text column a reader sees): what a reader could not see is written
    escaped first (_r14b_audit_visible), cut before escaping too so a huge body is never walked
    whole.
    """
    text = "" if value is None else str(value)
    longer = len(text) > limit
    if not visible:
        return text[:limit] + marker if longer else text
    shown = _r14b_audit_visible(text[:limit])
    if not longer and len(shown) <= limit:
        return shown
    return _r15b_cut_whole_escapes(text[:limit], limit) + marker


def _r15b_cut_whole_escapes(text, limit):
    """`text` written as _r14b_audit_visible does, cut to `limit` characters between escapes.

    The escaped text was cut at `limit` as it stood, so a cut could fall inside an escape and the
    row ended in a cut escape (a backslash, `u20`) — neither the character nor its escape.
    """
    out, n = [], 0
    for c in text:
        piece = _r14b_audit_visible(c)
        if n + len(piece) > limit:
            break
        out.append(piece)
        n += len(piece)
    return "".join(out)


def _r14b_audit_visible(text):
    """`text` with each character the audit page could not show written as its escape.

    A newline and a tab stay. Callers that put request text in a row (an uploaded file's name, a
    saved or downloaded path, a cron schedule) wrote it raw, so a U+202E in a file name reordered
    the row on the audit page (`\u202egnp.sh` read as `hs.png`), and a lone surrogate could not be
    stored as UTF-8 at all. The file routes escape their own names (_audit_safe, which this leaves
    as it is: a backslash is printable); this is the floor for every other caller.
    """
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() or c in "\n\t" else ascii(c)[1:-1] for c in text)


def audit_username(name):
    """`name` as an audit row's User column holds it: cut to the column, and escaped.

    The column an unauthenticated visitor writes — a failed or throttled sign-in records the
    ATTEMPTED username — so a U+202E there reordered the User column on the audit page, the
    spoof the target and detail are escaped against. The brute-force alert counts a super admin's
    failures by this column, and matches it through here too; a name username_problem accepted
    has nothing to escape, so the stored text is the name itself.
    """
    return _audit_cut(name, 80, visible=True)


def log_action(user, action, target="", detail="", success=True, actor=None, server=None,
               remote=None):
    """Write an audit log entry.

    `actor` overrides the recorded username — used for a failed login, where there's no
    authenticated user but we still want the ATTEMPTED username in the User column.

    `server` / `remote`: the GameServer or RemoteServer the row is ABOUT, which is what decides
    which delegated viewers may read it (panel/routes/audit.py audit_scope). Pass the object
    wherever the target names one. A row with neither is readable by its own actor and by a
    superadmin only — never matched by name, because names are not unique: the same game on two
    hosts gets the same name by default, and a server could be renamed onto any target to read
    its rows (Aikido 745379041).

    Every column is cut to its model's declared size, and the detail to _AUDIT_DETAIL_MAX — see
    there for why that has to happen here and not in the callers.
    """
    _write_audit(user, action, target, detail, success, actor,
                 {"game_server_id": _audit_ref(GameServer, server), "remote_id": _audit_ref(RemoteServer, remote)})


def log_website_action(user, site, action, detail="", success=True, actor=None):
    """Write an audit entry about website `site`: the target is its name and the row carries its id.

    The id (AuditLog.website_id) is what lets the site's users, a customer included, read the row
    (audit_scope, a site's own log view), never the name. Never put file contents, passwords or tokens
    in `detail` (OWASP Logging Cheat Sheet, "Data to exclude"). `actor` names who acted when no user did
    (the nightly window's "automatic").
    """
    _write_audit(user, action, getattr(site, "name", "") or "", detail, success, actor,
                 {"website_id": _audit_ref(Website, site)})


def _write_audit(user, action, target, detail, success, actor, refs):
    """Add and commit one AuditLog row; `refs` holds the ids of what it is about (column -> value)."""
    entry = AuditLog(
        user_id=user.id if user else None,
        username=audit_username(actor if actor else (user.username if user else "system")),
        action=_audit_cut(action, 128),
        target=_audit_cut(target, 255, visible=True),
        detail=_audit_cut(detail, _AUDIT_DETAIL_MAX, "…[truncated]", visible=True),
        ip_address=client_ip(),
        success=success,
        target_user_id=_audit_account(action, target),
        **refs,
    )
    db.session.add(entry)
    db.session.commit()
    _push_account_change(action, target, success)


def _audit_account(action, target):
    """The id of the account an account-security row is about, else None.

    For account_notices' actions only, whose target is the account's username: looked up as the row
    is written, when the name can only mean the account that holds it now. Read back by that id, a
    later account given the same name never sees this row, with its times and addresses (OWASP Logging
    Cheat Sheet, "Protection": the privileges to read log data are restricted).
    """
    from panel.security.account_notices import _CHANGES
    if action not in _CHANGES or not target:
        return None
    row = User.query.with_entities(User.id).filter_by(username=str(target)).first()
    return row[0] if row else None


def _push_account_change(action, target, success):
    """A change to an account's own security is pushed to that account's devices (push_alerts).

    Here, at the one place every such change is recorded, so a new route that changes a password or a
    second factor cannot forget to tell the account holder. Never raises: the change is already done.
    """
    try:
        from panel.services import push_alerts
        push_alerts.note_audit(action, target, success)
    except Exception:  # noqa: BLE001 - telling the user must never undo what was recorded
        import logging
        logging.getLogger(__name__).debug("push hand-off for an account change failed", exc_info=True)


def _audit_ref(model, obj):
    """The id column value for an audit row about `obj` — NULL when the row is already gone.

    A SQL expression, not the id itself, so the INSERT resolves it: a server deleted (or a host
    whose servers were bulk-deleted) before the row is written leaves NULL rather than an id
    SQLite will hand the next row it creates. The detach listeners in models.py null the rows
    that existed at the delete; this covers a row written after it — an uninstall's failure row,
    a background worker's outcome row. The identity is read without loading, so a deleted or
    detached instance answers too.
    """
    if obj is None:
        return None
    from sqlalchemy import inspect as _sa_inspect
    from sqlalchemy.exc import NoInspectionAvailable
    from panel.db.models import replaced_since_loaded
    try:
        ident = _sa_inspect(obj).identity
    except NoInspectionAvailable:
        return None
    if not ident:
        return None
    # ...nor under a row that took the id since `obj` was loaded. A worker audits its outcome
    # minutes after it loaded its server; resolved by id alone, the row was filed under whichever
    # server holds the id by then, and shown to that server's viewers.
    if replaced_since_loaded(obj):
        return None
    return db.select(model.id).where(model.id == ident[0]).scalar_subquery()


def strip_legacy_superadmin_grants():
    """Remove a stored "super_admin" group permission left over from when it was grantable.

    Nothing consults it any more, so this changes no access — it stops a stale string sitting in the
    permissions JSON where the Groups UI can no longer show or untick it, and where a future
    has_permission(user, SUPER_ADMIN) would silently start honouring it again. Returns how many
    groups were cleaned; best-effort and never fatal at startup.
    """
    from panel.db.models import Group
    cleaned = 0
    try:
        for group in Group.query.all():
            perms = group.get_permissions()
            if SUPER_ADMIN in perms:
                group.set_permissions([p for p in perms if p != SUPER_ADMIN])
                cleaned += 1
        if cleaned:
            db.session.commit()
    except Exception:
        db.session.rollback()
    return cleaned


# ── Route-level access helpers ───────────────────────────────────────────────────────────────
# These lived as closures inside app.register_routes, which put the panel's access checks in the
# web layer while every function they call — has_permission, can_access_remote,
# get_user_permissions, ALL_PERMISSIONS — already lived here. They are the rules, not the
# routing, so they belong beside their siblings.
#
# The underscore-prefixed names are kept exactly as they were on purpose: renaming them to a
# public form would touch 137 call sites in app.py and bury a pure move inside a rename. That
# is a separate, mechanical follow-up.
READONLY_ACTIONS = {"monitor", "details", "check-update", "postdetails", "test-alert"}


def get_remote(remote_id):
    """Fetch a remote AND enforce per-host access.

    MANAGE_REMOTES grants the ability to manage remotes, but only the ones in the user's groups —
    the same per-host scoping game servers get. Superadmin sees all. Every remote-scoped route goes
    through here, so a direct API call to another remote's id is a 403.
    """
    # An int past SQLite's range is no host: 404, as any other id with no row, not the
    # OverflowError binding it raises (see _r17c_row_id).
    if isinstance(remote_id, int) and _r17c_row_id(remote_id) is None:
        abort(404)
    r = RemoteServer.query.get_or_404(remote_id)
    if not can_access_remote(current_user, remote_id):
        abort(403)
    return r


def get_host_remote(remote_id):
    """get_remote(), for a HOST-LEVEL action: firewall, sshd, OS updates, reboot, fail2ban, Pro.

    get_remote() answers WHICH hosts a user may touch; this adds WHICH KIND. On the panel's own
    host every one of those actions is superadmin-only on its dedicated page (host_local,
    panel_backup), and a shell there is refused to anyone else (host_terminal.may_shell_on) —
    because the firewall, sshd and fail2ban of that machine guard the panel itself. A whole-host
    grant covering the panel host is an ordinary, delegable grant, so without this the
    /api/remote/<id>/… twins of those routes handed the same controls to any MANAGE_REMOTES
    holder whose group included it: re-open the panel port, delete UFW rules, move sshd, reboot.
    Same test as ssh_manager.is_local_server, inlined to keep this module free of that import.
    """
    r = get_remote(remote_id)
    if not current_user.is_superadmin and (
            getattr(r, "is_local", False) or getattr(r, "auth_method", None) == "local"):
        abort(403)
    return r


def get_game(server_id):
    # db.get_or_404, not Model.query.get_or_404: the Query.get* family is the legacy API and is
    # deprecated in Flask-SQLAlchemy 3.1 / SQLAlchemy 2.0. Same behaviour, same 404.
    # An int past SQLite's range is a 404 too, not the OverflowError binding it raises.
    if isinstance(server_id, int) and _r17c_row_id(server_id) is None:
        abort(404)
    return db.get_or_404(GameServer, server_id)


def _can_edit_tags():
    """Tag writes need MANAGE_SERVERS.

    Checked INLINE rather than with @permission_required, because that decorator flashes and
    redirects — which a fetch().then(r => r.json()) can only see as unparseable HTML.
    """
    return current_user.is_superadmin or has_permission(current_user, MANAGE_SERVERS)


def _can_manage_files():
    """MANAGE_SERVERS: the Files & Config page's server settings (schedule, alerts, mods, content).

    Not the files themselves any more: those are VIEW_FILES and EDIT_FILES (_fpm_can_view,
    _fpm_can_edit).
    """
    return current_user.is_superadmin or has_permission(current_user, MANAGE_SERVERS)


def _fpm_can_view():
    """VIEW_FILES: browse, read and download a server's files and configs."""
    return current_user.is_superadmin or has_permission(current_user, VIEW_FILES)


def _fpm_can_edit():
    """EDIT_FILES: write a server's files — save, upload, rename, create, delete, config forms."""
    return current_user.is_superadmin or has_permission(current_user, EDIT_FILES)


# Any one of these is a reason to open a server's Files & Config page: its Config and Files tabs
# (VIEW_FILES), its Schedule, Alerts and Mods tabs (MANAGE_SERVERS) and its Backups tab.
# MANAGE_DATABASES and MANAGE_ADDONS too: their Databases and Add-ons tabs are only on this page, and a
# database or add-on manager may hold nothing else here.
# Any one of these opens the Websites page (it lists only the sites the user holds one of them on).
WEBSITES_PAGE_PERMS = (VIEW_WEBSITES, EDIT_WEBSITE_FILES, MANAGE_WEBSITE, CREATE_WEBSITES, MANAGE_WEBSITES)
# The permissions a customer group may hold: nobody below a superadmin can give a customer group any
# other (websites_access.customer_grantable), and none of them reaches a host or a game server.
CUSTOMER_PERMS = frozenset((VIEW_WEBSITES, EDIT_WEBSITE_FILES, MANAGE_WEBSITE, CREATE_WEBSITES))
FILES_PAGE_PERMS = (VIEW_FILES, MANAGE_SERVERS, DOWNLOAD_BACKUP, DELETE_BACKUP, RESTORE_BACKUP, MANAGE_DATABASES,
                    MANAGE_ADDONS, VIEW_ADDON_PAGES)


def files_access(user, perms=None):
    """What `user` may do on a server's Files & Config page, from ONE read of their permissions.

    `perms`: their get_user_permissions(), when the caller already holds it (no second read).

    view/edit: the files; manage: the server settings tabs; mods: installing and removing mods; alert: a
    test alert; dl/rm/rs: a game backup's download, delete and restore; su: the superadmin-only backup
    controls (take one now, the schedule); bk: the Backups tab at all; page: the page itself. Server
    access is the caller's question (server_access_required), as it is for every permission.
    """
    su = bool(getattr(user, "is_superadmin", False))
    if perms is None:
        perms = set() if su else get_user_permissions(user)

    def _has(p):
        return su or p in perms
    out = {"view": _has(VIEW_FILES), "edit": _has(EDIT_FILES), "manage": _has(MANAGE_SERVERS),
           "dl": _has(DOWNLOAD_BACKUP), "rm": _has(DELETE_BACKUP), "rs": _has(RESTORE_BACKUP), "su": su,
           "mods": _has(UPDATE_SERVER), "alert": _has(_perm_for_action("test-alert"))}
    out["bk"] = out["su"] or out["dl"] or out["rm"] or out["rs"]
    out["page"] = any(_has(p) for p in FILES_PAGE_PERMS)
    return out


def _fpm_can_open_files():
    """For templates (`can_open_files`): may the signed-in viewer open a server's Files & Config page."""
    return bool(getattr(current_user, "is_authenticated", False)
                and files_access(current_user)["page"])


def _perm_for_action(action):
    """Which permission an action requires.

    Core actions have specific perms; read-only commands need VIEW_CONSOLE; the rest need
    UPDATE_SERVER.
    """
    p = ACTION_PERMISSION_MAP.get(action)
    if p is None:
        p = VIEW_CONSOLE if action in READONLY_ACTIONS else UPDATE_SERVER
    return p


def grantable_groups(requested_ids, existing=()):
    """The groups a user may be left in after an edit, safely.

    The sibling of _grantable_perms, and it closes the same escalation from the other side.
    _grantable_perms stops a delegated MANAGE_GROUPS admin giving a group a permission they do not
    hold — but MANAGE_USERS let them simply JOIN a group that already holds it, by editing their
    own account and ticking the box. `is_superadmin` was guarded; group membership was not, and
    get_user_permissions unions group permissions on every request, so the next request carried
    the new privileges.

    A superadmin may assign anything. Anyone else may only assign a group whose permissions are a
    SUBSET of their own — so membership can never be a route to a permission they lack — and groups
    already on the user are PRESERVED, so an edit by a less-privileged admin cannot silently strip
    someone's access (the same preserve-don't-strip rule _grantable_perms follows).
    """
    from panel.db.models import Group
    requested = {g for g in (db.session.get(Group, i) for i in requested_ids) if g is not None}
    existing = set(existing or ())
    if current_user.is_superadmin:
        return list(requested)
    reach = _my_group_reach(current_user)

    def _within_my_reach(g):
        return _group_within_reach(g, reach)

    keepable = {g for g in requested if _within_my_reach(g)}
    return list(keepable | (existing - {g for g in existing if _within_my_reach(g)}))


def _my_group_reach(user):
    """What `user` can reach, as (permissions, remote ids, custom-command ids, game-server ids)."""
    mine = get_user_permissions(user)
    # Permissions AND object reach. The subset test covered Group.permissions only, while
    # can_access_server unions Group.servers (whole-host grants) and Group.game_servers — so a
    # group whose permissions you already hold, but which carries a host you were never granted,
    # passed this check and handed you that host on the next request. The permission set was
    # unchanged, which is why the existing escalation tests stayed green. grantable_object_ids
    # closes the same gap from the group-editing side; this is the membership side.
    mine_remotes = set(accessible_remote_ids(user))
    mine_servers = {gs.id for gs in get_user_servers(user)}
    # ...and the custom commands, the fourth thing membership hands over (see custom_command_ids).
    mine_commands = custom_command_ids(user)
    # ...and the websites, paired with the permission held on each (websites_access.held_grants): a group
    # is reached per (permission, site), the way site_for decides.
    from panel.services.websites_access import held_grants
    return mine, mine_remotes, mine_commands, mine_servers, held_grants(user)


def _group_within_reach(g, reach):
    """Whether everything group `g` grants lies within `reach` (from _my_group_reach)."""
    mine, mine_remotes, mine_commands, mine_servers = reach[:4]
    axes = ((set(g.get_permissions()), mine), (_row_ids(g.servers), mine_remotes),
            (_row_ids(g.custom_commands), mine_commands), (_row_ids(g.game_servers), mine_servers))
    if not all(granted <= held for granted, held in axes):
        return False
    return len(reach) <= 4 or _pairs_within(_group_site_pairs(g), reach[4])


def _row_ids(rows):
    """The ids of `rows` (a relationship's list, or None) as a set."""
    return {r.id for r in (rows or [])}


def _group_site_pairs(g):
    """The (website permission, site id) pairs, and whole-host website grants, group `g` gives."""
    from panel.services.websites_access import group_grants
    return group_grants(g)


def _pairs_within(pairs, held):
    """Whether every pair in `pairs` is in `held` (None: a superadmin's, every pair)."""
    return held is None or set(pairs) <= held


def can_administer_user(actor, target, actor_memo=None):
    """Whether `actor` may edit or delete `target`.

    `actor_memo`: a dict the caller keeps across calls, so a page deciding this for every account
    (/users) computes the actor's own reach once rather than once per row. Only the actor's side is
    kept, and only for the actor it was computed for; the rule is the same either way.

    MANAGE_USERS was a single gate. Holding it let you edit EVERY non-superadmin account —
    including one whose permissions you do not have — and the edit form's own branches then hand
    you the account: reset_password mints a new one and _form_credential shows it to you, and
    reset_2fa clears their second factor. One request took over a more-privileged peer.

    That walks straight around _grantable_perms and grantable_groups, which exist precisely to
    stop a delegated admin acquiring permissions they lack. They guard the grant; this guards the
    other route to the same place, which is to become someone who already has them.

    The rule is theirs, applied to the target as a whole: a non-superadmin may only administer an
    account whose permissions are a SUBSET of their own. Editing yourself is always allowed —
    your own permissions are trivially a subset of your own, but say it outright so a future
    change to get_user_permissions cannot lock someone out of their own account page.
    """
    if getattr(actor, "is_superadmin", False):
        return True
    if getattr(target, "is_superadmin", False):
        return False
    if actor.id == target.id:
        return True
    memo = actor_memo if actor_memo is not None else {}
    if memo.get("actor") != actor.id:
        memo.clear()
        memo["actor"] = actor.id

    def mine(key, compute):
        if key not in memo:
            memo[key] = compute()
        return memo[key]

    return _reach_within_actors(actor, target, mine)


def _reach_within_actors(actor, target, mine):
    """Whether everything `target` holds — permissions and objects — `actor` holds too.

    `mine(key, compute)` answers the actor's side, memoised by can_administer_user.
    """
    if not (set(get_user_permissions(target))
            <= mine("perms", lambda: set(get_user_permissions(actor)))):
        return False
    # ...and the OBJECTS, because permissions are only half of what an account carries. Two
    # delegated admins can hold the identical permission set and reach different hosts, and the
    # subset test above passes in both directions — so either could reset the other's password,
    # read the new one straight off the response (_form_credential returns it so it can be shown
    # once), sign in as them and reach hosts they were never granted.
    #
    # That is the same escalation this function was written to close, by the same route: not
    # acquiring a permission, but BECOMING someone who has the access. grantable_object_ids
    # directly below exists to stop a delegated admin granting objects they cannot reach; this is
    # the other door into the same room, and it was open.
    if not accessible_remote_ids(target) <= mine("remotes", lambda: accessible_remote_ids(actor)):
        return False
    # The same door opened with custom commands, which need no permission to run: a peer whose
    # only extra reach is a superadmin-authored command is still someone to become.
    if not custom_command_ids(target) <= mine("commands", lambda: custom_command_ids(actor)):
        return False
    # ...and the websites: a peer who can run a customer's site is someone to become, whatever
    # permissions the two share.
    from panel.services.websites_access import held_grants
    if not _pairs_within(held_grants(target) or set(), mine("sites", lambda: held_grants(actor))):
        return False
    return ({g.id for g in get_user_servers(target)}
            <= mine("servers", lambda: {g.id for g in get_user_servers(actor)}))


def grantable_object_ids(requested_ids, existing_ids, allowed_ids):
    """The object ids (hosts, or game servers) a group may be left granting after an edit.

    Same shape and same reason as grantable_groups: /groups/<id>/edit set group.servers and
    group.game_servers from the submitted ids with no check that the editor could reach those
    objects, while the permission list beside it was carefully filtered. A delegated group admin
    scoped to one host could therefore grant their own group every host in the install — the
    permissions were unchanged, so the existing escalation test still passed, but can_access_server
    and can_access_remote then returned True for everything.

    A superadmin may grant anything. Anyone else may only grant what they can already reach, and
    ids already on the group are preserved.
    """
    requested, existing = set(requested_ids), set(existing_ids or ())
    if current_user.is_superadmin:
        return requested
    return (requested & set(allowed_ids)) | (existing - set(allowed_ids))


def _grantable_perms(requested, existing=(), customer=False):
    """Compute a group's permission set after an edit, safely.

    A superadmin can set any real permission. Anyone else (a delegated MANAGE_GROUPS user) can only
    toggle the permissions they themselves hold — and never SUPER_ADMIN — so they can't escalate
    their own privileges by editing a group they belong to. Permissions already on the group that
    they can't grant are PRESERVED (so an edit can't silently strip them).

    `customer`: the group is a customer group (Group.is_customer). Below a superadmin it can then be
    given only CUSTOMER_PERMS, so no one but a superadmin can hand a customer anything beyond their
    own websites (OWASP Multi-Tenant Security Cheat Sheet, tenant isolation; Authorization Cheat Sheet,
    "Enforce Least Privileges").
    """
    requested = set(requested) & set(ALL_PERMISSIONS.keys())
    if current_user.is_superadmin:
        return list(requested)
    grantable = get_user_permissions(current_user) - {SUPER_ADMIN}
    if customer:
        grantable &= CUSTOMER_PERMS
    return list((set(existing) - grantable) | (requested & grantable))
