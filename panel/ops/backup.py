"""Panel backup & restore.

A backup is a single .tar.gz of everything needed to bring the panel back exactly as it was:
the SQLite database (a *consistent* snapshot via the sqlite backup API, safe while the panel
is running), config.json, and the two encryption keys (secret_key + cred_key) — without those
keys a restored DB's stored SSH credentials couldn't be decrypted.

Backups live in data/backups/ (dir 0700, files 0600). They contain secrets, so every route
that touches them is superadmin-only, and names are strictly validated to prevent path
traversal. Restore is destructive, so it first takes an automatic pre-restore safety backup,
then swaps the files and restarts the panel from a detached unit that survives the restart.
"""
import base64
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess  # nosec B404 - one call below: a systemd-run argv list, no shell
import pathlib as _pathlib
import tarfile
import tempfile
import threading
import urllib.parse

# Imported for the restore's privileged step only. system_ops does not import
# backup, so this direction is safe.
from panel.core import i18n
from panel.ops import restore_signins
from panel.ops.system_ops import _helper_present, _is_system_service, _run_verb
import time

from panel.core.config import (DATA_DIR, DB_PATH, CONFIG_FILE, SECRET_FILE, CRED_KEY_FILE,
                    load_config, update_config, encrypt_secret, decrypt_secret, is_unreadable, cred_key_lock,
                    _r15a_cfg_int)

_log = logging.getLogger("panel.backup")

BACKUP_DIR = DATA_DIR / "backups"
# panel-backup-<YYYYMMDD-HHMMSS>-<kind>.tar.gz — plus an optional .enc for an encrypted one.
_NAME_RE = re.compile(r"^panel-backup-\d{8}-\d{6}-[a-z]+\.tar\.gz(\.enc)?\Z")
_GLOB = "panel-backup-*.tar.gz*"
ENC_SUFFIX = ".enc"
_MEMBERS = ("panel.db", "config.json", "secret_key", "cred_key")

# ── Backup encryption ────────────────────────────────────────────────────────────────────────
# An unencrypted backup is a skeleton key: it holds panel.db AND secret_key AND cred_key, so one
# copied tarball undoes every encrypted column at once. On disk that is covered (0600 in a 0700
# dir, superadmin-only download, audit-logged), but a backup is the artefact most likely to leave
# the machine — cloud sync, a copy onto a laptop, an off-box rsync. Encrypting it means the file
# alone is worthless.
#
# Layout (version 2, every archive written since 2026-11-19):
#   b"LGSMBK2\n" | one-line JSON header (cipher, KDF and its parameters, salt) | b"\n" | 12-byte nonce |
#   AES-256-GCM ciphertext and tag, with everything before the nonce as the associated data.
# OWASP Cryptographic Storage Cheat Sheet, "Algorithms" (AES, ideally a 256-bit key) and "Cipher Modes"
# (authenticated modes, GCM first; CBC only with a separate MAC, which is what Fernet is); the key is
# derived from the passphrase with Argon2id at the first configuration the Password Storage Cheat
# Sheet lists ("Argon2id": m=47104 KiB, t=1, p=1). The header is plaintext BY DESIGN (restore needs
# the salt and parameters before it can derive anything, and a later cost increase must still open
# today's archives) and authenticated: a changed header fails the tag like a changed byte of data.
# Version 1 (b"LGSMBK1\n", a Fernet token under scrypt) is only read, so every older archive restores.
_ENC_MAGIC = b"LGSMBK1\n"
_ENC_MAGIC2 = b"LGSMBK2\n"
_GCM_NONCE = 12
_ARGON_M, _ARGON_T, _ARGON_P = 47104, 1, 1
# The most a version-2 header may ask for, read before anything is derived (the header is part of the
# file, which can be uploaded): at most twice the memory, and at most four times the work (m·t), of
# what this panel writes; OWASP's other listed configurations (19 MiB t=2 ... 7 MiB t=5) are inside it.
_ARGON_MAX_M, _ARGON_MAX_T, _ARGON_MAX_P = 2 * _ARGON_M, 5, 2

# What the restore page asks next, as a field of the route's answer ("needs"), never read off the
# message. The page found these refusals by their English words (/passphrase/, /safety copy/) —
# and the route translates its message, so for a Spanish or French superadmin neither matched:
# the "Restore anyway" dialog, the only way to send skip_safety_backup, never opened, and every
# retry got the same refusal. restore_needs() decides from which refusal it was, by these
# constants, before anything is translated.
RESTORE_NEEDS_KEY = "passphrase"
RESTORE_NEEDS_SKIP_SAFETY = "skip_safety"
_R16C_LOCKED_NO_KEY = "This backup is encrypted — a passphrase is required."
_R16C_KEY_DID_NOT_OPEN = "Wrong passphrase, or the backup has been altered — it could not be opened."
_R16C_STORED_KEY_UNREADABLE = ("Cannot decrypt this backup: a passphrase is configured but could not be "
                               "decrypted on this host. Enter the passphrase explicitly, or restore "
                               "data/cred_key first.")
_R16C_SAFETY_COPY_FAILED = ("The pre-restore safety copy could not be written ({why}). Restoring would "
                            "overwrite panel.db, config.json, secret_key and cred_key with no way back — "
                            "without cred_key every stored SSH credential becomes unreadable. Confirm "
                            "again to restore without one.")
# The OWASP Password Storage Cheat Sheet's scrypt configuration: N=2^17, r=8, p=1. That is 128 MiB
# (scrypt needs about 128·N·r bytes) and roughly 0.15 s on a desktop CPU, held only while one archive
# is written or opened. Archives written before this used N=2^15 (32 MiB); the header records the
# parameters each archive was written with, and restore reads them from there.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 17, 8, 1
# The most a header may ask for. The header is part of the FILE, so its parameters are only as
# trustworthy as the archive, and they decide what the derivation costs: one step above the
# defaults on n (2^18, 256 MiB) and p (2, twice the time), and r as written. Anything above is
# refused before scrypt allocates anything.
_SCRYPT_MAX_N, _SCRYPT_MAX_R, _SCRYPT_MAX_P = 2 * _SCRYPT_N, _SCRYPT_R, 2 * _SCRYPT_P


def _scrypt(passphrase_bytes, salt, n, r, p):
    """The raw 32-byte scrypt output; the call run off the eventlet hub."""
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase_bytes)


def _derive_key(passphrase, salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P):
    """scrypt(passphrase) -> a urlsafe-b64 Fernet key.

    Memory-hard, so a stolen archive cannot be brute-forced at GPU speed the way a plain SHA-based
    KDF would allow. The derivation is one native call that releases the GIL, so it runs on a
    worker thread (run_off_hub) and the eventlet hub keeps serving every other request meanwhile.
    """
    from panel.security.auth import run_off_hub   # lazy: auth pulls in the models and Flask
    raw = run_off_hub(_scrypt, passphrase.encode("utf-8"), salt, n, r, p)
    return base64.urlsafe_b64encode(raw)


def _argon2id(passphrase_bytes, salt, m, t, p):
    """The raw 32-byte Argon2id output (argon2-cffi); the call run off the eventlet hub."""
    from argon2.low_level import Type, hash_secret_raw
    return hash_secret_raw(passphrase_bytes, salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32,
                           type=Type.ID)


def _derive_key2(passphrase, salt, m=_ARGON_M, t=_ARGON_T, p=_ARGON_P):
    """Argon2id(passphrase) -> a 256-bit AES key, derived on a worker thread (run_off_hub) as scrypt is."""
    from panel.security.auth import run_off_hub   # lazy: auth pulls in the models and Flask
    return run_off_hub(_argon2id, passphrase.encode("utf-8"), salt, m, t, p)


def _is_readable_tar(path):
    """True if `path` opens as a gzip tar.

    Used to ASSERT the opposite of an encrypted archive — "it has a header" is not the same claim
    as "its contents are unreadable".
    """
    try:
        with tarfile.open(str(path), "r:gz"):
            return True
    except Exception:
        return False


def is_encrypted_backup(name):
    return str(name or "").endswith(ENC_SUFFIX)


def _encrypt_archive(plain_path, dest_path, passphrase):
    """Encrypt the tar.gz at `plain_path` to `dest_path`.

    Whole-file, so the archive is held in memory once — fine for a panel DB (metrics are pruned;
    these run to single-digit MB).
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = os.urandom(16)
    key = _derive_key2(passphrase, salt)
    with open(plain_path, "rb") as f:
        blob = f.read()
    header = json.dumps({"cipher": "aes-256-gcm", "kdf": "argon2id", "m": _ARGON_M, "t": _ARGON_T,
                         "p": _ARGON_P, "salt": base64.b64encode(salt).decode()},
                        separators=(",", ":"), sort_keys=True).encode("utf-8")
    aad = _ENC_MAGIC2 + header + b"\n"
    nonce = os.urandom(_GCM_NONCE)
    with open(dest_path, "wb") as f:
        f.write(aad)
        f.write(nonce)
        f.write(AESGCM(key).encrypt(nonce, blob, aad))
    os.chmod(dest_path, 0o600)


def _decrypt_archive(src_path, dest_path, passphrase):
    """Decrypt to `dest_path`. Returns (ok, message).

    A wrong passphrase is reported as such and never raises — both formats authenticate (GCM's tag,
    Fernet's HMAC), so a tampered archive fails here too rather than being unpacked over the live install.
    """
    try:
        with open(src_path, "rb") as f:
            body = f.read()
    except OSError:
        return False, "Could not read the backup archive."
    v2 = body.startswith(_ENC_MAGIC2)
    refusal, params, token = _parse_enc_header2(body) if v2 else _parse_enc_header(body)
    if params is None:
        return False, refusal
    if not passphrase:
        return False, _R16C_LOCKED_NO_KEY
    ok, plain = (_open_v2 if v2 else _open_v1)(passphrase, params, token)
    if not ok:
        return False, plain
    try:
        with open(dest_path, "wb") as f:
            f.write(plain)
        os.chmod(dest_path, 0o600)
    except OSError:
        return False, "Could not write the decrypted archive."
    return True, ""


def _open_v2(passphrase, params, token):
    """(True, the archive's bytes) for a version-2 file, else (False, why)."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, m, t, p, aad = params
    try:
        key = _derive_key2(passphrase, salt, m=m, t=t, p=p)
        return True, AESGCM(key).decrypt(token[:_GCM_NONCE], token[_GCM_NONCE:], aad)
    except InvalidTag:
        # A wrong key and a changed archive (header included) fail the same tag, and cannot be told
        # apart without the key. Say both rather than guess.
        return False, _R16C_KEY_DID_NOT_OPEN
    except Exception:
        _log.exception("backup decrypt failed")
        return False, "The backup could not be decrypted."


def _open_v1(passphrase, params, token):
    """(True, the archive's bytes) for a version-1 file (Fernet under scrypt), else (False, why)."""
    from cryptography.fernet import Fernet, InvalidToken
    salt, n, r, p = params
    try:
        return True, Fernet(_derive_key(passphrase, salt, n=n, r=r, p=p)).decrypt(token)
    except InvalidToken:
        # Fernet authenticates, so a wrong key and a modified archive raise the same thing.
        return False, _R16C_KEY_DID_NOT_OPEN
    except Exception:
        _log.exception("backup decrypt failed")
        return False, "The backup could not be decrypted."


def _argon_params_ok(m, t, p, salt):
    """Whether a version-2 header's Argon2id parameters are inside the bound (_ARGON_MAX_*), and its salt."""
    if not (1 <= p <= _ARGON_MAX_P and 8 * p <= m <= _ARGON_MAX_M and 1 <= t <= _ARGON_MAX_T):
        return False
    return m * t <= 4 * _ARGON_M * _ARGON_T and 16 <= len(salt) <= 64


def _parse_enc_header2(body):
    """A version-2 archive's (refusal, (salt, m, t, p, aad), nonce + ciphertext); None and why when refused.

    The bound (_ARGON_MAX_*) is checked before anything is derived: the header decides the cost.
    """
    rest = body[len(_ENC_MAGIC2):]
    nl = rest.find(b"\n")
    if nl < 0:
        return "The encrypted backup's header is damaged.", None, None
    try:
        head = json.loads(rest[:nl].decode("utf-8"))
        salt = base64.b64decode(head["salt"])
        m, t, p = int(head["m"]), int(head["t"]), int(head["p"])
    except Exception:
        return "The encrypted backup's header is damaged.", None, None
    if head.get("kdf") != "argon2id" or head.get("cipher") != "aes-256-gcm":
        return "This backup uses an encryption scheme this panel does not know.", None, None
    if not _argon_params_ok(m, t, p, salt):
        return ("The encrypted backup's header asks for parameters this panel will not use.",
                None, None)
    token = rest[nl + 1:]
    if len(token) < _GCM_NONCE + 16:
        return "The encrypted backup's header is damaged.", None, None
    return "", (salt, m, t, p, body[:len(_ENC_MAGIC2) + nl + 1]), token


def _parse_enc_header(body):
    """Split an encrypted archive's bytes into its KDF parameters and its Fernet token.

    Returns (refusal, params, token). `params` is (salt, n, r, p) and `token` the encrypted
    payload; when this panel will not decrypt the file, both are None and `refusal` says why.
    """
    if not body.startswith(_ENC_MAGIC):
        return "That file is not an encrypted panel backup.", None, None
    rest = body[len(_ENC_MAGIC):]
    nl = rest.find(b"\n")
    if nl < 0:
        return "The encrypted backup's header is damaged.", None, None
    try:
        head = json.loads(rest[:nl].decode("utf-8"))
        salt = base64.b64decode(head["salt"])
        n, r, p = int(head["n"]), int(head["r"]), int(head["p"])
    except Exception:
        return "The encrypted backup's header is damaged.", None, None
    # The header is part of the FILE, so these are only as trustworthy as the archive (an archive
    # can be uploaded for a restore), and they decide what the derivation costs: scrypt needs about
    # 128·n·r bytes and time in proportion to n·r·p. An earlier ceiling (2**20, 32, 16) was 4 GiB
    # and minutes of work from one file. The bound is _SCRYPT_MAX_*: one step above the
    # parameters this panel writes, and every archive it wrote before them is below it.
    if (not (2 ** 12 <= n <= _SCRYPT_MAX_N) or not (1 <= r <= _SCRYPT_MAX_R)
            or not (1 <= p <= _SCRYPT_MAX_P) or len(salt) > 64):
        return ("The encrypted backup's header asks for parameters this panel will not use.",
                None, None)
    if head.get("kdf") != "scrypt":
        return "This backup uses an encryption scheme this panel does not know.", None, None
    return "", (salt, n, r, p), rest[nl + 1:]


class PassphraseUnreadable(Exception):
    """A backup passphrase IS configured, but this host cannot decrypt it.

    Its own exception because the only safe response is to REFUSE: writing the archive would
    produce a plaintext copy of every secret the panel holds, named as though it were encrypted.
    """


def get_passphrase():
    """The configured backup passphrase, or "" when backups are unencrypted.

    Stored ENCRYPTED in config.json (under cred_key), which matters for the case this whole
    feature is about: config.json travels inside the archive, so a leaked archive would otherwise
    carry its own passphrase in the clear. It cannot be decrypted without cred_key, which lives
    only on the panel host.
    """
    try:
        _cfg = load_config()
        stored = _cfg.get("backup_passphrase") or ""
    except Exception:
        _log.debug("could not read the panel config", exc_info=True)
        raise PassphraseUnreadable("the panel config could not be read")
    if is_unreadable(_cfg):
        # load_config() does not raise for a config.json it could not parse — it hands back
        # defaults, which carry no passphrase. Read as "not configured", that wrote the daily
        # archive (panel.db, secret_key, cred_key) in the clear for an operator who set one.
        raise PassphraseUnreadable("the panel config could not be read")
    if not stored:
        return ""                     # genuinely not configured: unencrypted backups are the ask
    value = decrypt_secret(stored)
    if not value:
        # Configured, and this host cannot decrypt it — a rotated, restored or replaced cred_key.
        # decrypt_secret answers "" for that, the same answer it gives for "nothing configured",
        # and create_backup read that as "backups are unencrypted": it wrote the archive in the
        # CLEAR, without the .enc suffix that would have shown it, on the daily schedule, with
        # nobody watching. The archive carries panel.db, config.json, secret_key AND cred_key —
        # so the failure hands over the whole key set. Proven by execution with a real Fernet
        # token encrypted under a different key: is_encrypted -> True, decrypt_secret -> "".
        raise PassphraseUnreadable(
            "a backup passphrase is configured but cannot be decrypted on this host")
    return value


# OWASP Authentication Cheat Sheet, "Implement Proper Password Strength Controls": without MFA, a
# password shorter than 15 characters is weak, and nothing but this passphrase stands between a copied
# archive and every secret in it. A fixed floor (it was 12); one set before keeps working, and the
# Backups card says when it is shorter than this (get_settings' passphrase_short).
MIN_PASSPHRASE_LEN = 15


def set_passphrase(passphrase):
    """Set (or clear, with "") the backup passphrase.

    Existing archives are NOT re-encrypted — they keep whatever they were written with, which is
    why restore accepts an explicit one.

    Raises ValueError below MIN_PASSPHRASE_LEN. The route checks this too and returns a friendly
    message, but the rule lives HERE as well: this is the only thing standing between a leaked
    archive and every secret in it, and a second caller — a manage.py subcommand, a setup step —
    would otherwise set a two-character passphrase with nothing objecting.
    """
    if passphrase and len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValueError("Backup passphrase must be at least %d characters." % MIN_PASSPHRASE_LEN)
    value = encrypt_secret(passphrase) if passphrase else ""

    def _mut(cfg):
        cfg["backup_passphrase"] = value

    update_config(_mut)
    return bool(passphrase)


DEFAULT_KEEP_DAYS = 14

# How many panel backups may be retained, in days. Named rather than inlined into the clamp because
# the UI now lets the number be TYPED rather than picked from a list, so the browser needs the same
# bound the server enforces — /api/panel/backups hands these out (see keep_limits).
MIN_KEEP_DAYS, MAX_KEEP_DAYS = 1, 365
# Game-server backups are whole game directories — gigabytes each — so the ceiling is far lower
# than the panel's own. This was already the effective maximum: it is what the clamp used, and the
# dropdown it replaces stopped at 30.
MIN_FULL_KEEP, MAX_FULL_KEEP = 1, 30
# The backup INTERVAL shares the panel bound; 0 means "off" so it has no floor of its own.
MAX_INTERVAL_DAYS = 365


def keep_limits():
    """The bounds the UI must not let a typed value exceed.

    So the number field and the clamp below cannot disagree. A dropdown could not be wrong; a text
    box can, so it is told.
    """
    return {"keep_days": {"min": MIN_KEEP_DAYS, "max": MAX_KEEP_DAYS},
            "full_keep": {"min": MIN_FULL_KEEP, "max": MAX_FULL_KEEP}}


def _ensure_dir():
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    try:
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700 is owner-only, for a directory
        os.chmod(BACKUP_DIR, 0o700)
    except OSError:
        _log.debug("could not chmod backups dir", exc_info=True)


def _safe_path(name):
    """Return the backup file named `name` from BACKUP_DIR, or None.

    The returned path is taken from the directory LISTING — never built from the request — and
    `name` must basename-match one of our strictly-named backups, so nothing outside data/backups
    can ever be reached.
    """
    name = os.path.basename(name or "")
    if not _NAME_RE.match(name):
        return None
    for p in BACKUP_DIR.glob(_GLOB):
        if p.name == name and p.is_file():
            return p
    return None


def _snapshot_db(dest):
    """Write a CONSISTENT copy of panel.db to `dest` using SQLite's online-backup API.

    Safe even while the panel is mid-write (WAL), unlike a plain file copy.
    """
    if not os.path.exists(DB_PATH):
        return
    src = sqlite3.connect(str(DB_PATH))
    try:
        dst = sqlite3.connect(str(dest))
        try:
            with dst:
                src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


# A Sentence, because create_backup's refusal is also the {why} of the translated pre-restore
# "safety copy could not be written" sentence, where plain text stayed English.
_R16A_BACKUP_FAILED = i18n.Sentence("Backup failed — see panel logs.")


def create_backup(kind="manual", encrypt=True, passphrase=None):
    """Create a new backup archive; return (True, name) or (False, message).

    `kind` is a short lowercase tag (manual/daily/pre-restore).

    `passphrase` overrides the configured one ("" = write it in the clear); None, the default,
    reads the configured one. `encrypt=False` writes it in the clear whatever is configured, and
    no caller in the panel uses it any more.

    The pre-restore safety copy used encrypt=False, on the reasoning that the passphrase it would
    be written under is about to be overwritten. That was wrong about what is lost: the stored
    COPY of the passphrase is overwritten, not the operator's knowledge of it, and restore_backup
    takes one typed in. Meanwhile every restore left a plaintext archive of panel.db, secret_key
    and cred_key — every stored SSH credential — in the directory the operator had turned
    encryption on for so it could be synced off the box, and nothing ever pruned it. See
    _restore_validated for how it is encrypted now.
    """
    kind = re.sub(r"[^a-z]", "", (kind or "manual").lower()) or "manual"
    _ensure_dir()
    try:
        passphrase = _backup_passphrase(encrypt, passphrase)
    except PassphraseUnreadable as exc:
        # Refuse. The alternative is a plaintext archive of panel.db, config.json, secret_key and
        # cred_key that looks like a successful encrypted backup.
        _log.error("backup refused: %s", exc)
        return False, i18n.Sentence("Backup refused: a passphrase is configured but could not be "
                                    "decrypted on this host, and writing the archive would leave it "
                                    "unencrypted. Check data/cred_key, or clear the backup passphrase "
                                    "to take plain backups deliberately.")
    name, dest = _claim_archive_name(kind, passphrase)
    if dest is None:
        return False, _R16A_BACKUP_FAILED
    # mkdtemp INSIDE the try: the archive name is already claimed (a 0-byte file), and a mkdtemp
    # that raised (an unusable TMPDIR, a full /tmp) left that empty file behind. list_backups
    # counted it as today's daily, so daily_backup_tick took no backup for 23 h, and the Backups
    # page listed a "backup" that cannot be restored.
    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix="lgsm-bk-")
        _write_archive(tmp, dest, passphrase)
        return True, name
    except Exception:
        _log.exception("backup creation failed")
        try:
            os.remove(dest)
        except OSError:
            _log.debug("could not remove partial backup", exc_info=True)
        return False, _R16A_BACKUP_FAILED
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


def _backup_passphrase(encrypt, passphrase):
    """The passphrase create_backup() writes under ("" = in the clear).

    "" when `encrypt` is False, the configured one when `passphrase` is None, else `passphrase`.
    Raises PassphraseUnreadable when the configured one is needed and cannot be decrypted.
    """
    if not encrypt:
        passphrase = ""  # nosec B105 - empty means "not encrypted", not a stored secret
    elif passphrase is None:
        passphrase = get_passphrase()
    return passphrase


def _claim_archive_name(kind, passphrase):
    """Create an empty archive file under a free name; return (name, dest), dest None on failure.

    The name is CLAIMED (O_EXCL), not just computed. It is the time to the second, and it used to
    be opened for writing without asking whether it was taken: a second backup of the same kind
    in that second overwrote the first archive, and when the second then failed, create_backup's
    cleanup os.remove()d the name — deleting a backup already reported to its caller as taken. A
    taken name moves on to the next second; the name only has to be unique, and still sorts.
    """
    _now = time.time()
    for _bump in range(10):
        name = "panel-backup-%s-%s.tar.gz%s" % (
            time.strftime("%Y%m%d-%H%M%S", time.localtime(_now + _bump)), kind,
            ENC_SUFFIX if passphrase else "")
        try:
            os.close(os.open(str(BACKUP_DIR / name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            continue
        except OSError:
            _log.exception("backup creation failed")
            return name, None
        return name, BACKUP_DIR / name
    _log.error("backup creation failed: no free archive name")
    return None, None


# An archive is packed under a dot-name no listing matches and takes its claimed name once whole. A
# process killed while packing used to leave a cut-short archive under the final name: the newest
# "daily", so no other was taken for a day.
_PARTIAL_GLOB = ".packing-*.part"
_PARTIAL_STALE = 6 * 3600


def _sweep_partials(now=None):
    """Remove what a backup cut off while packing left: its partial file, and its claimed, empty name."""
    now = time.time() if now is None else now
    empties = (p for p in BACKUP_DIR.glob(_GLOB) if _NAME_RE.match(p.name))
    for path in [*BACKUP_DIR.glob(_PARTIAL_GLOB), *empties]:
        try:
            st = path.stat()
            if now - st.st_mtime > _PARTIAL_STALE and (st.st_size == 0 or path.name.startswith(".")):
                path.unlink()
        except OSError:
            continue


def _write_archive(tmp, dest, passphrase):
    """Stage the members in the temp dir `tmp` and write the archive to the claimed `dest`.

    Encrypted under `passphrase` when it is set. Raises on any failure; create_backup cleans up.
    The packing is seconds of compression on a large history, so it runs on a worker thread
    (run_off_hub) and the panel keeps answering. The copy comes first and stays here, so the key
    ring's lock is never held while a thread is waited for.
    """
    from panel.security.auth import run_off_hub   # lazy: auth pulls in the models and Flask
    # Under the key ring's lock: a rotation or the removal of a retired key between the database
    # copy and the key copy would pair panel.db with a ring missing a key its values need.
    with cred_key_lock():
        _snapshot_db(os.path.join(tmp, "panel.db"))
        for src, member in ((CONFIG_FILE, "config.json"), (SECRET_FILE, "secret_key"),
                            (CRED_KEY_FILE, "cred_key")):
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(tmp, member))
    partial = BACKUP_DIR / (".packing-%s.part" % os.path.basename(str(dest)))
    try:
        run_off_hub(_pack_archive, tmp, partial, passphrase)
        os.replace(str(partial), str(dest))
    finally:
        partial.unlink(missing_ok=True)


def _pack_archive(tmp, dest, passphrase):
    """The archive of the members staged in `tmp`, compressed (and encrypted) to `dest`."""
    # Built inside the temp dir when encrypting, so a plaintext archive never exists in
    # data/backups even briefly — a crash mid-encrypt must not leave an unencrypted skeleton
    # key sitting in the directory the user thinks is encrypted.
    staged = os.path.join(tmp, "archive.tar.gz") if passphrase else str(dest)
    with tarfile.open(staged, "w:gz") as tar:
        for member in _MEMBERS:
            fp = os.path.join(tmp, member)
            if os.path.exists(fp):
                tar.add(fp, arcname=member)
    if passphrase:
        _encrypt_archive(staged, str(dest), passphrase)
    else:
        os.chmod(dest, 0o600)
    # On the disk before it takes its name, so a host going down cannot leave the name on half a file.
    with open(str(dest), "rb") as packed:
        os.fsync(packed.fileno())


def list_backups():
    """All backups, newest first: [{name, size, created(epoch), kind}]."""
    _ensure_dir()
    out = []
    for p in BACKUP_DIR.glob(_GLOB):
        if not _NAME_RE.match(p.name):
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        if not st.st_size:
            continue            # a name claimed by a backup still packing, or cut off while it was
        enc = is_encrypted_backup(p.name)
        tail = p.name.rsplit("-", 1)[-1]
        kind = tail[:-len(".tar.gz" + (ENC_SUFFIX if enc else ""))]
        out.append({"name": p.name, "size": st.st_size, "created": int(st.st_mtime),
                    "kind": kind, "encrypted": enc})
    out.sort(key=lambda b: b["created"], reverse=True)
    return out


def delete_backup(name):
    p = _safe_path(name)
    if not p:
        return False, "No such backup."
    try:
        p.unlink()
        return True, "Backup deleted."
    except OSError:
        _log.exception("backup delete failed")
        return False, "Could not delete the backup."


def prune_backups(keep_days=None):
    """Remove daily backups older than keep_days; return the number removed.

    Manual/pre-restore backups are kept — the user made those deliberately.
    """
    if keep_days is None:
        keep_days = _r15a_cfg_int(load_config().get("backup_keep_days", DEFAULT_KEEP_DAYS),
                                  DEFAULT_KEEP_DAYS)
    # Both bounds, as get_settings shows it: a hand-edited 100000 read as "kept 365 days" on the
    # Backups page while this kept every daily archive (panel.db and both keys) until the disk filled.
    keep_days = max(MIN_KEEP_DAYS, min(MAX_KEEP_DAYS, keep_days))
    cutoff = time.time() - keep_days * 86400
    removed = 0
    for b in list_backups():
        if b["kind"] == "daily" and b["created"] < cutoff:
            ok, _ = delete_backup(b["name"])
            removed += 1 if ok else 0
    return removed


class DailyBackupFailed(RuntimeError):
    """A daily panel backup was due and none was made; str() is create_backup's reason."""


def daily_backup_tick():
    """Take a daily backup when one is due; called periodically by the panel's background thread.

    If daily backups are enabled and the newest daily one is >~24h old (or none exists), make one
    and prune old dailies. With a time of day set (Settings > Schedules), one is taken at the first
    pass after that time once the newest daily backup is older than it; the backup ticker passes
    hourly, so within the hour after. Cheap no-op otherwise. True when a backup was taken, False
    when none was due; one that was due and failed raises DailyBackupFailed.
    """
    from panel.services import schedules as _sched   # lazy: services import ops, not the reverse
    cfg = load_config()
    if not cfg.get("backup_enabled", True):
        return False
    _sweep_partials()
    dailies = [b for b in list_backups() if b["kind"] == "daily"]
    newest = dailies[0]["created"] if dailies else 0
    at = _sched.backup_at()
    if at is not None:
        if not _sched.due_at_slot(at, newest):
            return False
    elif time.time() - newest < 23 * 3600:      # ~daily, with slack so a slightly-early tick is fine
        return False
    ok, why = create_backup("daily")
    if not ok:
        raise DailyBackupFailed(why)
    prune_backups()
    return True


# When the running streak of failed daily panel backups began, kept in config.json so a restart (the
# panel restarts daily on a self-update) does not start it over; in memory too, for when config.json
# refuses the write.
_DAILY_FAILING = "daily_backup_failing_since"
_daily_failing = [0]


def daily_failure_is_news():
    """Note a failed daily backup; True only for the first since the last one that worked."""
    if _daily_failing[0] or _r15a_cfg_int(load_config().get(_DAILY_FAILING, 0), 0):
        return False
    now = _daily_failing[0] = int(time.time())
    try:
        update_config(lambda cfg: cfg.update({_DAILY_FAILING: now}))
    except Exception:  # noqa: BLE001 - the mark in memory stands
        _log.warning("could not save that the daily backup is failing", exc_info=True)
    return True


def daily_worked():
    """No daily backup is owed: a streak of failures is over, so the next failure is news again."""
    _daily_failing[0] = 0
    if load_config().get(_DAILY_FAILING):
        update_config(lambda cfg: cfg.pop(_DAILY_FAILING, None))


def _service_restart_launcher(script_path):
    """systemd-run argv that runs `script_path` DETACHED.

    Detached, it survives the panel stop/restart the script performs. Mirrors system_ops'
    service-model detection: per-user vs system unit.
    """
    user_unit = os.path.expanduser("~/.config/systemd/user/linuxgsm-panel.service")
    system_unit = "/etc/systemd/system/linuxgsm-panel.service"
    if os.path.exists(user_unit) or not os.path.exists(system_unit):
        return ["systemd-run", "--user", "--collect", "/bin/bash", script_path]
    return ["sudo", "systemd-run", "--collect", "/bin/bash", script_path]


# One restore at a time. Staging is a FIXED directory (DATA_DIR/.restore-stage — the helper's
# restore verb takes no path, see _restore_validated), and _stage_archive begins by deleting it.
# Two restores in flight — two tabs, a double-click, the wizard and the Backups page — therefore
# shared one directory: the second's rmtree + extract ran while the first was between its extract
# and its dispatch (the safety copy and the scrypt decrypt both yield), so the swap could install
# panel.db from one archive beside cred_key from another. That pairing is the one that cannot be
# undone: every stored SSH credential in the database is encrypted under a key no longer on disk.
# Held across decrypt, validation, staging AND dispatch, and a second restore is REFUSED rather
# than queued — the first one restarts the panel, and running the second after it would be a
# restore nobody is watching. (What is left is the second or so between a dispatch returning and
# the detached swap stopping the panel; a restart there is already under way.)
_restore_lock = threading.Lock()
# When this process last DISPATCHED a restore. The lock is released as soon as the dispatch
# returns, but the swap itself (stop, copy, start) runs later in the detached unit; a self-update
# launched in that window would snapshot the pre-swap database and could roll back onto it. The
# swap's last step removes the staging directory (the helper's panel-restore in a `finally`, the
# legacy script as its last line), so "dispatched, and the stage is still there" is a swap not yet
# done. The grace bounds it: a stage a dead swap left behind blocks nothing for longer than that.
_r12a_restore_dispatched = {"ts": 0.0}
_RESTORE_SWAP_GRACE = 120


def restore_pending():
    """Whether a restore is in flight here: held, or dispatched and its detached swap not yet over."""
    if _restore_lock.locked():
        return True
    return ((time.time() - _r12a_restore_dispatched["ts"]) < _RESTORE_SWAP_GRACE
            and os.path.isdir(os.path.join(str(DATA_DIR), ".restore-stage")))


def restore_needs(ok, msg):
    """What a refused restore asks of the operator: RESTORE_NEEDS_KEY (its passphrase), _SKIP_SAFETY, or "".

    Read from WHICH refusal restore_backup answered (its constant, or the Sentence's template),
    never from the words: the message the viewer sees is translated.
    """
    if ok:
        return ""
    said = getattr(msg, "template", msg)
    if said in (_R16C_LOCKED_NO_KEY, _R16C_KEY_DID_NOT_OPEN, _R16C_STORED_KEY_UNREADABLE):
        return RESTORE_NEEDS_KEY
    if said == _R16C_SAFETY_COPY_FAILED:
        return RESTORE_NEEDS_SKIP_SAFETY
    return ""


def restore_backup(name, passphrase=None, skip_safety_backup=False):
    """Restore a backup, unless another is in flight; see _restore_lock. Returns (ok, message)."""
    if not _restore_lock.acquire(blocking=False):
        return False, ("Another restore is already in progress. Wait for it to finish — the panel "
                       "restarts when it does.")
    try:
        # Nor over a running self-update. install.sh snapshots the database and rolls back to that
        # snapshot when the new version fails its health check, so a restore swapped in under it
        # could be overwritten by the pre-update copy. The lock is taken FIRST, so a self-update
        # launched from here on sees it (_launch_installer refuses while it is held).
        from panel.ops import system_ops as _so
        if _so._update_in_progress():
            return False, ("A panel update is being installed right now — restore once it has "
                           "finished.")
        # Nor beside a database repair launched in the seconds before the panel stops for it.
        if _so._r30a_repair_starting():
            return False, _so.R30A_REPAIR_STARTING_RESTORE
        ok, msg = _restore_backup_locked(name, passphrase, skip_safety_backup)
        if ok:
            _r12a_restore_dispatched["ts"] = time.time()
        return ok, msg
    finally:
        _restore_lock.release()


def _restore_backup_locked(name, passphrase=None, skip_safety_backup=False):
    """Restore a backup. Destructive; returns (ok, message). The caller holds _restore_lock.

    Take an automatic pre-restore safety backup, then swap the DB/config/keys into place and
    restart the panel — all from a DETACHED unit so it survives the panel stopping. The panel goes
    down for a few seconds.

    `passphrase` is for an encrypted archive; when omitted the configured one is used. Restoring
    onto a FRESH install is the case that needs it passed explicitly — that panel has no
    config.json yet, and the passphrase it would need is inside the archive it cannot open.

    `skip_safety_backup` is the operator's answer to "the safety copy could not be written, go
    ahead anyway" — see _restore_validated. It is not a default because the thing being
    overwritten includes cred_key, without which every stored SSH credential is unreadable.
    """
    src = _safe_path(name)
    if not src:
        return False, "No such backup."

    # Decrypt FIRST, into a temp file, and only then validate. Nothing about the live install is
    # touched — not even the pre-restore safety backup — until the archive has been opened and
    # checked, so a wrong passphrase or a tampered file costs nothing.
    _dec_tmp = None
    if is_encrypted_backup(src.name):
        _dec_tmp, src, refusal = _decrypt_for_restore(src, passphrase)
        if _dec_tmp is None:
            return False, refusal

    try:
        # Validate the archive up front (members only, no path escapes) before we touch anything:
        # its shape header by header first (_upload_bomb_refusal), which bounds what the reads
        # after it unpack, for a decrypted archive as for a plain one.
        refusal = _shape_refusal(src, _restore_unpack_bound())
        if refusal:
            return False, refusal

        # The ROWS, before anything about the live install is touched — see _restore_db_refusal.
        refusal = _restore_db_refusal(src)
        if refusal:
            return False, refusal

        # The ORIGINAL name, not src: for an encrypted archive src is now a temp file, and the
        # user-facing message must still say which backup they restored.
        return _restore_validated(src, os.path.basename(str(name)),
                                  skip_safety_backup=skip_safety_backup,
                                  operator_passphrase=passphrase)
    finally:
        if _dec_tmp:
            shutil.rmtree(_dec_tmp, ignore_errors=True)


def _decrypt_for_restore(src, passphrase):
    """Decrypt the encrypted archive `src` into a fresh temp dir; return (dec_tmp, plain, refusal).

    On success `dec_tmp` is the temp dir the caller removes and `plain` the decrypted archive in
    it. On failure the temp dir is already gone, `dec_tmp` is None, `plain` is `src` unchanged,
    and `refusal` is the message for the operator.
    """
    _dec_tmp = tempfile.mkdtemp(prefix="lgsm-bk-dec-")
    plain = os.path.join(_dec_tmp, "archive.tar.gz")
    try:
        # An operator-supplied passphrase wins; only fall back to the stored one. If THAT is
        # unreadable, say so plainly — the alternative is an "incorrect passphrase" error that
        # sends someone hunting for a typo when the real problem is cred_key.
        _pp = passphrase if passphrase else get_passphrase()
    except PassphraseUnreadable:
        shutil.rmtree(_dec_tmp, ignore_errors=True)
        # A LITERAL, not the exception. Its text is a fixed string of ours, so interpolating it
        # leaked nothing — but it is still an exception object flowing into an HTTP response
        # (CodeQL py/stack-trace-exposure flagged exactly that), and the shape is the problem:
        # the next person to raise this with a path, a filename or a decryption detail in the
        # message would ship it to the browser without noticing. The log keeps the detail.
        _log.warning("restore refused: the stored backup passphrase could not be decrypted")
        return None, src, _R16C_STORED_KEY_UNREADABLE
    ok, msg = _decrypt_archive(str(src), plain, _pp)
    if not ok:
        shutil.rmtree(_dec_tmp, ignore_errors=True)
        return None, src, msg
    return _dec_tmp, _pathlib.Path(plain), ""


def _archive_members_refusal(src):
    """Why the tar.gz at `src` is not a panel backup restore may unpack, or "" when it is.

    Members only, no path escapes: every name one of _MEMBERS, and none of them anything but a
    regular file.
    """
    try:
        with tarfile.open(src, "r:gz", tarinfo=_ArchiveMember) as tar:
            members = tar.getmembers()
        names = [m.name for m in members]
        # Every member a REGULAR file, too. The extraction in _restore_validated copies only
        # regular members, so a `cred_key` that is a directory or a link was skipped and the LIVE
        # key stayed — while the row check, reading that same member, got no key and skipped
        # every encrypted value as unreadable after the restore. The live key reads them. No
        # archive create_backup writes holds anything else: it copies each member with copy2
        # first.
        if (not names or any(n not in _MEMBERS for n in names)
                or not all(m.isfile() for m in members)):
            return "Backup archive looks invalid."
    except Exception:
        _log.exception("backup archive unreadable")
        return "Could not read the backup archive."
    return ""


# ── An archive uploaded from the browser ───────────────────────────────────────────────────────
# Written in pieces to a part file in BACKUP_DIR (a dot-name no listing or prune matches), then, once
# whole, checked as restore_backup checks one before it is listed: a plain archive's members
# (_archive_members_refusal) and its database's rows (_restore_db_refusal), and an encrypted one's
# header (_parse_enc_header2, or _parse_enc_header for a version-1 file; its contents need the
# passphrase, which restore asks for). Then it is
# moved under a name this panel generates (_claim_archive_name, kind "upload"). Never a name or a
# path from the browser.
UPLOAD_MAX = 512 * 1024 * 1024        # an encrypted archive is decrypted whole in memory at restore
UPLOAD_CHUNK = 4 * 1024 * 1024
# What an uploaded archive may unpack to: this many times its size, plus the slack. A panel database
# packs to about a third to a tenth of its size.
_UPLOAD_RATIO, _UPLOAD_SLACK = 20, 256 * 1024 * 1024
_UPLOAD_PART = re.compile(r"[0-9a-f]{32}")
_UPLOAD_STALE = 2 * 3600


def upload_part_path(uid):
    """The part file of upload `uid` (32 hex digits), in BACKUP_DIR; ValueError for any other id."""
    if not isinstance(uid, str) or not _UPLOAD_PART.fullmatch(uid):
        raise ValueError("bad upload id")
    base = os.path.realpath(str(BACKUP_DIR))
    path = os.path.realpath(os.path.join(base, ".upload-%s.part" % uid))
    if os.path.dirname(path) != base or not path.startswith(base + os.sep):
        raise ValueError("bad upload id")
    return _pathlib.Path(path)


def upload_sweep_stale(now=None):
    """Remove every upload part file not written for _UPLOAD_STALE seconds (one a restart cut off, too)."""
    now = time.time() if now is None else now
    try:
        olds = list(BACKUP_DIR.glob(".upload-*.part"))
    except OSError:
        return
    for old in olds:
        try:
            if now - old.stat().st_mtime > _UPLOAD_STALE:
                old.unlink()
        except OSError:
            continue


def upload_begin(uid, size):
    """Create upload `uid`'s empty part file (0600), once a stale one is gone. Returns a refusal or ""."""
    _ensure_dir()
    upload_sweep_stale()
    if shutil.disk_usage(str(BACKUP_DIR)).free < int(size) + _UPLOAD_SLACK:
        return "There is not enough free space for this upload."
    try:
        os.close(os.open(str(upload_part_path(uid)), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except OSError:
        _log.exception("could not start a backup upload")
        return "The upload could not be started."
    return ""


def upload_append(uid, offset, data):
    """Append `data` to upload `uid` when its part file is exactly `offset` bytes. -> (ok, size now)."""
    path = upload_part_path(uid)
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return False, -1
    try:
        size = os.fstat(fd).st_size
        if size != int(offset):
            return False, size
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        return True, os.fstat(fd).st_size
    finally:
        os.close(fd)


def upload_discard(uid):
    """Remove upload `uid`'s part file, if it is there."""
    try:
        upload_part_path(uid).unlink()
    except (OSError, ValueError) as e:
        _log.debug("no upload part file to remove: %s", type(e).__name__)


_R30_PAST_FREE = ("The archive says it unpacks to more than the free disk space the restore unpacks into, so "
                  "it was not restored. Nothing on this panel was changed.")


# A tar record that describes the next member (its long name, its pax values) and its largest size here.
# The panel's own archives hold pax records of some 30 bytes (a member's time).
_TAR_NOTES = frozenset((tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                        tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK))
_TAR_NOTE_MAX = 64 * 1024


class _ArchiveMember(tarfile.TarInfo):
    """A member of an archive someone may have made by hand: what tarfile reads whole is bounded.

    tarfile reads a describing record into memory before it hands out any member, so no check of the
    members sees it: a 300 KB archive with one of 300 MB of zeros took 600 MB. _proc_member is the
    method tarfile gives subclasses for this. A sparse member's map is read the same way, and the
    panel writes none.
    """

    def _proc_member(self, *args):
        if self.type == tarfile.GNUTYPE_SPARSE or (self.type in _TAR_NOTES and self.size > _TAR_NOTE_MAX):
            raise tarfile.ReadError("a record no panel backup holds")
        return super()._proc_member(*args)

    def _proc_gnusparse_10(self, *_args):
        raise tarfile.ReadError("a sparse member")


def _shape_refusal(path, bound=None):
    """Why the plain tar.gz at `path` is not a panel backup by its headers, or "" when it is.

    Reading a header unpacks everything before it, seconds of work on a large archive, so both reads
    run on a worker thread (run_off_hub) and the panel keeps answering.
    """
    from panel.security.auth import run_off_hub   # lazy: auth pulls in the models and Flask
    return run_off_hub(_upload_bomb_refusal, path, bound) or run_off_hub(_archive_members_refusal, path)


def _upload_bomb_refusal(path, bound=None):
    """Why the plain tar.gz at `path` is not shaped like a panel backup, read one header at a time, or "".

    Before anything reads the archive whole (getmembers, the database copy, the staging): it stops at
    the first header that names anything but one of _MEMBERS, or is one member too many, or brings
    what the members declare past `bound` bytes. So a member of a few hundred GB of zeros is never
    unpacked, and a tar of millions of empty headers is not held in memory header by header.

    `bound` None is an upload's: _UPLOAD_RATIO times the archive's size plus _UPLOAD_SLACK. A restore
    passes the free space it unpacks into (_restore_unpack_bound) instead: a panel's own backup copies
    panel.db page for page, free pages too, and must never be refused for packing well.
    """
    past = _R30_PAST_FREE
    if bound is None:
        bound = os.path.getsize(path) * _UPLOAD_RATIO + _UPLOAD_SLACK
        past = "The archive says it unpacks to far more than a panel backup does, so it was not read further."
    try:
        with tarfile.open(str(path), "r:gz", tarinfo=_ArchiveMember) as tar:
            declared = seen = 0
            for member in tar:
                declared += max(0, member.size)
                seen += 1
                if declared > bound:
                    return past
                if seen > len(_MEMBERS) or member.name not in _MEMBERS:
                    return "Backup archive looks invalid."
    except Exception:
        return "Could not read the backup archive."
    return ""


def _restore_unpack_bound():
    """The bytes a restore may unpack: the free space where it copies the database and stages the files.

    The smaller of the temp dir's (_restore_db_refusal's copy) and DATA_DIR's (.restore-stage). When
    either cannot be read, no size bound: the member count and names still hold.
    """
    try:
        return min(shutil.disk_usage(tempfile.gettempdir()).free, shutil.disk_usage(str(DATA_DIR)).free)
    except OSError:
        return float("inf")


def upload_refusal(path):
    """Why the uploaded file at `path` is not a panel backup restore would take, or "" with its kind.

    -> (refusal, encrypted). The order is restore's: the members, then the database.
    """
    try:
        with open(str(path), "rb") as f:
            head = f.read(8192)
    except OSError:
        return "Could not read the backup archive.", False
    if head.startswith(_ENC_MAGIC) or head.startswith(_ENC_MAGIC2):
        parse = _parse_enc_header2 if head.startswith(_ENC_MAGIC2) else _parse_enc_header
        refusal, params, _token = parse(head)
        return (refusal or "", True) if params is None else ("", True)
    return (_shape_refusal(path) or _restore_db_refusal(path)), False


def upload_finish(uid, size):
    """Check upload `uid` (all `size` bytes) and list it under a generated name. -> (ok, name or refusal)."""
    path = upload_part_path(uid)
    try:
        if path.is_symlink() or path.stat().st_size != int(size):
            upload_discard(uid)
            return False, "The upload is incomplete."
    except OSError:
        return False, "The upload is no longer there."
    refusal, encrypted = upload_refusal(path)
    if refusal:
        upload_discard(uid)
        return False, refusal
    name, dest = _claim_archive_name("upload", encrypted)
    if dest is None:
        upload_discard(uid)
        return False, "Backup failed — see panel logs."
    os.replace(str(path), str(dest))
    return True, name


# ── What a restored database may carry ────────────────────────────────────────────────────────
# GHSA-hh39-76g3-wxcx. These are the columns the panel builds commands from: every @validates'd
# shell identifier (models._validate_shell_ident) — a game server's Linux account and LinuxGSM
# script, a host's SSH login and LinuxGSM account. @validates runs on ASSIGNMENT; a row read back
# out of panel.db is never checked, and a restore replaces every row at once. So the archive's
# database is held to the model's own rule here, BEFORE the safety copy, the staging and the swap,
# and a refused restore leaves the live install exactly as it was. The command builders refuse a
# bad account name as well (ssh_manager._core.game_user_cmd); this is what stops one arriving.
# A unit gate keeps this tuple equal to the columns models.py validates with that function.
_RESTORE_IDENT_COLUMNS = (("game_server", "short_name"), ("game_server", "game_type"),
                          ("remote_server", "username"), ("remote_server", "linuxgsm_user"))
# Ports are held to their TYPE only. Each is written into a command somewhere (a cron line's
# host:port, a firewall rule), and SQLite does not enforce INTEGER on a hand-written row, so text
# stored there is text in a command. The RANGE check _validate_port also makes is not repeated
# here: a row from before that validator existed may hold a 0, and refusing a whole install over
# it would protect nothing.
_RESTORE_PORT_COLUMNS = (("game_server", "port"), ("game_server", "query_port"),
                         ("remote_server", "port"))
# A website's account (website_models.Website.account) is the panel's own choice, never typed: exactly
# ws<the row's id>, or NULL while the row is being made. Every command a site runs is `sudo -u` that
# account, so a restored row naming any other account (root, a game account, another site's ws<id>) would
# have the panel act as it. Held here to that exact name, not only to a shape a crafted row could meet.
_RESTORE_WEBSITE_ACCOUNT = ("website", "account")
# Sentences: a row's kind is named inside a refusal shown to the viewer, translated there.
_RESTORE_ROW_LABEL = {"game_server": i18n.Sentence("game server"), "remote_server": i18n.Sentence("host"),
                      "website": i18n.Sentence("website")}


def _restore_fernet(tar, names):
    """The key ring the restored panel will decrypt its columns with.

    That is the archive's own cred_key, or the live one when the archive has none (the restore then
    keeps it). Either form is read: the key ring, or the single Fernet key of an archive written
    before the ring. None if neither can be read — an encrypted value is then unreadable after the
    restore too, and an unreadable column reads as "" (models.UnreadableSecret), which no command
    can be built from.
    """
    from panel.core.cred_keyring import KeyRing
    try:
        if "cred_key" in names:
            raw = tar.extractfile("cred_key").read()
        elif CRED_KEY_FILE.exists():
            raw = CRED_KEY_FILE.read_bytes()
        else:
            return None
        return KeyRing.parse(raw)
    except Exception:
        return None


# The kinds of schema object a panel database is made of: every table comes from models.py through
# create_all() and the ALTER TABLEs in models._migrate, and every index from the models' own Index
# metadata. No version of the panel has created a trigger, a view or a virtual table (grep for
# CREATE TRIGGER / CREATE VIEW over the tree: nothing), so an archive carrying one did not come
# from a panel — and each can CHANGE a value after the row check below has read it. A trigger on
# game_server rewrites short_name the first time the panel updates that row's status; a view
# named game_server computes it from anything. Refused outright rather than inspected.
_RESTORE_DDL_KINDS = ("TABLE", "INDEX")


def _sql_skip(s, i):
    """The index of the first character of `s` from `i` on that is not whitespace or a comment."""
    while i < len(s):
        if s[i].isspace():
            i += 1
        elif s.startswith("--", i):
            j = s.find("\n", i)
            i = len(s) if j < 0 else j + 1
        elif s.startswith("/*", i):
            j = s.find("*/", i + 2)
            i = len(s) if j < 0 else j + 2
        else:
            break
    return i


def _sql_words(s, limit):
    """Up to `limit` leading words of the SQL `s`, upper-cased, past whitespace and comments."""
    words, i = [], 0
    while len(words) < limit:
        i = _sql_skip(s, i)
        m = re.match(r"[A-Za-z_]+", s[i:])
        if not m:
            break           # the end of `s`, or something that is not a word
        words.append(m.group(0).upper())
        i += m.end()
    return words


def _ddl_kind(sql):
    """The kind of object a sqlite_master `sql` makes (TABLE, INDEX, TRIGGER...), or None."""
    # Read the way SQLite's parser reads it — past whitespace, comments and TEMP/UNIQUE — and None
    # when it is not a CREATE at all. Read from the SQL, which is what SQLite RUNS to rebuild its
    # schema when it opens the file, rather than from the `type` column beside it: an older SQLite
    # than the one this was measured on (3.53, which refuses a mismatch as a malformed schema) is
    # not something to rely on.
    words = _sql_words(sql or "", 4)
    if not words or words[0] != "CREATE":
        return None
    rest = [w for w in words[1:] if w not in ("TEMP", "TEMPORARY", "UNIQUE")]
    return rest[0] if rest else None


def _q_ident(name):
    return '"%s"' % str(name).replace('"', '""')


# What _restore_shape can say about a database it will not vouch for. Fixed wording chosen here,
# never text taken from the archive or from an exception: it reaches the browser, and a message
# built from an exception is how internals leak (CodeQL py/stack-trace-exposure).
# A refusal's clauses are i18n.Sentences: put into "its database {problem}" and translated whole there.
_SHAPE_DAMAGED = i18n.Sentence("is damaged — SQLite's own integrity check does not pass")
_SHAPE_OBJECTS = {"TRIGGER": i18n.Sentence("a trigger"), "VIEW": i18n.Sentence("a view"),
                  "VIRTUAL": i18n.Sentence("a virtual table")}


def _integrity_rows(con):
    """Every page of the database checked by SQLite itself, which takes a worker thread on a large one."""
    return con.execute("PRAGMA integrity_check").fetchall()


def _schema_refusal(con):
    """Why the schema of the database on `con` could change or hide a value, or None."""
    from panel.security.auth import run_off_hub   # lazy: auth pulls in the models and Flask
    ok = [r[0] for r in run_off_hub(_integrity_rows, con)]
    if ok != ["ok"]:
        # An index is a SECOND copy of the values it covers, and SQLite answers a query from it
        # whenever it covers every column asked for — measured: with an index whose entries
        # disagree with its table, `SELECT id, short_name FROM game_server` came back from the
        # index while a query for more columns reads the table. So a crafted archive could show a
        # check one value and the panel another. integrity_check compares every index with its
        # table (quick_check does not, and passed that file); the row reads below also say
        # NOT INDEXED, which only matters if this is ever removed.
        return _SHAPE_DAMAGED
    for (sql,) in con.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL"):
        kind = _ddl_kind(sql)
        if kind not in _RESTORE_DDL_KINDS:
            return i18n.Sentence("defines {what}, which no version of the panel creates",
                                 what=_SHAPE_OBJECTS.get(kind) or i18n.Sentence("a schema object"))
    return None


def _table_columns(con, table):
    """{lower-cased column: (declared name, hidden)} of `table` as SQLite resolves it, or {}."""
    # PRAGMA table_xinfo resolves a table name exactly as a query does, whatever case the archive
    # declared it in; {} is "no such table".
    # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query -- table is this module's constant
    info = con.execute("PRAGMA table_xinfo(%s)" % _q_ident(table)).fetchall()
    cols = {}
    for _cid, name, _type, _nn, _dflt, _pk, hidden in info:
        cols.setdefault(str(name).lower(), (name, hidden))
    return cols


def _column_refusal(table, col, cols):
    """Why `table`.`col` cannot be vouched for, given `table`'s _table_columns; or None."""
    if col not in cols:
        # Every one of these columns has been in the schema since the first commit (16cff95) and
        # none is in models._migrate's ALTER TABLE map, so no backup any version of the panel
        # wrote lacks one. A table without it is not the panel's — and every query the restored
        # panel made against it would fail.
        return i18n.Sentence("has a {table} table with no {column} column, which every version of the panel "
                             "has created", table=table, column=col)
    if cols[col][1]:
        # A GENERATED column is recomputed from other columns whenever they change — and the
        # panel updates a game server's status on every poll.
        return i18n.Sentence("computes {table}.{column} from other columns, which no version of the panel does",
                             table=table, column=col)
    return None


def _restore_shape(con):
    """({(table, col): declared column name}, None) for a database's columns, or (None, why)."""
    # The map holds every validated column the database HAS, resolved the way SQLite resolves
    # them; `why` is a fixed sentence, for a database whose shape could change or hide a value
    # from the row check (see _schema_refusal and _column_refusal).
    #
    # Resolved, never matched: SQLite identifiers are case-INSENSITIVE and sqlite_master keeps the
    # spelling a table was created with, so an archive declaring "GAME_SERVER" or "SHORT_NAME" used
    # to be skipped by an exact lookup of 'game_server' — while the ORM's `FROM game_server` read it
    # anyway and served the payload (found in review of the first fix). _table_columns resolves the
    # table as a query does, and the column is picked out by its lower-cased name.
    problem = _schema_refusal(con)
    if problem:
        return None, problem
    found = {}
    for table in {t for t, _c in _RESTORE_IDENT_COLUMNS + _RESTORE_PORT_COLUMNS}:
        cols = _table_columns(con, table)
        if not cols:
            continue          # no such table: the restored panel creates it, empty
        for t, col in _RESTORE_IDENT_COLUMNS + _RESTORE_PORT_COLUMNS:
            if t != table:
                continue
            problem = _column_refusal(table, col, cols)
            if problem:
                return None, problem
            found[(t, col)] = cols[col][0]
    return found, None


# What _stored_plaintext answers for an encrypted value the restored panel will not be able to read.
_UNREADABLE = object()


def _stored_plaintext(val, fernet):
    """`val` as the restored panel will read it: decrypted with the key ring `fernet`, or _UNREADABLE."""
    from panel.core.config import is_encrypted
    if not (isinstance(val, str) and is_encrypted(val)):
        return val
    if not fernet:
        return _UNREADABLE
    try:
        return fernet.decrypt(val)
    except Exception:
        return _UNREADABLE


def _ident_refused(table, rid, col, val):
    """True when the models would refuse to store `val` (plaintext) in `col` of `table` #`rid`."""
    from panel.db.models import _validate_shell_ident
    if val is not None and not isinstance(val, str):
        return True       # a BLOB or a number where a name belongs
    try:
        _validate_shell_ident(col, val)
    except ValueError:
        _log.warning("restore refused: %s #%s %s is not a shell identifier: %r",
                     table, rid, col, (val or "")[:80])
        return True
    return False


def _bad_ident_rows(con, found, fernet):
    """[(table, row id, column)] for each command-bearing name on `con` the models would refuse."""
    bad = []
    for table, col in _RESTORE_IDENT_COLUMNS:
        if (table, col) not in found:
            continue          # the table does not exist (see _restore_shape)
        # By the name SQLite resolved it to, from the TABLE itself (NOT INDEXED): the rows
        # every query of the restored panel will be answered from.
        # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query -- table/column are this module's constants
        for rid, val in con.execute("SELECT id, %s FROM %s NOT INDEXED"  # nosec B608
                                    % (_q_ident(found[(table, col)]), _q_ident(table))):
            val = _stored_plaintext(val, fernet)
            if val is _UNREADABLE:
                continue      # unreadable after the restore as well — see _restore_fernet
            if _ident_refused(table, rid, col, val):
                bad.append((table, rid, col))
    return bad


def website_account_ok(rid, val):
    """Whether website row `rid` may hold account `val`: NULL, or exactly ws<rid> (the name the panel gives it)."""
    from panel.core.validation import WEBSITE_ACCOUNT_RE
    if val is None:
        return True
    return (isinstance(val, str) and isinstance(rid, int) and not isinstance(rid, bool)
            and bool(WEBSITE_ACCOUNT_RE.match(val)) and val == "ws%d" % rid)


def _bad_website_rows(con):
    """([(table, row id, column)] of website rows whose account is not their own ws<id>, None), or ([], why)."""
    table, col = _RESTORE_WEBSITE_ACCOUNT
    cols = _table_columns(con, table)
    if not cols:
        return [], None       # a backup from before websites: the restored panel creates the table, empty
    problem = _column_refusal(table, col, cols)
    if problem:
        return [], problem
    bad = []
    # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query -- table/column are this module's constants
    for rid, val in con.execute("SELECT id, %s FROM %s NOT INDEXED"  # nosec B608
                                % (_q_ident(cols[col][0]), _q_ident(table))):
        if not website_account_ok(rid, val):
            _log.warning("restore refused: website #%s account is not its own ws<id>: %r", rid, str(val)[:40])
            bad.append((table, rid, col))
    return bad, None


def _bad_port_rows(con, found):
    """[(table, row id, column)] for each port on `con` stored as anything but a number or NULL."""
    bad = []
    for table, col in _RESTORE_PORT_COLUMNS:
        if (table, col) not in found:
            continue
        # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query -- table/column are this module's constants
        for rid, kind in con.execute("SELECT id, typeof(%s) FROM %s NOT INDEXED"  # nosec B608
                                     % (_q_ident(found[(table, col)]), _q_ident(table))):
            if kind not in ("integer", "null"):
                _log.warning("restore refused: %s #%s %s is stored as %s, not a number",
                             table, rid, col, kind)
                bad.append((table, rid, col))
    return bad


def _restore_bad_rows(db_path, fernet):
    """(rows the models would refuse, None) for the database at `db_path`, or ([], why)."""
    # The rows are [(table, row id, column)], every one the models would refuse to store in a
    # command-bearing column; `why` is _restore_shape's, for a database whose shape the check
    # cannot vouch for. Raises sqlite3.Error for a file SQLite cannot read.
    #
    # Read-only: nothing in the archive's database runs or changes while it is being checked.
    # check_same_thread off: _schema_refusal hands the connection to a worker thread and waits for it.
    con = sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(db_path), uri=True, check_same_thread=False)
    try:
        found, shape_problem = _restore_shape(con)
        if shape_problem:
            return [], shape_problem
        sites, shape_problem = _bad_website_rows(con)
        if shape_problem:
            return [], shape_problem
        return _bad_ident_rows(con, found, fernet) + _bad_port_rows(con, found) + sites, None
    finally:
        con.close()


def _copy_archive_db(src, db_copy):
    """Unpack archive `src`'s panel.db to `db_copy`. -> (whether it was, a refusal or "", its key's reader)."""
    with tarfile.open(src, "r:gz", tarinfo=_ArchiveMember) as tar:
        names = tar.getnames()
        if "panel.db" not in names:
            return False, "", None
        member = tar.getmember("panel.db")
        if not member.isfile():
            return False, "Backup archive looks invalid.", None
        fernet = _restore_fernet(tar, names)
        with tar.extractfile(member) as fsrc, open(db_copy, "wb") as fdst:
            shutil.copyfileobj(fsrc, fdst)
    return True, "", fernet


def _restore_db_refusal(src):
    """Why the database inside archive `src` must not be restored, or "" when it may be.

    Read from a private temp copy, never in place: nothing about the live install is touched until
    this has answered, and a refusal leaves no trace but the log line naming the rows.
    """
    from panel.security.auth import run_off_hub   # lazy: auth pulls in the models and Flask
    tmpd = tempfile.mkdtemp(prefix="lgsm-bk-chk-")
    try:
        db_copy = os.path.join(tmpd, "panel.db")
        found, refusal, fernet = run_off_hub(_copy_archive_db, src, db_copy)
        if not found:
            return refusal      # "": nothing replaces panel.db, so the live rows stay as they are
        bad, shape_problem = _restore_bad_rows(db_copy, fernet)
    except sqlite3.Error as e:
        _log.warning("restore refused: the backup's panel.db could not be read (%s)", e)
        return ("The database in this backup could not be read, so it was not restored. Nothing "
                "on this panel was changed.")
    except Exception:
        _log.exception("restore refused: the backup's panel.db could not be checked")
        return ("The database in this backup could not be checked, so it was not restored. "
                "Nothing on this panel was changed.")
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    if shape_problem:
        _log.warning("restore refused: the backup's panel.db %s", shape_problem)
        return i18n.Sentence("This backup was not restored: its database {problem}. Nothing on this panel was "
                             "changed.", problem=shape_problem)
    if not bad:
        return ""
    where = [i18n.Sentence("{kind} #{id} ({column})", kind=_RESTORE_ROW_LABEL.get(t, t), id=rid, column=col)
             for t, rid, col in bad[:5]]
    more = len(bad) - 5
    # One whole sentence with and without the "and N more": that clause was spliced in.
    if more > 0:
        return i18n.Sentence(
            "This backup was not restored: its database holds a value the panel will not put in a command "
            "— {rows} and {more} more. Every command for that row would be built from it. Nothing on this "
            "panel was changed; restore a different backup, or correct that row in the archive's panel.db "
            "first.", rows=where, more=more)
    return i18n.Sentence(
        "This backup was not restored: its database holds a value the panel will not put in a command "
        "— {rows}. Every command for that row would be built from it. Nothing on this panel was changed; "
        "restore a different backup, or correct that row in the archive's panel.db first.", rows=where)


def _safety_copy_passphrase(operator_passphrase=None):
    """The passphrase the pre-restore safety copy is written under.

    That is the one configured NOW, before the restore replaces it, or "" when backups are not
    encrypted — the same choice every other backup honours. When a passphrase is configured but
    cannot be decrypted here, the one the operator typed for this restore is used instead; with
    neither, PassphraseUnreadable, and the safety copy is refused rather than written in the clear.

    Returns (passphrase, typed): `typed` True when it is the operator's, because the message that
    names the safety copy has to say which passphrase opens it.
    """
    try:
        return get_passphrase(), False
    except PassphraseUnreadable:
        if operator_passphrase:
            return operator_passphrase, True
        raise


def _restore_validated(src, name, skip_safety_backup=False, operator_passphrase=None):
    """The destructive half, on an archive already decrypted and checked.

    `name` is only for the message shown to the user — `src` is what actually gets unpacked.
    """
    # The safety net, and its result is CHECKED. create_backup swallows every exception and
    # answers (False, "Backup failed — see panel logs.") — a full disk, a BACKUP_DIR whose mode
    # changed, a _snapshot_db failure on a database that is already damaged. Both results were
    # discarded, so execution fell straight through to the destructive verb and the UI still said
    # "the panel will restart in a few seconds" while there was no recovery point at all. Losing
    # cred_key that way means every stored SSH credential is undecryptable.
    #
    # ENCRYPTED when backups are (see create_backup and _safety_copy_passphrase). It was written in
    # the clear, and never pruned, so one restore left a permanent plaintext skeleton key in the
    # directory the operator encrypts precisely because it leaves the machine. After the restore
    # the configured passphrase may be the restored archive's, so the success message says which
    # passphrase opens the safety copy.
    safety, _spp_typed = "", False
    if not skip_safety_backup:
        ok, safety, _spp_typed = _take_safety_copy(operator_passphrase)
        if not ok:
            return False, i18n.Sentence(_R16C_SAFETY_COPY_FAILED, why=safety)

    # A FIXED staging directory inside data/, not a fresh mkdtemp. The helper's restore verb takes
    # no path argument — root copying "whatever is in the directory you name" over the panel's keys
    # would let a caller stage a directory it cannot read and have root hand its contents back — so
    # both sides agree on this one location instead.
    from panel.security.auth import run_off_hub   # lazy: auth pulls in the models and Flask
    stage = run_off_hub(_stage_archive, src)
    if stage is None:
        return False, "Could not extract the backup."

    # STOP the panel first (releases the SQLite file), swap the files, clear the WAL/SHM
    # sidecars (the restored DB is authoritative), then START it again. No `set -e`: even if a
    # copy fails, we must always try to bring the panel back up rather than leave it stopped.
    # The swap itself — stop, copy the four members over the live files, drop the stale WAL/SHM
    # pair, start again, wipe the staging directory. It has to outlive the panel process, so it
    # runs detached.
    #
    # This used to be a bash script the panel WROTE into its own data dir and then handed to
    # `sudo systemd-run`: root executing a file the panel user had just created, out of a directory
    # the panel user owns. Narrowing the sudoers grant would not have touched that. The helper now
    # performs the sequence itself, in root-owned code, reading only the fixed staging path.
    return _dispatch_restore(stage, name, safety, _spp_typed)


def _take_safety_copy(operator_passphrase):
    """Write the pre-restore safety copy; return (ok, safety, typed).

    `safety` is the copy's archive name, or when `ok` is False why it could not be written;
    `typed` is _safety_copy_passphrase's answer to whose passphrase it is encrypted with.
    """
    try:
        _spp, _spp_typed = _safety_copy_passphrase(operator_passphrase)
        ok, safety = create_backup("prerestore", passphrase=_spp)
    except PassphraseUnreadable:
        _log.warning("pre-restore safety copy refused: the stored backup passphrase could not "
                     "be decrypted")
        # A Sentence: it is the {why} of the translated "safety copy could not be written" refusal.
        return False, i18n.Sentence("a backup passphrase is configured but could not be decrypted on "
                                    "this host, so the copy could not be encrypted"), False
    return ok, safety, _spp_typed


def _stage_archive(src):
    """Extract `src`'s members into the fixed staging directory; return its path, or None.

    The logins in the staged database are ended (ops/restore_signins). None when either failed, and
    the staging directory is removed again.
    """
    stage = os.path.join(str(DATA_DIR), ".restore-stage")
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(stage, mode=0o700, exist_ok=True)
    try:
        with tarfile.open(src, "r:gz", tarinfo=_ArchiveMember) as tar:
            for m in tar.getmembers():
                if m.name in _MEMBERS and m.isfile():
                    tar.extract(m, stage)   # names already whitelisted: _archive_members_refusal
        restore_signins.end_restored(stage, str(DB_PATH), str(SECRET_FILE))
    except Exception:
        _log.exception("backup extract failed")
        shutil.rmtree(stage, ignore_errors=True)
        return None
    return stage


def _dispatch_restore(stage, name, safety, typed):
    """Start the detached swap of the staged files; return _restore_validated's (ok, message).

    The helper's panel-restore only on a SYSTEM install. It stops and starts the system unit
    linuxgsm-panel.service as root; on a per-user install that unit does not exist, so the stop
    did nothing and the files were swapped under the RUNNING panel — its open database replaced and
    its WAL deleted beneath it. A per-user install restores as itself, through its own user manager
    (_legacy_restore_dispatch's `systemctl --user`), which is no escalation: it is the panel's own
    account acting on its own files. The test is system_ops._is_system_service, the one
    panel_repair_database and the self-update use, so a host with neither unit file is not a
    system install for any of the three.
    """
    try:
        if _helper_present() and _is_system_service():
            out, err, rc = _run_verb("panel-restore", [], timeout=20)
            if rc == 0:
                return True, _restore_started_msg(name, safety, typed)
            _log.error("restore verb failed: rc=%s %s", rc, (err or out or "")[:200])
            shutil.rmtree(stage, ignore_errors=True)
            from panel.ops import system_ops as _so
            if rc == _so.R1231_INSTALL_RUNNING_RC:
                return False, ("A panel update is being installed right now — restore once it has "
                               "finished.")
            return False, "Could not start the restore."
        # Pre-helper fallback, unchanged in shape: a host that has not re-run install.sh as root
        # still needs to be able to restore, and a per-user install restores this way (above).
        return _legacy_restore_dispatch(stage, name, safety, typed)
    except Exception:
        _log.exception("restore dispatch failed")
        # Nothing will run the cleanup, so don't leave the keys staged either.
        shutil.rmtree(stage, ignore_errors=True)
        return False, "Could not start the restore."


def _restore_started_msg(name, safety, typed_passphrase=False):
    """What the operator is told (an i18n.Sentence, one whole sentence per case).

    It names the safety copy, because that archive IS their way back and it is the only place its
    name appears — the panel is about to restart. Then whose sign-ins are in force after it.
    """
    return i18n.Sentence("{started} Everyone has to sign in again. Accounts, passwords and two-factor sign-in go "
                         "back to the backup's date, and API tokens and SFTP keys can too: change or remove any "
                         "you had replaced since then.", started=_restore_started(name, safety, typed_passphrase))


def _restore_started(name, safety, typed_passphrase):
    """The first part of _restore_started_msg: which backup, and where the previous data is."""
    if safety and is_encrypted_backup(safety):
        # The restore may replace the configured passphrase with the archive's own, so the
        # operator needs to know which one opens this copy: the one they had BEFORE it, or — when
        # that could not be decrypted here — the one they just typed.
        if typed_passphrase:
            return i18n.Sentence("Restoring from {name} — the panel will restart in a few seconds. Your "
                                 "previous data was saved as {safety}, encrypted with the passphrase "
                                 "you entered for this restore.", name=name, safety=safety)
        return i18n.Sentence("Restoring from {name} — the panel will restart in a few seconds. Your "
                             "previous data was saved as {safety}, encrypted with the backup passphrase "
                             "this panel had before the restore.", name=name, safety=safety)
    if safety:
        return i18n.Sentence("Restoring from {name} — the panel will restart in a few seconds. Your "
                             "previous data was saved as {safety}.", name=name, safety=safety)
    return i18n.Sentence("Restoring from {name} — the panel will restart in a few seconds. NO "
                         "pre-restore safety copy was made.", name=name)


# All of the staged members or none, as the helper's _r40_place_as_set does it. A `cp` that failed over a
# live file left it cut short, or a new panel.db beside the old cred_key. The stage is on the live files'
# own file system, so `mv` is a rename; each live file keeps a second name until the set is in place.
_SWAP_FUNCTIONS = """\
keep() {
  [ -e "$2" ] || return 0
  ln "$2" "$2.before-restore" || cp -p "$2" "$2.before-restore" || { rm -f "$2.before-restore"; return 1; }
}
undo() {
  if [ -e "$2.before-restore" ]; then mv -f "$2.before-restore" "$2"
  elif [ ! -e "$1" ]; then rm -f "$2"; fi
}"""


def _staged_pairs(stage):
    """The members the backup had, as (staged file, live file) pairs."""
    return [(os.path.join(stage, member), str(target))
            for member, target in (("panel.db", DB_PATH), ("config.json", CONFIG_FILE),
                                   ("secret_key", SECRET_FILE), ("cred_key", CRED_KEY_FILE))
            if os.path.exists(os.path.join(stage, member))]


def _swap_script_lines(stage):
    """The restore script's lines that put the staged members in place, all of them or none."""
    pairs = _staged_pairs(stage)
    if not pairs:
        return []
    args = ["%s %s" % (_sh(srcf), _sh(target)) for srcf, target in pairs]
    drop_kept = "rm -f " + " ".join(_sh(target + ".before-restore") for _srcf, target in pairs)
    # Every live file is kept before the first is replaced, so an undo always has what it needs.
    steps = [drop_kept, *("chmod 600 " + _sh(srcf) for srcf, _target in pairs),
             *("keep " + a for a in args), *("mv -f " + a for a in args)]
    lines = [_SWAP_FUNCTIONS, "if " + " && ".join(steps) + "; then", "  true"]
    if os.path.exists(os.path.join(stage, "panel.db")):
        # Only with the database replaced: until then they hold the live one's latest commits.
        lines.append("  rm -f %s %s" % (_sh(str(DB_PATH) + "-wal"), _sh(str(DB_PATH) + "-shm")))
    return [*lines, "else", *("  undo " + a for a in args), "fi", drop_kept]


def _legacy_restore_dispatch(stage, name, safety="", typed_passphrase=False):
    """Restore without the helper's verb: write a script and run it under systemd-run.

    A per-user install restores this way through its own user manager (`systemd-run --user`). On a
    system install it is kept ONLY for a host that has the new code but has not had install.sh
    re-run as root (`sudo systemd-run`), which is also the reason the sudoers grant cannot narrow
    yet — see the escalation census in the tests.
    """
    ufl = "--user " if os.path.exists(os.path.expanduser("~/.config/systemd/user/linuxgsm-panel.service")) else ""
    lines = ["#!/bin/bash", "sleep 1",
             "systemctl %sstop linuxgsm-panel.service || true" % ufl, "sleep 1"]
    lines += _swap_script_lines(stage)
    lines += [
        "systemctl %sstart linuxgsm-panel.service || true" % ufl,
        'rm -rf %s' % _sh(stage),
    ]
    script = os.path.join(str(DATA_DIR), "restore.sh")
    with open(script, "w") as f:
        f.write("\n".join(lines) + "\n")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700 is owner-only
    os.chmod(script, 0o700)
    # argv names a fixed script path under DATA_DIR, written at 0700 immediately above, and
    # there is no shell here. The script's CONTENT is composed — every value interpolated into
    # it goes through _sh() (shlex.quote), which is where the scrutiny belongs and is not what
    # this rule inspects.
    #
    # CHECKED. This was Popen with both streams to DEVNULL and the status never read, so it said
    # only that systemd-run was spawned: a refusal (no user manager to ask, `sudo systemd-run`
    # denied) answered "Restoring…" for a restore that never ran, and left the staged plaintext
    # database and both keys in data/.restore-stage. systemd-run returns as soon as the unit has
    # started, with a real status. A raise (timeout, no systemd-run) reaches _dispatch_restore,
    # which wipes the stage the same way.
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    r = subprocess.run(_service_restart_launcher(script),  # nosec B603 - fixed systemd-run argv, no shell
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       text=True, timeout=15, check=False, env=os.environ.copy())
    if r.returncode != 0:
        _log.error("restore launcher failed: rc=%s %s", r.returncode, (r.stderr or "")[:200])
        shutil.rmtree(stage, ignore_errors=True)
        return False, "Could not start the restore."
    return True, _restore_started_msg(name, safety, typed_passphrase)


def _sh(s):
    """Minimal single-quote shell escaping for a filesystem path in the restore script."""
    return "'" + str(s).replace("'", "'\\''") + "'"


def get_settings():
    cfg = load_config()
    keep = _r15a_cfg_int(cfg.get("backup_keep_days", DEFAULT_KEEP_DAYS), DEFAULT_KEEP_DAYS)
    return {"enabled": bool(cfg.get("backup_enabled", True)),
            "keep_days": max(MIN_KEEP_DAYS, min(MAX_KEEP_DAYS, keep)),
            # Whether one is set — NEVER the passphrase itself. It is the only thing standing
            # between a leaked archive and every secret in it, so it does not travel to a browser.
            "encrypt": bool(cfg.get("backup_passphrase")),
            "passphrase_short": _passphrase_short(cfg)}


def _passphrase_short(cfg):
    """Whether the configured passphrase (one set while the floor was lower) is under MIN_PASSPHRASE_LEN.

    Decrypted only when the key file is there: decrypting without it would CREATE a new cred_key
    (the debug report's _passphrase_state reads it the same way).
    """
    from panel.core import config as _cfgmod
    stored = cfg.get("backup_passphrase") or ""
    if not stored or _cfgmod._key_missing(_cfgmod.CRED_KEY_FILE):
        return False
    try:
        value = decrypt_secret(stored)
    except Exception:  # noqa: BLE001 - a note on the card, never a reason to fail the settings read
        return False
    return bool(value) and len(value) < MIN_PASSPHRASE_LEN


def set_settings(enabled=None, keep_days=None):
    def _mut(cfg):   # update_config: race-safe read-modify-write under the config lock
        if enabled is not None:
            cfg["backup_enabled"] = bool(enabled)
        if keep_days is not None:
            try:
                cfg["backup_keep_days"] = max(MIN_KEEP_DAYS, min(MAX_KEEP_DAYS, int(keep_days)))
            # OverflowError: the value arrives from a JSON body, where Python's json reads
            # `Infinity` as a float whose int() raises it — past this except, out of update_config,
            # and the settings save answered 500. Same for the two below.
            except (TypeError, ValueError, OverflowError):
                _log.debug("ignored invalid keep_days", exc_info=True)
    update_config(_mut)
    return get_settings()


# ── Full backups (game server files, via LinuxGSM's own backup) ──────────────
# Space-heavy, so they run on their own (longer) interval and keep only a few per server.
DEFAULT_FULL_INTERVAL = 7   # days; 0 = off
DEFAULT_FULL_KEEP = 2       # LinuxGSM backups kept per game server


def get_full_settings():
    """The global game-backup defaults (interval, keep) and the manual full run's last/summary."""
    return full_settings_from(load_config())


def full_settings_from(cfg):
    """get_full_settings, from a config dict the caller already read (one read for many servers).

    `last`/`summary` are the MANUAL "Back up game servers now" run's: record_full_backup is their
    only writer. The automatic schedule keeps one clock per server (game_schedules, below).
    """
    def _int(k, d):
        return _r15a_cfg_int(cfg.get(k, d), d)
    return {
        "interval_days": max(0, min(MAX_INTERVAL_DAYS,
                                    _int("full_backup_interval_days", DEFAULT_FULL_INTERVAL))),
        "keep": max(MIN_FULL_KEEP, min(MAX_FULL_KEEP, _int("full_backup_keep", DEFAULT_FULL_KEEP))),
        "last": _int("full_backup_last", 0),
        "summary": cfg.get("full_backup_summary", ""),
    }


def set_full_settings(interval_days=None, keep=None):
    def _mut(cfg):
        if interval_days is not None:
            try:
                cfg["full_backup_interval_days"] = max(0, min(MAX_INTERVAL_DAYS, int(interval_days)))
            except (TypeError, ValueError, OverflowError):
                _log.debug("ignored invalid full interval", exc_info=True)
        if keep is not None:
            try:
                cfg["full_backup_keep"] = max(MIN_FULL_KEEP, min(MAX_FULL_KEEP, int(keep)))
            except (TypeError, ValueError, OverflowError):
                _log.debug("ignored invalid full keep", exc_info=True)
    update_config(_mut)
    return get_full_settings()


def record_full_backup(summary):
    """Persist the time + one-line summary of the most recent full backup."""
    ts, note = int(time.time()), str(summary)[:300]   # runs in the backup thread → update_config
    update_config(lambda cfg: cfg.update({"full_backup_last": ts, "full_backup_summary": note}))


# There is deliberately no "full_backup_due()". The hourly ticker once ran the whole full backup
# when full_backup_last was an interval old; since scheduling moved to per-server clocks the
# ticker only ever reads game_schedules, and full_backup_last is the manual button's alone. The
# function stayed, called by nothing, and both the debug report and the Backups page went on
# reading full_backup_last as if it were the schedule's: "never run" beside a schedule that had
# run every week. Re-wiring it would back every server up twice. Use game_backup_due(sid).


# ── Per-server schedules ─────────────────────────────────────────────────────
# Each game server can override the global default (interval + keep), or inherit it. Overrides
# live in cfg["game_schedules"] keyed by server id; a server's own last-run is tracked there too,
# so scheduled backups are decided (and staggered) per server.
def get_game_schedule(sid):
    """Effective schedule for one server: its override where set, else the global default.

    Returns {interval_days, keep, last, overridden}.
    """
    return game_schedule_from(load_config(), sid)


def game_schedule_from(cfg, sid, defaults=None):
    """get_game_schedule, from a config dict the caller already read.

    `defaults` is full_settings_from(cfg) when the caller has it (a report over every server).
    """
    entry = _game_schedules(cfg).get(str(sid))
    if not isinstance(entry, dict):   # tolerate a corrupted config — treat as no override
        entry = {}
    d = defaults if defaults is not None else full_settings_from(cfg)
    has_iv, has_keep = "interval_days" in entry, "keep" in entry

    def _clamp(v, lo, hi, dflt):
        # _r15a_cfg_int, so a hand-edited `true` is not read as 1 (a one-day interval, one archive).
        v = _r15a_cfg_int(v, None)
        return dflt if v is None else max(lo, min(hi, v))
    return {
        "interval_days": (_clamp(entry["interval_days"], 0, MAX_INTERVAL_DAYS, d["interval_days"])
                          if has_iv else d["interval_days"]),
        "keep": (_clamp(entry["keep"], MIN_FULL_KEEP, MAX_FULL_KEEP, d["keep"])
                 if has_keep else d["keep"]),
        "last": _clamp(entry.get("last", 0), 0, 2 ** 63, 0),
        # The `last` that start_game_clock wrote, while no backup has moved the clock since: the
        # clock was started (at install, or on the sweep's first sight), no backup was taken.
        "clock_started": _clamp(entry.get("clock_started", 0), 0, 2 ** 63, 0),
        "overridden": has_iv or has_keep,
        "interval_set": has_iv,   # True → this server overrides the interval (else inherits default)
        "keep_set": has_keep,     # True → this server overrides keep
    }


def game_prune_keep(sid):
    """Return (keep, read): the archive count a backup of server `sid` may prune down to.

    `read` says whether config.json was actually read to decide it.

    A backup PRUNES to `keep` afterwards, and on a tight disk deletes down to it beforehand. With
    config.json unreadable, get_game_schedule answers the global DEFAULT (2), so "Back up now" and
    the full run deleted archives past a server's own retention (say 10) — the sweeps skip in that
    state for exactly this reason. Returned instead is the largest retention any setting can hold,
    MAX_FULL_KEEP, so nothing an operator could have chosen to keep is deleted until the file
    reads again. `read` False lets the caller say so.
    """
    if is_unreadable(load_config()):
        return MAX_FULL_KEEP, False
    return get_game_schedule(sid)["keep"], True


def _game_schedules(cfg):
    """The game_schedules map from config, tolerant of corruption (returns {} if it isn't a dict)."""
    gs = cfg.get("game_schedules")
    return gs if isinstance(gs, dict) else {}


# "Leave this half of the override as it is." A caller that changes ONE of the two fields has to
# be able to say so. The Files & Config card has a <select> per field and posted BOTH on a change
# to either, and a stored keep that select had no <option> for (9, or 11-30: the Backups page takes
# any number up to MAX_FULL_KEEP) read back as ''. So changing only the interval sent keep:'', the
# route read '' as "clear it", and the next backup pruned to the global default — deleting
# archives nobody had asked to lose.
UNCHANGED = object()


def set_game_schedule(sid, interval_days, keep):
    """Set/clear a server's schedule override.

    For each of interval_days/keep: a number sets an override, None clears it (inherit the global
    default), UNCHANGED leaves it exactly as it is. The server's last-run is preserved.
    """
    def _mut(cfg):
        sched = _game_schedules(cfg)
        cfg["game_schedules"] = sched   # normalise a corrupted value back to a dict
        entry = sched.get(str(sid))
        if not isinstance(entry, dict):
            entry = {}
        if interval_days is UNCHANGED:
            pass
        elif interval_days is None:
            entry.pop("interval_days", None)
        else:
            entry["interval_days"] = max(0, min(MAX_INTERVAL_DAYS, int(interval_days)))
        if keep is UNCHANGED:
            pass
        elif keep is None:
            entry.pop("keep", None)
        else:
            entry["keep"] = max(MIN_FULL_KEEP, min(MAX_FULL_KEEP, int(keep)))
        if entry:
            sched[str(sid)] = entry
        else:
            sched.pop(str(sid), None)
    update_config(_mut)
    return get_game_schedule(sid)


def remove_game_schedule(sid):
    """Drop a server's schedule entry entirely — used when it's uninstalled.

    So no stale override or last-run lingers in config (and can't be inherited if SQLite later
    reuses the row id).
    """
    def _mut(cfg):
        gs = cfg.get("game_schedules")
        if isinstance(gs, dict):
            gs.pop(str(sid), None)
        wipes = cfg.get("wipe_schedules")      # the scheduled Rust wipe, which is per server too
        if isinstance(wipes, dict):
            wipes.pop(str(sid), None)
        stopped = cfg.get("stopped_by_job")    # a job had stopped it (services/stopped_servers)
        if isinstance(stopped, dict):
            stopped.pop(str(sid), None)
    update_config(_mut)


def record_game_backup(sid):
    """Mark a server's scheduled backup as just done (updates only that server's last-run)."""
    def _mut(cfg):   # runs after a scheduled backup (background) → update_config
        sched = _game_schedules(cfg)
        cfg["game_schedules"] = sched
        entry = sched.get(str(sid))
        if not isinstance(entry, dict):
            entry = {}
        entry["last"] = int(time.time())
        entry.pop("clock_started", None)    # a backup moved it: no longer only started
        sched[str(sid)] = entry
    update_config(_mut)


def start_game_clock(sid):
    """Start a server's schedule clock with no backup taken: its first is one interval from now.

    `last` is what game_backup_due measures from, so it is set as a backup sets it; the same value
    in `clock_started` says no backup did. The install and the scheduled sweep's first sight of a
    server start it this way, and the debug report printed such a clock as "last 0 s ago", a backup
    that never ran. Raises like update_config.
    """
    def _mut(cfg):
        now = int(time.time())
        _schedule_entry(cfg, sid).update({"last": now, "clock_started": now})
    update_config(_mut)


def _schedule_entry(cfg, sid):
    """The game_schedules entry for `sid` inside `cfg`, created (and a corrupted map repaired)."""
    sched = _game_schedules(cfg)
    cfg["game_schedules"] = sched
    entry = sched.get(str(sid))
    if not isinstance(entry, dict):
        entry = {}
    sched[str(sid)] = entry
    return entry


def _marker(sid, key):
    """An int marker from a server's game_schedules entry; 0 when absent or not a number."""
    entry = _game_schedules(load_config()).get(str(sid))
    # _r15a_cfg_int: a hand-edited `true` is int 1 — queued at epoch 1, read as a wait of decades.
    return _r15a_cfg_int(entry.get(key, 0), 0) if isinstance(entry, dict) else 0


def overdue_alerted(sid):
    """The clock value (`last`) whose overdue streak was already reported for `sid`, or 0.

    Persisted, not in memory: the panel restarts daily on a self-update, and an in-memory marker
    re-sent the same "overdue" alert after every restart. Keyed on `last`, so it re-arms by itself
    the moment the clock moves (a backup ran, or failed and was recorded).
    """
    return _marker(sid, "overdue_alerted")


def mark_overdue_alerted(sid, last):
    """Record that the overdue streak of clock value `last` was reported. Raises like update_config."""
    update_config(lambda cfg: _schedule_entry(cfg, sid).update({"overdue_alerted": int(last)}))


def queued_since(sid):
    """When server `sid` was queued for a 'wait until empty' backup (epoch s), or 0."""
    return _marker(sid, "queued_at")


def queued_alerted(sid):
    """The queued_at value whose long wait was already reported for `sid`, or 0."""
    return _marker(sid, "queued_alerted")


def record_queued(sid):
    """Note that `sid` was queued for a 'wait until empty' backup now. Raises like update_config.

    One rule, whoever calls: the time is now. The full run calls this only when it queues a server
    that was NOT already waiting, so a new queue starts a new wait (and re-arms its report) while
    pressing the button again does not restart one; the queued sweep calls it only for a server
    queued before the time was kept, which starts its wait at first sight.
    """
    update_config(lambda cfg: _schedule_entry(cfg, sid).update({"queued_at": int(time.time())}))


def mark_queued_alerted(sid, queued_at):
    """Record that the wait of the queue entry made at `queued_at` was reported."""
    update_config(lambda cfg: _schedule_entry(cfg, sid).update({"queued_alerted": int(queued_at)}))


def game_backup_due(sid):
    """True if this server's schedule is enabled (interval > 0) and a backup is due."""
    s = get_game_schedule(sid)
    if s["interval_days"] <= 0:
        return False
    return time.time() - s["last"] >= s["interval_days"] * 86400
