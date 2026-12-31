"""What a panel restore does to the sign-ins held in the database it brings back.

Every revocation is a row or a value in panel.db (a login's row, User.auth_epoch, an API token's hash,
an SFTP key), so a backup taken before one brings back what was ended since: a cookie taken from a
stolen session signs in again. Run on the STAGED copy, before the swap, by ops/backup:

- every login ends, whichever panel the backup is from;
- an API token or SFTP key this panel no longer has stays revoked, when the backup is this panel's own
  (its secret_key is the live one) and the live database can be read. On a new panel, or where the
  database is damaged, there is nothing to compare with, and they come back as they were.

Passwords, 2FA and the accounts themselves are the backup's; the restore's message says so.
"""
import hmac
import os
import sqlite3
import urllib.parse


def _columns(con, table):
    """The column names of `table`, empty when there is no such table."""
    return {row[0] for row in con.execute("SELECT name FROM pragma_table_info(?)", (table,))}


def _live_state(db_path):
    """Read (highest auth_epoch, API token hashes, SFTP keys as (user id, fingerprint)) from the live database.

    None when it is missing or cannot be read.
    """
    if not os.path.exists(db_path):
        return None
    try:
        con = sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(str(db_path)), uri=True, timeout=10)
        try:
            epoch = con.execute("SELECT MAX(auth_epoch) FROM user").fetchone()[0] or 0
            tokens = {r[0] for r in con.execute("SELECT api_token FROM user WHERE api_token IS NOT NULL")}
            keys = set(con.execute("SELECT user_id, fingerprint FROM sftp_key"))
        finally:
            con.close()
    except sqlite3.Error:
        return None
    return int(epoch), tokens, keys


def _same_panel(stage, secret_file):
    """Whether the staged secret_key is the live one: the backup was made by this panel."""
    try:
        with open(os.path.join(stage, "secret_key"), "rb") as staged, open(secret_file, "rb") as live:
            return hmac.compare_digest(staged.read().strip(), live.read().strip())
    except OSError:
        return False


def _drop_revoked(con, tokens, keys):
    """Drop from the staged database each API token and SFTP key the live one no longer has."""
    if "api_token" in _columns(con, "user"):
        for uid, token in con.execute("SELECT id, api_token FROM user WHERE api_token IS NOT NULL").fetchall():
            if token not in tokens:
                con.execute("UPDATE user SET api_token = NULL WHERE id = ?", (uid,))
    if _columns(con, "sftp_key"):
        for kid, uid, fingerprint in con.execute("SELECT id, user_id, fingerprint FROM sftp_key").fetchall():
            if (uid, fingerprint) not in keys:
                con.execute("DELETE FROM sftp_key WHERE id = ?", (kid,))


def _end_logins(con, live_epoch):
    """Delete every login's row and raise every epoch past the highest either database has used."""
    if _columns(con, "user_session"):
        con.execute("DELETE FROM user_session")
    columns = _columns(con, "user")
    if not columns:
        return
    if "auth_epoch" not in columns:         # a backup from before the column: the panel's own migration
        con.execute("ALTER TABLE user ADD COLUMN auth_epoch INTEGER DEFAULT 0")
    top = con.execute("SELECT MAX(auth_epoch) FROM user").fetchone()[0] or 0
    con.execute("UPDATE user SET auth_epoch = ?", (max(int(top), live_epoch) + 1,))


def end_restored(stage, live_db, secret_file):
    """End every login in the staged panel.db, and keep revoked what this panel revoked since the backup.

    A stage without panel.db is left alone (the live database stays). Raises OSError or sqlite3.Error
    when the staged database cannot be changed: the caller then refuses the restore.
    """
    path = os.path.join(stage, "panel.db")
    if not os.path.exists(path):
        return
    os.chmod(path, 0o600)
    live = _live_state(live_db)
    con = sqlite3.connect(path)
    try:
        # One file, with no -wal beside it: only panel.db is swapped in. The panel sets WAL when it starts.
        con.execute("PRAGMA journal_mode=DELETE").fetchall()
        with con:
            _end_logins(con, live[0] if live else 0)
            if live and _same_panel(stage, secret_file):
                _drop_revoked(con, live[1], live[2])
    finally:
        con.close()
