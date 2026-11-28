"""Move a WordPress site to its first new address: into a folder of a domain, out of one, or to another domain.

Called by POST /websites/<id>/domains/add (routes/websites_domains) once the new address row is stored, when
website_folders.wp_moves says the address moves the site's WordPress. The steps are services.website_wp_move's:
the account check first (_shared.game_account_write_refusal: nothing runs as an account the host has not
confirmed is a plain one), the site's own backup, WordPress's current address, a dry run of the rewrite, the
rewrite, then the site's own server for the new folder. A step that fails before the rewrite removes the new
address and changes nothing else; a failed rewrite, or a server that could not be set up after it, also puts
the backup back. Every outcome is one audit row, with the backup's name.
"""
from panel.core import i18n
from panel.db.models import db
from panel.ops.ssh_manager import websites as _sw
from panel.routes import websites as _w
from panel.services import website_backup as _wb
from panel.services import website_wp_move as _mv

S_MOVED = "WordPress now lives at {new}: its address and links were rewritten (backup {backup} kept)."
S_NO_BACKUP = "WordPress was not moved: the site could not be backed up first ({why}). The address was not added."
S_NO_HOME = "WordPress was not moved: it did not say its current address ({why}). The address was not added."
S_DRY = "WordPress was not moved: a trial of the rewrite failed ({why}). Nothing changed, and the address was not added."
S_ROLLED_BACK = ("WordPress was not moved: {why}. The site was put back from its backup {backup}, and the address was "
                 "not added.")
S_STUCK = ("WordPress was not moved: {why}, and putting the backup {backup} back failed too ({restore}). Restore that "
           "backup from the Backups tab.")
S_SERVER = "the site's own server could not be set up for the new folder ({why})"
S_REWRITE = "the rewrite failed ({why})"


def _drop(row):
    """Remove the new address row (the move did not happen)."""
    db.session.delete(row)
    db.session.commit()


def _put_back(site, backup):
    """Put backup `backup` back (files, then databases) and the site's server as it was: (ok, sentence)."""
    from panel.routes import databases_sites
    ok, said = _wb.restore(site.remote, site.account, backup)
    if ok:
        ok, said = databases_sites.restore_after_backup(site)
    if ok:
        ok, said = _w.host_install(site, _w.site_db(site), site.state == "running")
    return ok, said


def _rewrite(site, old, new):
    """The dry run, then the rewrite: (None, None) when both ran, else (which failed: "dry" or "real", sentence)."""
    port = _db_port(site)
    ok, why = _w.host_call(_sw.wp_replace, site.remote, site, old, new, True, port)
    if not ok:
        return "dry", why
    ok, why = _w.host_call(_sw.wp_replace, site.remote, site, old, new, False, port)
    return (None, None) if ok else ("real", why)


def _db_port(site):
    db_row = _w.site_db(site)
    return db_row[1] if db_row else 3306


def _refused(site, row, sentence, detail):
    _drop(row)
    _w.audit(site, "website_wp_move", detail, False)
    return False, sentence


def move(site, row):
    """Move `site`'s WordPress to the new address `row`: (True, sentence) when it moved, else (False, sentence).

    On (False, ...) the row is gone and the site is as it was (or, should putting it back fail, says which
    backup to restore).
    """
    from panel.routes import _shared
    from panel.routes.websites_backups import make_backup
    new = _mv.new_url(row)
    why = _shared.game_account_write_refusal(site.remote, site.account)
    if why is not None:
        return _refused(site, row, why, "WordPress not moved to %s: %s" % (new, i18n.tr(why)))
    ok, said, backup = make_backup(site)
    if not ok:
        return _refused(site, row, i18n.Sentence(S_NO_BACKUP, why=said), "WordPress not moved to %s: no backup" % new)
    ok, old = _w.host_call(_sw.wp_home, site.remote, site, _db_port(site))
    if not ok:
        return _refused(site, row, i18n.Sentence(S_NO_HOME, why=old), "WordPress not moved to %s: no address read" % new)
    failed, why = _rewrite(site, old, new) if old != new else (None, None)
    if failed == "dry":
        return _refused(site, row, i18n.Sentence(S_DRY, why=why), "WordPress not moved from %s to %s: trial failed" % (old, new))
    if failed is None:
        ok, said = _w.host_install(site, _w.site_db(site), site.state == "running")
        if ok:
            _w.audit(site, "website_wp_move", "WordPress moved from %s to %s (backup %s)" % (old, new, backup))
            return True, i18n.Sentence(S_MOVED, new=new, backup=backup)
        why = i18n.Sentence(S_SERVER, why=said)
    else:
        why = i18n.Sentence(S_REWRITE, why=why)
    return _back(site, row, backup, why, (old, new))


def _back(site, row, backup, why, urls):
    """Undo a move that failed at or after the rewrite: the row removed, the backup put back."""
    _drop(row)
    ok, said = _put_back(site, backup)
    detail = "WordPress not moved from %s to %s: %s; backup %s %s" % (urls[0], urls[1], i18n.tr(why), backup,
                                                                       "put back" if ok else "NOT put back")
    _w.audit(site, "website_wp_move", detail, False)
    if ok:
        return False, i18n.Sentence(S_ROLLED_BACK, why=why, backup=backup)
    return False, i18n.Sentence(S_STUCK, why=why, backup=backup, restore=said)
