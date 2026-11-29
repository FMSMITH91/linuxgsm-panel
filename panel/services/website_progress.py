"""What the step of a website install that is running now is doing, for the add dialog and the site's Overview.

A step shows "Running" with a spinner and how long it has run since its last sign of progress (the step starting,
or a part of the site account's setup starting: the account, the image, the container). Where a step waits on
something outside the panel it says what (DETAILS: the database server, the app's installer, the image build). A
step with no progress for STALL_MINUTES says so and what to check (HINTS); nothing is stopped, the step's own
deadline still decides whether it failed.

STALL_MINUTES is the panel's choice, not a standard: the longest part in normal use, building a PHP site's image
on a small host, takes a few minutes (the dialog's own label says so), so ten minutes without progress is well past
it and worth a look.
"""
import time

STALL_MINUTES = 10
# What a running step waits on, by the step's type (or the site account's part: account, image, container).
DETAILS = {
    "account": "Making the site account and its folders",
    "image": "Building or downloading the site image (a few minutes on a small host)",
    "container": "Starting the site container",
    "create-database": "Waiting for the database server",
    "download-verify-unpack": "Downloading the app and checking its checksum",
    "drive-web-installer": "Waiting for the app's installer",
    "run-in-container": "Waiting for the app's setup to finish",
}
HINT_DEFAULT = ("No progress for {n} minutes. Check that the host answers on its Host page; the step stops by itself "
                "if it fails.")
HINTS = {
    "image": ("No progress for {n} minutes. Building the image is slow on a small host: check the host's free memory "
              "and disk on its Host page."),
    "create-database": ("No progress for {n} minutes. Check that the database server is running on the host's "
                        "Databases page."),
    "drive-web-installer": "No progress for {n} minutes. The app's installer may be waiting on its database: check "
                           "the database server on the host's Databases page.",
}


def annotate(entry, kind, since, now=None):
    """Add to a running step's `entry` (a dict) its elapsed seconds, what it waits on and whether it stalled.

    `kind` is the step's type (or the account's part), `since` the epoch time of its last progress (None: unknown,
    then only the detail is added). Entries in any other state are returned unchanged.
    """
    from panel.core import i18n
    if entry.get("state") != "running":
        return entry
    words = DETAILS.get(kind)
    if words:
        entry["detail"] = i18n.tr(words)
    if since is None:
        return entry
    elapsed = max(0, int((time.time() if now is None else now) - since))
    entry["elapsed"] = elapsed
    if elapsed >= STALL_MINUTES * 60:
        entry["stalled"] = True
        entry["hint"] = i18n.tr(HINTS.get(kind, HINT_DEFAULT), n=STALL_MINUTES)
    return entry
