r"""Match a typed value against a pattern somebody wrote, without letting the match hold the panel.

Python's `re` backtracks and never yields. A pattern such as `^(\w+\s?)+$` ("words with spaces") doubles its
work with every character of a value that does not match, so 40 letters and a `!` would run for hours, and the
panel is one process: every page, console and monitor would wait for it. Whether a pattern can do that cannot
be told reliably by reading it, and a cap on the value's length does not cure it (26 characters already take
seconds), so the match runs in a child process with a limit on its processor time. The kernel ends the child
at the limit, and the value is refused (OWASP Input Validation Cheat Sheet, "Regular Expressions (Regex)":
bound the length first, use a match timeout, and treat a timeout as a validation failure).
"""
import json
import logging
import subprocess  # nosec B404 - one fixed argv, below
import sys
import threading

_log = logging.getLogger("panel.app")

MAX_VALUE = 500          # a console command template's own limit
CPU_SECONDS = 1
_BACKSTOP = 20           # wall-clock seconds, for a child that cannot even start on a stalled machine
_MATCHES, _DIFFERS = 10, 11
_SLOTS = threading.BoundedSemaphore(4)      # children at once: a loop of slow values takes no more than this
_CHILD = ("import json, re, resource, sys\n"
          "resource.setrlimit(resource.RLIMIT_CPU, (%d, %d))\n"
          "pattern, value = json.loads(sys.stdin.buffer.read())\n"
          "sys.exit(%d if re.fullmatch(pattern, value) else %d)\n" % (CPU_SECONDS, CPU_SECONDS, _MATCHES, _DIFFERS))


def fullmatch(pattern, value):
    """Whether the whole of `value` matches `pattern`; None when that took too long to tell.

    `pattern` must compile (the caller has checked). A value over MAX_VALUE characters does not match.
    """
    if len(value) > MAX_VALUE:
        return False
    if not _SLOTS.acquire(timeout=5):
        return None
    try:
        rc = subprocess.run([sys.executable, "-I", "-S", "-c", _CHILD],  # nosec B603 - fixed argv, data on stdin
                            input=json.dumps([pattern, value]).encode("ascii"), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=_BACKSTOP, check=False).returncode
    except Exception:       # the timeout (eventlet raises its own class), or no child could be started
        _log.warning("a pattern match could not be run", exc_info=True)
        return None
    finally:
        _SLOTS.release()
    return {_MATCHES: True, _DIFFERS: False}.get(rc)
