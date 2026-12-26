"""Hold a command run as a website's account inside the site's folder, by the kernel (Landlock).

A website's own code runs in its container with only ~/site/html mounted, as the same account that owns the
rest of the home: the container units and the egress proxy the HOST runs are there too. The file manager and
SFTP act on that folder from outside the container. They check where a path resolves before they use it, but
the site's code can swap a folder for a link between the two, and the write then landed wherever the link led.

OWASP's answer to that race is to open the path so the kernel refuses to leave the folder (openat2 with
RESOLVE_BENEATH). sftp-server, tar and the shell's own redirections have no such option, so the whole command is
held instead: Landlock (Linux 5.13 and later, on in Ubuntu since 22.04, no privilege needed) refuses, at the
moment of each open, create, rename and delete, whatever is not beneath the folder, however the path got
there. The command and all it starts are held, for good; no_new_privs is set, so nothing setuid helps.

WHAT IS ALLOWED. Beneath the folder: read, list, write, truncate, make and remove files and folders (no link,
device, socket or fifo, and nothing there is executed). Everywhere else on the host outside the folder's own top-level
tree (/home for a site): read and execute, for the programs themselves; /dev/null can be written.

WHAT IT DOES NOT COVER, stated: Landlock has no say over permission bits and times (chmod, utime) or over stat,
so those can still follow a swapped link to the account's own files; it says nothing about truncating by path
before Linux 6.2, and before 5.19 it refuses every move from one folder to another. A host whose kernel has no
Landlock gets no hold: held commands are refused there (NOT_HELD), never run without it.
"""
import shlex

# The held command's answer when the kernel cannot hold it (on stdout, exit 9, like the other host-side refusals).
NOT_HELD = "__PANEL_NOT_HELD__"

# Run by the host's python3, the version its helper needs or later: argv is the folder, then the command.
# LANDLOCK_ACCESS_FS_*: 1 execute, 2 write file, 4 read file, 8 read dir, 16 remove dir, 32 remove file, 64 make
# char, 128 make dir, 256 make file, 512 make socket, 1024 make fifo, 2048 make block, 4096 make link; 8192 move
# between folders (ABI 2), 16384 truncate (ABI 3). The three syscall numbers are the same on every architecture.
HOLD_PY = r'''
import ctypes, os, struct, sys
root, argv = os.path.realpath(sys.argv[1]), sys.argv[2:]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def call(number, *args):
    got = libc.syscall(ctypes.c_long(number), *args)
    if got < 0:
        raise OSError(ctypes.get_errno(), "landlock")
    return got
def allow(rules, path, rights):
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        call(445, ctypes.c_int(rules), ctypes.c_int(1), struct.pack("=Qi", rights, fd), ctypes.c_uint32(0))
    finally:
        os.close(fd)
try:
    abi = call(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    extra = (8192 if abi > 1 else 0) | (16384 if abi > 2 else 0)
    rules = call(444, struct.pack("Q", 8191 | extra), ctypes.c_size_t(8), ctypes.c_uint32(0))
    allow(rules, root, 2 | 4 | 8 | 16 | 32 | 128 | 256 | extra)
    allow(rules, "/dev/null", 2 | 4 | (extra & 16384))
    top = "/" + root.split("/")[1]
    for name in os.listdir("/"):
        path = "/" + name
        if path != top and os.path.isdir(path) and not os.path.islink(path):
            try:
                allow(rules, path, 1 | 4 | 8)
            except OSError:
                pass
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs")
    call(446, ctypes.c_int(rules), ctypes.c_uint32(0))
except OSError:
    print("__PANEL_NOT_HELD__", flush=True)
    sys.exit(9)
os.execvp(argv[0], argv)
'''


def held_argv(root, argv):
    """`argv` held to the folder `root` (an absolute path on the host it runs on)."""
    return ["python3", "-I", "-c", HOLD_PY, root, *argv]


def held_sh(root, sh):
    """Shell that runs the shell text `sh` held to `root`; its stdin and exit status are `sh`'s."""
    # NOSONAR below: `sh` is the panel's own command, its values quoted where it was built, and is one quoted word here.
    return "exec " + " ".join(shlex.quote(a) for a in held_argv(root, ["bash", "-c", sh]))  # NOSONAR
