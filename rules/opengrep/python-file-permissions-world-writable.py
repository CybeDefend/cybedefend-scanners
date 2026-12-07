# Annotated test file for python-file-permissions-world-writable. Deliberately vulnerable: do not run.
import os
import stat
from pathlib import Path

# ruleid: python-file-permissions-world-writable
os.chmod("/var/app/config.json", 0o777)

# ruleid: python-file-permissions-world-writable
os.chmod("/var/app/data.db", 0o666)

# ruleid: python-file-permissions-world-writable
os.makedirs("/var/app/cache", mode=0o777, exist_ok=True)

# ruleid: python-file-permissions-world-writable
os.chmod("/var/app/run.sh", stat.S_IRWXU | stat.S_IWOTH)

# ruleid: python-file-permissions-world-writable
Path("/var/app/uploads").mkdir(0o777, parents=True)

# ruleid: python-file-permissions-world-writable
fd = os.open("/var/app/log.txt", os.O_CREAT | os.O_WRONLY, 0o622)

# ok: python-file-permissions-world-writable
os.chmod("/var/app/config.json", 0o600)

# ok: python-file-permissions-world-writable
os.chmod("/var/app/run.sh", 0o755)

# ok: python-file-permissions-world-writable
os.makedirs("/var/app/cache", mode=0o750, exist_ok=True)

# ok: python-file-permissions-world-writable
os.chmod("/var/app/run.sh", stat.S_IRWXU | stat.S_IRGRP)

# ok: python-file-permissions-world-writable
Path("/var/app/uploads").mkdir(parents=True, exist_ok=True)


def apply(path, mode):
    # ok: python-file-permissions-world-writable
    os.chmod(path, mode)


def more_modes(path):
    # ok: python-file-permissions-world-writable
    os.chmod(path, 0o640)
    # ok: python-file-permissions-world-writable
    os.chmod(path, 0o755)
