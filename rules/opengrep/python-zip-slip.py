# Annotated test file for python-zip-slip. Deliberately vulnerable: do not run.
import os
import shutil
import zipfile
from pathlib import Path


def unpack(archive, dest):
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            target = os.path.join(dest, name)
            # ruleid: python-zip-slip
            with open(target, "wb") as out:
                out.write(zf.read(name))


def unpack_infolist(archive, dest):
    zf = zipfile.ZipFile(archive)
    for info in zf.infolist():
        # ruleid: python-zip-slip
        os.makedirs(os.path.join(dest, os.path.dirname(info.filename)), exist_ok=True)
        # ruleid: python-zip-slip
        with zf.open(info) as src, open(f"{dest}/{info.filename}", "wb") as out:
            shutil.copyfileobj(src, out)


def unpack_pathlib(archive, dest: Path):
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            out = dest / name
            # ruleid: python-zip-slip
            out.write_bytes(zf.read(name))


def unpack_checked(archive, dest):
    root = os.path.realpath(dest)
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            target = os.path.realpath(os.path.join(root, name))
            if os.path.commonpath([root, target]) != root:
                raise ValueError("entry outside the destination")
            # ok: python-zip-slip
            with open(target, "wb") as out:
                out.write(zf.read(name))


def unpack_resolved(archive, dest: Path):
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            target = (dest / name).resolve()
            if not target.is_relative_to(dest.resolve()):
                continue
            # ok: python-zip-slip
            target.write_bytes(zf.read(name))


def unpack_flat(archive, dest):
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            base = os.path.basename(name)
            # ok: python-zip-slip
            with open(os.path.join(dest, base), "wb") as out:
                out.write(zf.read(name))


def library_extract(archive, dest):
    with zipfile.ZipFile(archive) as zf:
        # extractall removes ".." and absolute prefixes itself.
        # ok: python-zip-slip
        zf.extractall(dest)


def read_only(archive, dest):
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            # Reading the entry's path is not writing it.
            # ok: python-zip-slip
            with open(os.path.join(dest, name), "rb") as fh:
                fh.read()


def listing(archive, report):
    with zipfile.ZipFile(archive) as zf:
        names = zf.namelist()
    # ok: python-zip-slip
    with open(report, "w") as out:
        out.write("\n".join(names))


# --- member names of an ar archive (arpy) ---
import arpy


def is_path_traversal(name):
    return ".." in name or name.startswith("/")


def ar_extract_replaced(src, dst):
    ar = arpy.Archive(src)
    ar.read_all_headers()
    for member, val in ar.archived_files.items():
        # Removing "../" once leaves "....//" as "../".
        filtered = member.decode("utf-8", "ignore").replace("../", "").replace("..\\", "")
        out = Path(dst) / filtered
        # ruleid: python-zip-slip
        out.write_bytes(val.read())


def ar_extract_checked(src, dst):
    ar = arpy.Archive(src)
    ar.read_all_headers()
    for member, val in ar.archived_files.items():
        filtered = member.decode("utf-8", "ignore")
        if is_path_traversal(filtered):
            continue
        out = Path(dst) / filtered
        # ok: python-zip-slip
        out.write_bytes(val.read())
