# Annotated test file for python-tarfile-unsafe-extraction. Deliberately vulnerable: do not run.
import shutil
import tarfile
import zipfile


def unpack(upload_path, dest):
    with tarfile.open(upload_path) as tar:
        # ruleid: python-tarfile-unsafe-extraction
        tar.extractall(dest)


def unpack_one(upload_path, dest):
    archive = tarfile.open(upload_path, "r:gz")
    # ruleid: python-tarfile-unsafe-extraction
    archive.extract("config.yml", dest)


def unpack_trusting(upload_path, dest):
    with tarfile.open(upload_path) as tar:
        # ruleid: python-tarfile-unsafe-extraction
        tar.extractall(dest, filter="fully_trusted")


def unpack_chain(upload_path, dest):
    # ruleid: python-tarfile-unsafe-extraction
    tarfile.open(upload_path).extractall(dest)


def unpack_shutil(upload_path, dest):
    # ruleid: python-tarfile-unsafe-extraction
    shutil.unpack_archive(upload_path, dest)


def unpack_filtered(upload_path, dest):
    with tarfile.open(upload_path) as tar:
        # ok: python-tarfile-unsafe-extraction
        tar.extractall(dest, filter="data")


def unpack_filter_func(upload_path, dest):
    with tarfile.open(upload_path) as tar:
        # ok: python-tarfile-unsafe-extraction
        tar.extractall(dest, filter=tarfile.data_filter)


def unpack_checked(upload_path, dest):
    with tarfile.open(upload_path) as tar:
        safe = [m for m in tar.getmembers() if is_within(dest, m.name)]
        # ok: python-tarfile-unsafe-extraction
        tar.extractall(dest, members=safe)


def unpack_shutil_filtered(upload_path, dest):
    # ok: python-tarfile-unsafe-extraction
    shutil.unpack_archive(upload_path, dest, filter="data")


def unpack_zip(upload_path, dest):
    # zipfile drops absolute paths and ".." components itself.
    with zipfile.ZipFile(upload_path) as zf:
        # ok: python-tarfile-unsafe-extraction
        zf.extractall(dest)


def is_within(base, name):
    return not name.startswith(("/", ".."))
