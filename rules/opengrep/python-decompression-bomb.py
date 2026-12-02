# Annotated test file for python-decompression-bomb. Deliberately vulnerable: do not run.
import bz2
import gzip
import io
import lzma
import shutil
import zipfile
import zlib
from gzip import decompress as gunzip_bytes
from zipfile import ZipFile

from flask import request

MAX = 10 * 1024 * 1024


def upload_gzip():
    # ruleid: python-decompression-bomb
    data = gzip.decompress(request.get_data())
    return data


def upload_zlib(body):
    # ruleid: python-decompression-bomb
    return zlib.decompress(body, wbits=47)


def aliased(body):
    # ruleid: python-decompression-bomb
    return gunzip_bytes(body)


def bz_and_xz(body, kind):
    if kind == "bz2":
        # ruleid: python-decompression-bomb
        return bz2.decompress(body)
    # ruleid: python-decompression-bomb
    return lzma.decompress(body)


def decompressobj_unbounded(body):
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    # ruleid: python-decompression-bomb
    return d.decompress(body)


def decompressobj_bounded(body):
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    # ok: python-decompression-bomb
    out = d.decompress(body, MAX)
    if d.unconsumed_tail:
        raise ValueError("too large")
    return out


def decompressobj_bounded_kw(body):
    d = zlib.decompressobj()
    # ok: python-decompression-bomb
    return d.decompress(body, max_length=MAX)


def gzip_file_read(upload):
    with gzip.GzipFile(fileobj=upload.stream) as gz:
        # ruleid: python-decompression-bomb
        return gz.read()


def gzip_open_assigned(path):
    gz = gzip.open(path, "rb")
    # ruleid: python-decompression-bomb
    content = gz.read()
    gz.close()
    return content


def gzip_copy(path, dst):
    with gzip.open(path) as src, open(dst, "wb") as out:
        # ruleid: python-decompression-bomb
        shutil.copyfileobj(src, out)


def gzip_inline(body):
    # ruleid: python-decompression-bomb
    return gzip.GzipFile(fileobj=io.BytesIO(body)).read()


def gzip_chunked(upload):
    total = 0
    chunks = []
    with gzip.GzipFile(fileobj=upload.stream) as gz:
        while True:
            # ok: python-decompression-bomb
            chunk = gz.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX:
                raise ValueError("too large")
            chunks.append(chunk)
    return b"".join(chunks)


def zip_read_member(upload, name):
    z = zipfile.ZipFile(upload.stream)
    # ruleid: python-decompression-bomb
    return z.read(name)


def zip_extract_all(path, dest):
    with ZipFile(path) as archive:
        # ruleid: python-decompression-bomb
        archive.extractall(dest)


def zip_open_member(path):
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            # ruleid: python-decompression-bomb
            yield z.open(name).read()


def zip_checked(path, dest):
    with zipfile.ZipFile(path) as z:
        if sum(info.file_size for info in z.infolist()) > MAX:
            raise ValueError("archive too large")
        # ok: python-decompression-bomb
        z.extractall(dest)


def zip_checked_member(path, name):
    with zipfile.ZipFile(path) as z:
        info = z.getinfo(name)
        if info.file_size > MAX:
            raise ValueError("member too large")
        # ok: python-decompression-bomb
        return z.read(name)


def constant_blob():
    # ok: python-decompression-bomb
    return zlib.decompress(b"x\x9c\xcbH\xcd\xc9\xc9\x07\x00\x06,\x02\x15")


def compress_only(body):
    # ok: python-decompression-bomb
    return gzip.compress(body)


def plain_file(path):
    with open(path, "rb") as f:
        # ok: python-decompression-bomb
        return f.read()


def unrelated_decompress(codec, body):
    # A codec object of the application, not a standard library module.
    # ok: python-decompression-bomb
    return codec.decompress(body)


def text_mentions():
    # ok: python-decompression-bomb
    return "use gzip.decompress(data) with care"
