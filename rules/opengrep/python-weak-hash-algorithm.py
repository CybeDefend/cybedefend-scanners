# Annotated test file for python-weak-hash-algorithm. Deliberately vulnerable: do not run.
import hashlib

from cryptography.hazmat.primitives import hashes
from Crypto.Hash import MD5, SHA256


def sign(data):
    # ruleid: python-weak-hash-algorithm
    return hashlib.md5(data).hexdigest()


def fingerprint(cert):
    # ruleid: python-weak-hash-algorithm
    return hashlib.sha1(cert).hexdigest()


def by_name(data):
    # ruleid: python-weak-hash-algorithm
    return hashlib.new("md5", data).hexdigest()


def pycryptodome(data):
    # ruleid: python-weak-hash-algorithm
    return MD5.new(data).hexdigest()


def crypto_lib():
    # ruleid: python-weak-hash-algorithm
    return hashes.Hash(hashes.SHA1())


def cache_key(url):
    # ok: python-weak-hash-algorithm
    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()


def strong(data):
    # ok: python-weak-hash-algorithm
    return hashlib.sha256(data).hexdigest()


def strong_by_name(data):
    # ok: python-weak-hash-algorithm
    return hashlib.new("sha256", data).hexdigest()


def strong_pycryptodome(data):
    # ok: python-weak-hash-algorithm
    return SHA256.new(data).hexdigest()


def more_digests(data):
    # ruleid: python-weak-hash-algorithm
    first = hashlib.new("md5", data)
    # ok: python-weak-hash-algorithm
    second = hashlib.md5(data, usedforsecurity=False)
    # ok: python-weak-hash-algorithm
    third = hashlib.sha256(data)
    return first, second, third
