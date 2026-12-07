# Annotated test file for python-hardcoded-crypto-key. Deliberately vulnerable: do not run.
import base64
import hashlib
import hmac
import os

from Crypto.Cipher import AES
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SECRET_KEY = "0123456789abcdef0123456789abcdef"


def pycryptodome(data):
    # ruleid: python-hardcoded-crypto-key
    cipher = AES.new(b"0123456789abcdef", AES.MODE_GCM)
    return cipher.encrypt_and_digest(data)


def encoded(data):
    # ruleid: python-hardcoded-crypto-key
    cipher = AES.new("my-secret-key-16".encode("utf-8"), AES.MODE_EAX)
    return cipher.encrypt(data)


def fernet(token):
    # ruleid: python-hardcoded-crypto-key
    f = Fernet(b"ZmDfcTF7_60GrrY167zsiPd67pEvs0aGOv2oasOM1Pg=")
    return f.decrypt(token)


def aesgcm(nonce, data):
    # ruleid: python-hardcoded-crypto-key
    return AESGCM(bytes.fromhex("000102030405060708090a0b0c0d0e0f")).encrypt(nonce, data, None)


def constant(data):
    # A fixed HMAC key is often a domain-separation label, not a secret: not reported.
    # ok: python-hardcoded-crypto-key
    return hmac.new(SECRET_KEY.encode(), data, hashlib.sha256).hexdigest()


def constant_cipher(data):
    # ruleid: python-hardcoded-crypto-key
    return AES.new(SECRET_KEY.encode(), AES.MODE_GCM).encrypt_and_digest(data)


def hazmat(iv):
    # ruleid: python-hardcoded-crypto-key
    return Cipher(algorithms.AES(b"0123456789abcdef0123456789abcdef"), modes.CBC(iv)).encryptor()


def from_env(data):
    # ok: python-hardcoded-crypto-key
    cipher = AES.new(base64.b64decode(os.environ["APP_KEY"]), AES.MODE_GCM)
    # ok: python-hardcoded-crypto-key
    f = Fernet(os.environ["FERNET_KEY"])
    return cipher, f


def generated(data):
    key = Fernet.generate_key()
    # ok: python-hardcoded-crypto-key
    f = Fernet(key)
    # ok: python-hardcoded-crypto-key
    g = AESGCM(AESGCM.generate_key(bit_length=256))
    return f, g


def param(secret, data):
    # ok: python-hardcoded-crypto-key
    return hmac.new(secret, data, hashlib.sha256).hexdigest()


def hashing(data):
    # ok: python-hardcoded-crypto-key
    return hashlib.new("sha256", data).hexdigest()


def empty_key(data):
    # ok: python-hardcoded-crypto-key
    return hmac.new(b"", data, hashlib.sha1).digest()
