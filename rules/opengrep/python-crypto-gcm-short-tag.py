# Annotated test file for python-crypto-gcm-short-tag. Deliberately vulnerable: do not run.
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM


def tags(key, nonce, tag, n):
    # ruleid: python-crypto-gcm-short-tag
    a = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=8)
    # ruleid: python-crypto-gcm-short-tag
    b = modes.GCM(nonce, tag, min_tag_length=4)
    # ruleid: python-crypto-gcm-short-tag
    c = modes.GCM(nonce, tag, 12)
    # ruleid: python-crypto-gcm-short-tag
    d = AESCCM(key, tag_length=8)
    # ok: python-crypto-gcm-short-tag
    e = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    # ok: python-crypto-gcm-short-tag
    f = modes.GCM(nonce, tag)
    # ok: python-crypto-gcm-short-tag
    g = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=n)
    # ok: python-crypto-gcm-short-tag
    h = AESCCM(key)
    return a, b, c, d, e, f, g, h
