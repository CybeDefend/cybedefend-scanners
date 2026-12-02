# Annotated test file for python-crypto-gcm-nonce-reuse. Deliberately vulnerable: do not run.
import os

from Crypto.Cipher import AES, ChaCha20_Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

KEY = AESGCM.generate_key(bit_length=256)
NONCE = os.urandom(12)
aesgcm = AESGCM(KEY)


def seal(data):
    # ruleid: python-crypto-gcm-nonce-reuse
    return aesgcm.encrypt(NONCE, data, None)


def seal_chacha(key, data):
    # ruleid: python-crypto-gcm-nonce-reuse
    return ChaCha20Poly1305(key).encrypt(NONCE, data, b"")


def seal_hazmat(data):
    # ruleid: python-crypto-gcm-nonce-reuse
    encryptor = Cipher(algorithms.AES(KEY), modes.GCM(NONCE)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def seal_pycryptodome(data):
    # ruleid: python-crypto-gcm-nonce-reuse
    cipher = AES.new(KEY, AES.MODE_GCM, nonce=NONCE)
    return cipher.encrypt_and_digest(data)


def seal_chacha_dome(data):
    # ruleid: python-crypto-gcm-nonce-reuse
    cipher = ChaCha20_Poly1305.new(key=KEY, nonce=NONCE)
    return cipher.encrypt_and_digest(data)


# --- safe shapes ---


def seal_fresh(data):
    nonce = os.urandom(12)
    # ok: python-crypto-gcm-nonce-reuse
    return nonce + aesgcm.encrypt(nonce, data, None)


def seal_shadow(data):
    NONCE = os.urandom(12)
    # ok: python-crypto-gcm-nonce-reuse
    return NONCE + aesgcm.encrypt(NONCE, data, None)


def open_sealed(NONCE, blob):
    # ok: python-crypto-gcm-nonce-reuse
    return aesgcm.decrypt(NONCE, blob, None)


def seal_param(NONCE, data):
    # ok: python-crypto-gcm-nonce-reuse
    return aesgcm.encrypt(NONCE, data, None)


def seal_default(data):
    # ok: python-crypto-gcm-nonce-reuse
    cipher = AES.new(KEY, AES.MODE_GCM)
    return cipher.nonce, cipher.encrypt_and_digest(data)


# ok: python-crypto-gcm-nonce-reuse
ONE_SHOT = aesgcm.encrypt(NONCE, b"bootstrap", None)
