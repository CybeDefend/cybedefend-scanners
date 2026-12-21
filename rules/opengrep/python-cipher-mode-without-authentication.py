# Annotated test file for python-cipher-mode-without-authentication. Deliberately vulnerable: do not run.
import hashlib
import hmac
import os

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.fernet import Fernet

KEY = os.urandom(32)


def encrypt_cfb(plaintext, iv):
    # ruleid: python-cipher-mode-without-authentication
    cipher = Cipher(algorithms.AES(KEY), modes.CFB(iv), backend=default_backend())
    return cipher.encryptor().update(plaintext)


def encrypt_cbc(plaintext, iv):
    # ruleid: python-cipher-mode-without-authentication
    cipher = Cipher(algorithms.AES(KEY), modes.CBC(iv))
    return cipher.encryptor().update(plaintext)


def encrypt_ctr(plaintext, nonce):
    # ruleid: python-cipher-mode-without-authentication
    return Cipher(algorithms.AES(KEY), modes.CTR(nonce)).encryptor().update(plaintext)


def encrypt_ofb(plaintext, iv):
    # ruleid: python-cipher-mode-without-authentication
    return Cipher(algorithms.AES(KEY), modes.OFB(iv)).encryptor().update(plaintext)


def encrypt_cfb8(plaintext, iv):
    # ruleid: python-cipher-mode-without-authentication
    return Cipher(algorithms.AES(KEY), modes.CFB8(iv)).encryptor().update(plaintext)


def pycryptodome_cbc(plaintext):
    # ruleid: python-cipher-mode-without-authentication
    cipher = AES.new(KEY, AES.MODE_CBC)
    return cipher.encrypt(plaintext)


def pycryptodome_ctr(plaintext):
    # ruleid: python-cipher-mode-without-authentication
    cipher = AES.new(KEY, mode=AES.MODE_CTR)
    return cipher.encrypt(plaintext)


def pycryptodome_cfb(plaintext, iv):
    # ruleid: python-cipher-mode-without-authentication
    return AES.new(KEY, AES.MODE_CFB, iv=iv).encrypt(plaintext)


# Encrypt-then-MAC in the same function: the ciphertext is authenticated.
def encrypt_then_mac(plaintext, iv, mac_key):
    # ok: python-cipher-mode-without-authentication
    ct = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor().update(plaintext)
    tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return iv + ct + tag


def encrypt_then_mac_cryptography(plaintext, iv, mac_key):
    # ok: python-cipher-mode-without-authentication
    ct = Cipher(algorithms.AES(KEY), modes.CTR(iv)).encryptor().update(plaintext)
    h = crypto_hmac.HMAC(mac_key, hashes.SHA256())
    h.update(iv + ct)
    return iv + ct + h.finalize()


def encrypt_then_mac_pycryptodome(plaintext, mac_key):
    # ok: python-cipher-mode-without-authentication
    cipher = AES.new(KEY, AES.MODE_CBC)
    ct = cipher.encrypt(plaintext)
    tag = HMAC.new(mac_key, cipher.iv + ct, digestmod=SHA256).digest()
    return cipher.iv + ct + tag


def authenticated_modes(plaintext, nonce):
    # ok: python-cipher-mode-without-authentication
    a = Cipher(algorithms.AES(KEY), modes.GCM(nonce)).encryptor().update(plaintext)
    # ok: python-cipher-mode-without-authentication
    b = AESGCM(KEY).encrypt(nonce, plaintext, None)
    # ok: python-cipher-mode-without-authentication
    c = AES.new(KEY, AES.MODE_GCM).encrypt_and_digest(plaintext)
    # ok: python-cipher-mode-without-authentication
    d = AES.new(KEY, AES.MODE_EAX).encrypt_and_digest(plaintext)
    # ok: python-cipher-mode-without-authentication
    e = Fernet(Fernet.generate_key()).encrypt(plaintext)
    return a, b, c, d, e


def ecb_is_another_rule(plaintext):
    # ok: python-cipher-mode-without-authentication
    return Cipher(algorithms.AES(KEY), modes.ECB()).encryptor().update(plaintext)


def unrelated_new(path):
    # ok: python-cipher-mode-without-authentication
    return hashlib.new("sha256", path.encode())
