# Annotated test file for python-crypto-static-iv. Deliberately vulnerable: do not run.
import os

from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = os.urandom(32)

# ruleid: python-crypto-static-iv
c1 = Cipher(algorithms.AES(KEY), modes.CBC(b"0123456789abcdef"))

# ruleid: python-crypto-static-iv
c2 = Cipher(algorithms.AES(KEY), modes.GCM(b"\x00" * 12))

# ruleid: python-crypto-static-iv
c3 = AES.new(KEY, AES.MODE_CBC, b"fixedfixedfixed!")

# ruleid: python-crypto-static-iv
c4 = AES.new(KEY, AES.MODE_GCM, nonce=bytes(12))

# ruleid: python-crypto-static-iv
c5 = Cipher(algorithms.AES(KEY), modes.CTR("static-counter-1".encode()))

aead = AESGCM(KEY)
# ruleid: python-crypto-static-iv
token = aead.encrypt(b"nonce-012345", b"data", None)

# ok: python-crypto-static-iv
c6 = Cipher(algorithms.AES(KEY), modes.CBC(os.urandom(16)))

# ok: python-crypto-static-iv
c7 = AES.new(KEY, AES.MODE_GCM, nonce=os.urandom(12))

# ok: python-crypto-static-iv
c8 = AES.new(KEY, AES.MODE_GCM)

nonce = os.urandom(12)
# ok: python-crypto-static-iv
token2 = aead.encrypt(nonce, b"data", None)
