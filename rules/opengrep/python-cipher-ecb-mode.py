# Annotated test file for python-cipher-ecb-mode. Deliberately vulnerable: do not run.
import os

from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = os.urandom(32)

# ruleid: python-cipher-ecb-mode
c1 = Cipher(algorithms.AES(KEY), modes.ECB())

# ruleid: python-cipher-ecb-mode
c2 = AES.new(KEY, AES.MODE_ECB)

# ruleid: python-cipher-ecb-mode
c3 = AES.new(KEY, mode=AES.MODE_ECB)

# PyCrypto (not pycryptodome) defaults to ECB when no mode is given.
# ruleid: python-cipher-ecb-mode
c4 = AES.new(KEY)

# ok: python-cipher-ecb-mode
c5 = Cipher(algorithms.AES(KEY), modes.GCM(os.urandom(12)))

# ok: python-cipher-ecb-mode
c6 = AES.new(KEY, AES.MODE_GCM)

# ok: python-cipher-ecb-mode
c7 = AES.new(KEY, AES.MODE_CBC, os.urandom(16))
