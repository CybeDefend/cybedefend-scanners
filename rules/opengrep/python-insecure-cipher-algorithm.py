# Annotated test file for python-insecure-cipher-algorithm. Deliberately vulnerable: do not run.
import os

import pyDes
from Crypto.Cipher import AES, ARC4, DES, DES3, Blowfish
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = os.urandom(16)

# ruleid: python-insecure-cipher-algorithm
des = DES.new(KEY[:8], DES.MODE_CBC, os.urandom(8))

# ruleid: python-insecure-cipher-algorithm
rc4 = ARC4.new(KEY)

# ruleid: python-insecure-cipher-algorithm
tdes = DES3.new(KEY, DES3.MODE_EAX)

# ruleid: python-insecure-cipher-algorithm
bf = Blowfish.new(KEY, Blowfish.MODE_CBC, os.urandom(8))

# ruleid: python-insecure-cipher-algorithm
c1 = Cipher(algorithms.TripleDES(KEY), modes.CBC(os.urandom(8)))

# ruleid: python-insecure-cipher-algorithm
c2 = Cipher(algorithms.ARC4(KEY), mode=None)

# ruleid: python-insecure-cipher-algorithm
legacy = pyDes.des(b"8bytekey", pyDes.CBC, os.urandom(8))

# ok: python-insecure-cipher-algorithm
aes = AES.new(KEY, AES.MODE_GCM)

# ok: python-insecure-cipher-algorithm
c3 = Cipher(algorithms.AES(KEY), modes.GCM(os.urandom(12)))

# ok: python-insecure-cipher-algorithm
aead = AESGCM(AESGCM.generate_key(bit_length=256))

# ok: python-insecure-cipher-algorithm
chacha = algorithms.ChaCha20(os.urandom(32), os.urandom(16))
