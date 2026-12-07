# Annotated test file for python-weak-crypto-key-size. Deliberately vulnerable: do not run.
from Crypto.PublicKey import DSA, RSA
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

# ruleid: python-weak-crypto-key-size
k1 = rsa.generate_private_key(public_exponent=65537, key_size=1024)

# ruleid: python-weak-crypto-key-size
k2 = rsa.generate_private_key(65537, 512)

# ruleid: python-weak-crypto-key-size
k3 = dsa.generate_private_key(key_size=1024)

# ruleid: python-weak-crypto-key-size
k4 = RSA.generate(1024)

# ruleid: python-weak-crypto-key-size
k5 = ec.generate_private_key(ec.SECP192R1())

# ok: python-weak-crypto-key-size
k6 = rsa.generate_private_key(public_exponent=65537, key_size=3072)

# ok: python-weak-crypto-key-size
k7 = RSA.generate(2048)

# ok: python-weak-crypto-key-size
k8 = ec.generate_private_key(ec.SECP256R1())

# ok: python-weak-crypto-key-size
k9 = DSA.generate(3072)


def from_config(bits):
    # ok: python-weak-crypto-key-size
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)
