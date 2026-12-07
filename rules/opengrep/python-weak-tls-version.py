# Annotated test file for python-weak-tls-version. Deliberately vulnerable: do not run.
import ssl

from OpenSSL import SSL

# ruleid: python-weak-tls-version
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)

# ruleid: python-weak-tls-version
ctx11 = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)

# ruleid: python-weak-tls-version
legacy = ssl.SSLContext(ssl.PROTOCOL_SSLv3)

# ruleid: python-weak-tls-version
pctx = SSL.Context(SSL.TLSv1_METHOD)

context = ssl.create_default_context()
# ruleid: python-weak-tls-version
context.minimum_version = ssl.TLSVersion.TLSv1

# ok: python-weak-tls-version
client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

# ok: python-weak-tls-version
context.minimum_version = ssl.TLSVersion.TLSv1_2

# ok: python-weak-tls-version
server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

# ok: python-weak-tls-version
modern = SSL.Context(SSL.TLS_METHOD)
