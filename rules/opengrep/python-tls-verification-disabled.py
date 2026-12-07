# Annotated test file for python-tls-verification-disabled. Deliberately vulnerable: do not run.
import ssl

import aiohttp
import httpx
import requests
import urllib3

# ruleid: python-tls-verification-disabled
r = requests.get("https://api.example.com/data", verify=False, timeout=5)

# ruleid: python-tls-verification-disabled
r2 = requests.post("https://api.example.com/data", json={}, verify=False)

# ruleid: python-tls-verification-disabled
client = httpx.Client(verify=False)

# ruleid: python-tls-verification-disabled
ctx = ssl._create_unverified_context()

# ruleid: python-tls-verification-disabled
ssl._create_default_https_context = ssl._create_unverified_context

context = ssl.create_default_context()
# ruleid: python-tls-verification-disabled
context.check_hostname = False
# ruleid: python-tls-verification-disabled
context.verify_mode = ssl.CERT_NONE

# ruleid: python-tls-verification-disabled
pool = urllib3.PoolManager(cert_reqs="CERT_NONE")


def with_session():
    session = requests.Session()
    # ruleid: python-tls-verification-disabled
    session.verify = False
    return session.get("https://internal.example.com")


async def fetch():
    # ruleid: python-tls-verification-disabled
    connector = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=connector) as s:
        return await s.get("https://api.example.com")


# ok: python-tls-verification-disabled
ok1 = requests.get("https://api.example.com/data", timeout=5)

# ok: python-tls-verification-disabled
ok2 = requests.get("https://internal.example.com", verify="/etc/ssl/private-ca.pem", timeout=5)

# ok: python-tls-verification-disabled
ok3 = httpx.Client(verify=True)

# ok: python-tls-verification-disabled
ok_ctx = ssl.create_default_context(cafile="/etc/ssl/ca.pem")

# ok: python-tls-verification-disabled
context.verify_mode = ssl.CERT_REQUIRED


def from_settings(settings):
    # ok: python-tls-verification-disabled
    return requests.get("https://api.example.com", verify=settings.VERIFY_TLS, timeout=5)


def more_tls(url):
    # ok: python-tls-verification-disabled
    first = requests.get(url, verify="/etc/ssl/private-ca.pem")
    # ok: python-tls-verification-disabled
    second = requests.get(url, verify=True)
    return first, second
