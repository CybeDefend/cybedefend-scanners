# Annotated test file for python-cleartext-transport. Deliberately vulnerable: do not run.
import ftplib
import telnetlib

import requests

# ruleid: python-cleartext-transport
ftp = ftplib.FTP("ftp.example.com", "user", "secret")

# ruleid: python-cleartext-transport
tn = telnetlib.Telnet("switch.example.com", 23)

# ruleid: python-cleartext-transport
r = requests.get("http://api.example.com/report", auth=("user", "secret"), timeout=5)

# ok: python-cleartext-transport
ftps = ftplib.FTP_TLS("ftp.example.com")

# ok: python-cleartext-transport
r2 = requests.get("https://api.example.com/report", auth=("user", "secret"), timeout=5)

# ok: python-cleartext-transport
r3 = requests.get("http://localhost:8080/health", auth=("user", "secret"), timeout=5)

# ok: python-cleartext-transport
r4 = requests.get("http://example.com/public.json", timeout=5)
