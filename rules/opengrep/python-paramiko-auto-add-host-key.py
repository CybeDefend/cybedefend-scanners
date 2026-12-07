# Annotated test file for python-paramiko-auto-add-host-key. Deliberately vulnerable: do not run.
import paramiko
from paramiko import AutoAddPolicy, RejectPolicy

client = paramiko.SSHClient()
# ruleid: python-paramiko-auto-add-host-key
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

# ruleid: python-paramiko-auto-add-host-key
client.set_missing_host_key_policy(AutoAddPolicy())

# ruleid: python-paramiko-auto-add-host-key
client.set_missing_host_key_policy(paramiko.WarningPolicy())

# ruleid: python-paramiko-auto-add-host-key
client.set_missing_host_key_policy(paramiko.AutoAddPolicy)

# ok: python-paramiko-auto-add-host-key
client.set_missing_host_key_policy(RejectPolicy())

# ok: python-paramiko-auto-add-host-key
client.load_system_host_keys()
