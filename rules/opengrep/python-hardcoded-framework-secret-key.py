# Annotated test file for python-hardcoded-framework-secret-key. Deliberately vulnerable: do not run.
import os

from flask import Flask

# ruleid: python-hardcoded-framework-secret-key
SECRET_KEY = "django-insecure-7#k2p!x9v^m0q@w3e$r5t&y8u*i(o)p_a+s=d"

app = Flask(__name__)
# ruleid: python-hardcoded-framework-secret-key
app.secret_key = "s3cr3t-signing-key-2024"
# ruleid: python-hardcoded-framework-secret-key
app.config["SECRET_KEY"] = "a9f8e7d6c5b4a3f2e1d0"
# ruleid: python-hardcoded-framework-secret-key
app.config.update(SECRET_KEY="another-hardcoded-key", DEBUG=False)


class ProductionConfig:
    DEBUG = False
    # ruleid: python-hardcoded-framework-secret-key
    SECRET_KEY = "prod-key-1234567890"


# ok: python-hardcoded-framework-secret-key
SECRET_KEY = os.environ["SECRET_KEY"]
# ok: python-hardcoded-framework-secret-key
app.secret_key = os.environ.get("FLASK_SECRET_KEY")
# An empty value or a placeholder fails at start-up instead of signing anything.
# ok: python-hardcoded-framework-secret-key
SECRET_KEY = ""
# ok: python-hardcoded-framework-secret-key
SECRET_KEY = "changeme"
# ok: python-hardcoded-framework-secret-key
app.config["SECRET_KEY"] = "${SECRET_KEY}"
# ok: python-hardcoded-framework-secret-key
API_SECRET_KEY_NAME = "x-api-secret"


class EnvConfig:
    # ok: python-hardcoded-framework-secret-key
    SECRET_KEY = os.getenv("SECRET_KEY")


class Webhook:
    secret_key = None


webhook = Webhook()
# A model field named secret_key is not the framework's signing key.
# ok: python-hardcoded-framework-secret-key
webhook.secret_key = "webhook-signing-value"

# Placeholders used only while building assets or in test settings.
# ok: python-hardcoded-framework-secret-key
SECRET_KEY = "build-time-secret-key"
# ok: python-hardcoded-framework-secret-key
SECRET_KEY = "NOTREALLY"
# ruleid: python-hardcoded-framework-secret-key
SECRET_KEY = "k3y-for-signing-sessions-x9"
