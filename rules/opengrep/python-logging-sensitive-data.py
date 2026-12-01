# Annotated test file for python-logging-sensitive-data. Deliberately vulnerable: do not run.
import logging

logger = logging.getLogger(__name__)
log = logging.getLogger("auth")


def login(username, password):
    # ruleid: python-logging-sensitive-data
    logger.info(f"login attempt user={username} password={password}")


def connect(api_key):
    # ruleid: python-logging-sensitive-data
    logger.debug("connecting with key %s", api_key)


def refresh(tokens):
    # ruleid: python-logging-sensitive-data
    log.warning("refresh failed for %s", tokens.refresh_token)


def configure(settings):
    # ruleid: python-logging-sensitive-data
    logging.info("client secret: %s", settings.client_secret)


def login_ok(username, password):
    # ok: python-logging-sensitive-data
    logger.info("login attempt user=%s", username)


def bad_password(username):
    # The word only appears in the message text.
    # ok: python-logging-sensitive-data
    logger.warning("invalid password for user %s", username)


def length(password):
    # ok: python-logging-sensitive-data
    logger.debug("password length %d", len(password))


def masked(api_key):
    # ok: python-logging-sensitive-data
    logger.info(f"using key {mask(api_key)}")


def mask(value):
    return value[-4:]
