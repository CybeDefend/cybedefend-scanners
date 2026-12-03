# Annotated test file for python-insecure-random-token. Deliberately vulnerable: do not run.
import random
import secrets
import string
import uuid


def new_reset(user):
    # ruleid: python-insecure-random-token
    reset_token = "".join(random.choice(string.ascii_letters) for _ in range(32))
    user.reset_token = reset_token


def otp():
    # ruleid: python-insecure-random-token
    otp_code = random.randint(100000, 999999)
    return otp_code


def api_key(user):
    # ruleid: python-insecure-random-token
    user.api_key = "%032x" % random.getrandbits(128)


def session(store):
    # ruleid: python-insecure-random-token
    store["session_id"] = str(uuid.uuid1())


def generate_password():
    # ruleid: python-insecure-random-token
    return "".join(random.choices(string.ascii_letters + string.digits, k=12))


def salt_value():
    # ruleid: python-insecure-random-token
    salt = random.randbytes(16)
    return salt


def new_reset_safe(user):
    # ok: python-insecure-random-token
    reset_token = secrets.token_urlsafe(32)
    user.reset_token = reset_token


def otp_safe():
    # ok: python-insecure-random-token
    otp_code = secrets.randbelow(900000) + 100000
    return otp_code


def generate_password_safe():
    # ok: python-insecure-random-token
    return "".join(secrets.choice(string.ascii_letters) for _ in range(16))


def request_id():
    # ok: python-insecure-random-token
    token = str(uuid.uuid4())
    return token


def jitter():
    # Not a secret: a retry delay.
    # ok: python-insecure-random-token
    delay = random.uniform(0.5, 1.5)
    return delay


def sample_rows(rows):
    # ok: python-insecure-random-token
    tokenizer_seed = random.randint(0, 10)
    return random.sample(rows, tokenizer_seed)


def more_random_values(alphabet):
    # ruleid: python-insecure-random-token
    password = "".join(random.sample(alphabet, 12))
    # ok: python-insecure-random-token
    otp = random.SystemRandom().randint(0, 999999)
    # ok: python-insecure-random-token
    retry_delay = random.random() * 3
    return password, otp, retry_delay
