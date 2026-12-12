# Annotated test file for python-host-header-link-poisoning. Deliberately vulnerable: do not run.
import smtplib
from email.mime.text import MIMEText

from django.conf import settings
from django.core.mail import EmailMultiAlternatives, send_mail
from django.template.loader import render_to_string
from flask import Flask, request, url_for
from flask_mail import Message

app = Flask(__name__)


def password_reset(request):
    user = User.objects.get(email=request.POST["email"])
    token = make_token(user)
    link = f"https://{request.get_host()}/reset/{token}/"
    # ruleid: python-host-header-link-poisoning
    send_mail("Reset your password", f"Click {link}", None, [user.email])
    url = request.build_absolute_uri(f"/verify/{token}/")
    body = render_to_string("verify.txt", {"url": url})
    msg = EmailMultiAlternatives("Verify", "text", None, [user.email])
    # ruleid: python-host-header-link-poisoning
    msg.attach_alternative(body, "text/html")
    host = request.META.get("HTTP_X_FORWARDED_HOST", "")
    # ruleid: python-host-header-link-poisoning
    send_password_reset_email(user, "https://" + host + "/reset/" + token)
    # ok: python-host-header-link-poisoning
    send_mail("Reset your password", f"Click {settings.SITE_URL}/reset/{token}/", None, [user.email])
    # ok: python-host-header-link-poisoning
    send_mail("Welcome", "Thanks for joining " + request.POST["name"], None, [user.email])
    # ok: python-host-header-link-poisoning
    log.info("reset requested from %s", request.get_host())
    # ok: python-host-header-link-poisoning
    return redirect(request.build_absolute_uri("/done/"))


@app.route("/forgot", methods=["POST"])
def flask_forgot():
    token = new_token()
    reset_url = url_for("reset", token=token, _external=True)
    message = Message("Reset", recipients=[request.form["email"]])
    # ruleid: python-host-header-link-poisoning
    message.body = "Reset here: " + reset_url
    # ruleid: python-host-header-link-poisoning
    mail.send(Message("Invite", recipients=["a@b.c"], html=request.host_url + "invite/" + token))
    invite_link = request.url_root + "accept/" + token
    # ruleid: python-host-header-link-poisoning
    send_invitation_email.delay(request.form["email"], invite_link)
    # ruleid: python-host-header-link-poisoning
    mime = MIMEText("Confirm: https://%s/confirm/%s" % (request.headers.get("Host"), token))
    with smtplib.SMTP("localhost") as smtp:
        # ruleid: python-host-header-link-poisoning
        smtp.sendmail("noreply@example.com", [request.form["email"]], mime.as_string())
    # ok: python-host-header-link-poisoning
    reset_url2 = url_for("reset", token=token)
    # ok: python-host-header-link-poisoning
    send_reset_email(request.form["email"], app.config["BASE_URL"] + reset_url2)
    # ok: python-host-header-link-poisoning
    return {"next": request.host_url}


def oauth_callback(request):
    # The redirect URI sent to the identity provider uses the request host,
    # but the e-mail only carries what the provider answered.
    redirect_uri = str(request.base_url) + "auth"
    data = requests.post("https://oauth2.example.com/token", data={"redirect_uri": redirect_uri}).json()
    # ok: python-host-header-link-poisoning
    send_welcome_email(data["name"], data["email"])


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-host-header-link-poisoning
    return send_mail("Reset your password", "Click https://" + value + "/reset/", None, ["a@example.com"])


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-host-header-link-poisoning
    return send_mail("Reset your password", "Click https://" + value + "/reset/", None, ["a@example.com"])


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "fixed"


def xf_caller(request):
    v = request.get_host()
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-host-header-link-poisoning
    send_mail("Reset your password", "Click https://" + _xf_same(v) + "/reset/", None, ["a@example.com"])
    # The helper returns a fixed value.
    # ok: python-host-header-link-poisoning
    send_mail("Reset your password", "Click https://" + _xf_fixed(v) + "/reset/", None, ["a@example.com"])
    return "done"


def _xf_fill(template, **values):
    import re
    return re.sub(r"\{(\w+)\}", lambda found: values.get(found.group(1), found.group(0)), template)


def xf_alert(request):
    body = _xf_fill("Reset your password: https://{host}/reset/", host=request.get_host())
    # The value reaches the text through a callback handed to re.sub: the
    # analysis does not follow a function passed as an argument.
    # todoruleid: python-host-header-link-poisoning
    send_mail("Reset your password", body, None, ["a@example.com"])
    fixed = _xf_fill("Welcome to {site}", site="example.com")
    # ok: python-host-header-link-poisoning
    send_mail("Welcome", fixed, None, ["a@example.com"])
    return "done"
