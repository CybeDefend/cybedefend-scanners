# Annotated test file for python-flask-debug-true. Deliberately vulnerable: do not deploy.
import os

from flask import Flask
from werkzeug.serving import run_simple

app = Flask(__name__)

if __name__ == "__main__":
    # ruleid: python-flask-debug-true
    app.run(host="0.0.0.0", debug=True)

# ruleid: python-flask-debug-true
app.debug = True

# ruleid: python-flask-debug-true
app.config["DEBUG"] = True

# ruleid: python-flask-debug-true
app.config.update(DEBUG=True, TESTING=False)


def serve():
    # ruleid: python-flask-debug-true
    run_simple("0.0.0.0", 5000, app, use_debugger=True, use_reloader=True)


def factory():
    application = create_app()
    # ruleid: python-flask-debug-true
    application.run(debug=True)


if os.environ.get("RUN_PROD"):
    # ok: python-flask-debug-true
    app.run(host="0.0.0.0", debug=False)

if os.environ.get("RUN_DEFAULT"):
    # ok: python-flask-debug-true
    app.run()

# ok: python-flask-debug-true
app.config["DEBUG"] = os.environ.get("FLASK_DEBUG") == "1"

# ok: python-flask-debug-true
app.run(debug=os.environ.get("FLASK_DEBUG") == "1")


def other_server(server):
    # Not a Flask application.
    # ok: python-flask-debug-true
    server.run(debug=True)


def create_app():
    return Flask(__name__)
