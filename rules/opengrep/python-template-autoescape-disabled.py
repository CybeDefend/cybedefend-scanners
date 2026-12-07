# Annotated test file for python-template-autoescape-disabled. Deliberately vulnerable: do not run.
import jinja2
from django.template import Engine
from jinja2 import Environment, FileSystemLoader, Template, select_autoescape
from mako.lookup import TemplateLookup

env = Environment(loader=FileSystemLoader("templates"))
# ruleid: python-template-autoescape-disabled
page = env.get_template("profile.html")

# ruleid: python-template-autoescape-disabled
env2 = jinja2.Environment(loader=FileSystemLoader("templates"), autoescape=False)

# ruleid: python-template-autoescape-disabled
snippet = Template("<p>{{ comment }}</p>", autoescape=False)

# ruleid: python-template-autoescape-disabled
engine = Engine(dirs=["templates"], autoescape=False)

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        # ruleid: python-template-autoescape-disabled
        "OPTIONS": {"autoescape": False, "context_processors": []},
    }
]

lookup = TemplateLookup(directories=["templates"])
# ruleid: python-template-autoescape-disabled
mako_page = lookup.get_template("index.html")

safe_env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())
# ok: python-template-autoescape-disabled
safe_page = safe_env.get_template("profile.html")

# A text template (e-mail body, issue description) needs no HTML escaping.
# ok: python-template-autoescape-disabled
text = env.get_template("summary.txt")

# ok: python-template-autoescape-disabled
description = Template("Incident {{ name }} opened").render(name="x")

# ok: python-template-autoescape-disabled
safe_env2 = jinja2.Environment(autoescape=True)

safe_lookup = TemplateLookup(directories=["templates"], default_filters=["h"])
# ok: python-template-autoescape-disabled
safe_mako = safe_lookup.get_template("index.html")

# ok: python-template-autoescape-disabled
engine_ok = Engine(dirs=["templates"])

# ok: python-template-autoescape-disabled
SETTINGS = {"OPTIONS": {"autoescape": True}}
