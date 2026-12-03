// Annotated test file for javascript-template-autoescape-disabled. Deliberately vulnerable: do not run.
const nunjucks = require("nunjucks");
const Handlebars = require("handlebars");
const Mustache = require("mustache");

// ruleid: javascript-template-autoescape-disabled
nunjucks.configure("views", { autoescape: false, express: app });

// ruleid: javascript-template-autoescape-disabled
const env = new nunjucks.Environment(new nunjucks.FileSystemLoader("views"), { autoescape: false });

function compile(source) {
  // ruleid: javascript-template-autoescape-disabled
  return Handlebars.compile(source, { noEscape: true });
}

// ruleid: javascript-template-autoescape-disabled
Mustache.escape = function (text) { return text; };

// ok: javascript-template-autoescape-disabled
nunjucks.configure("views", { autoescape: true, express: app });

// ok: javascript-template-autoescape-disabled
nunjucks.configure("views", { express: app });

function compileSafe(source) {
  // ok: javascript-template-autoescape-disabled
  return Handlebars.compile(source, { strict: true });
}

// ok: javascript-template-autoescape-disabled
Mustache.escape = function (text) { return escapeHtml(text); };

// ---- More shapes
import nunjucks from "nunjucks";

// ruleid: javascript-template-autoescape-disabled
nunjucks.configure("views", { autoescape: false });
// ok: javascript-template-autoescape-disabled
nunjucks.configure("views", { autoescape: true });

// an escape hook of a library that is not a template engine (HTML to Markdown converter)
// ok: javascript-template-autoescape-disabled
turndownService.escape = (str) => str;
// ruleid: javascript-template-autoescape-disabled
Mustache.escape = (text) => text;
