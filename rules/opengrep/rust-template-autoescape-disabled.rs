// Annotated test file for rust-template-autoescape-disabled. Deliberately vulnerable: do not run.
use askama::Template;
use handlebars::{no_escape, Handlebars};
use minijinja::{AutoEscape, Environment};
use tera::{Context, Tera};

fn tera_setup() -> Tera {
    let mut tera = Tera::new("templates/**/*").unwrap();
    // ruleid: rust-template-autoescape-disabled
    tera.autoescape_on(vec![]);
    tera
}

fn tera_one_off(ctx: &Context) -> String {
    // ruleid: rust-template-autoescape-disabled
    Tera::one_off("<p>{{ name }}</p>", ctx, false).unwrap()
}

fn hbs() {
    let mut reg = Handlebars::new();
    // ruleid: rust-template-autoescape-disabled
    reg.register_escape_fn(no_escape);
}

fn jinja() {
    let mut env = Environment::new();
    // ruleid: rust-template-autoescape-disabled
    env.set_auto_escape_callback(|_name| AutoEscape::None);
}

// ruleid: rust-template-autoescape-disabled
#[template(path = "profile.html", escape = "none")]
struct Profile<'a> {
    bio: &'a str,
}

// ---- negatives ----

fn tera_default() -> Tera {
    let mut tera = Tera::new("templates/**/*").unwrap();
    // ok: rust-template-autoescape-disabled
    tera.autoescape_on(vec![".html", ".htm"]);
    tera
}

fn tera_one_off_escaped(ctx: &Context) -> String {
    // ok: rust-template-autoescape-disabled
    Tera::one_off("<p>{{ name }}</p>", ctx, true).unwrap()
}

fn jinja_html() {
    let mut env = Environment::new();
    // ok: rust-template-autoescape-disabled
    env.set_auto_escape_callback(|_name| AutoEscape::Html);
}

// ok: rust-template-autoescape-disabled
#[template(path = "email.txt", escape = "none")]
struct Email<'a> {
    name: &'a str,
}
