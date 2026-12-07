// Annotated test file for javascript-regex-redos. Deliberately vulnerable: do not run.

function classic(value) {
  // ruleid: javascript-regex-redos
  return /^(a+)+$/.test(value);
}

function words(value) {
  // ruleid: javascript-regex-redos
  return /^(\w+\s?)*$/i.test(value);
}

function email(value) {
  // ruleid: javascript-regex-redos
  const re = /^([a-zA-Z0-9._-]+)*@example\.com$/;
  return re.test(value);
}

function htmlComment(value) {
  // ruleid: javascript-regex-redos
  return value.replace(/<!--(.|\s)*?-->/g, "");
}

function constructor(value) {
  // ruleid: javascript-regex-redos
  return new RegExp("^(\\d*)*$").test(value);
}

function constructorFlags(value) {
  // ruleid: javascript-regex-redos
  return RegExp("^(?:\\s*\\w+)*;", "g").exec(value);
}

function template(value) {
  // ruleid: javascript-regex-redos
  return new RegExp(`^(.+)+:`).test(value);
}

function domain(value) {
  // ok: javascript-regex-redos
  return /^([a-z0-9-]+\.)+[a-z]{2,}$/.test(value);
}

function separated(value) {
  // ok: javascript-regex-redos
  return /^(\w+\s+)*$/.test(value);
}

function nothingAfter(value) {
  // ok: javascript-regex-redos
  return value.match(/(\d+)+/g);
}

function bounded(value) {
  // ok: javascript-regex-redos
  return /^(a{1,3}){1,3}$/.test(value);
}

function prefixAlternation(value) {
  // ok: javascript-regex-redos
  return /^(a|ab)*c$/.test(value);
}

function dotOrNewline(value) {
  // ok: javascript-regex-redos
  return /^(.|\n)*$/.test(value);
}

function simple(value) {
  // ok: javascript-regex-redos
  return /^\w+$/.test(value) && new RegExp("^[a-z]+$").test(value);
}

function dynamic(value, pattern) {
  // ok: javascript-regex-redos
  return new RegExp(pattern).test(value);
}

function escapedParens(value) {
  // Escaped parentheses are literal characters, not a group.
  // ok: javascript-regex-redos
  return /^\(\w+\)+$/.test(value);
}

// ok: javascript-regex-redos
const help = "avoid patterns such as (a+)+$ in validators";

function groupAtEnd(value) {
  // ok: javascript-regex-redos
  return value.match(/@(([A-Za-z0-9]+[_.]?)+)/g);
}

// ---- More shapes

// ---- regex redos
// ruleid: javascript-regex-redos
const re1 = /^(a+)+$/;
// ruleid: javascript-regex-redos
const re2 = /(\w+\s?)+$/;
// ok: javascript-regex-redos
const re3 = /^[a-z0-9_-]{3,16}$/;
// ok: javascript-regex-redos
const re4 = /^\d+(\.\d+)?$/;
