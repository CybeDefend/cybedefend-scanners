// Annotated test file for javascript-jwt-verification-disabled. Deliberately vulnerable: do not run.
const jwt = require("jsonwebtoken");
const jwtSimple = require("jwt-simple");
const jose = require("jose");

function verifyLoose(token) {
  // ruleid: javascript-jwt-verification-disabled
  return jwt.verify(token, null, { algorithms: ["HS256", "none"] });
}

function issue(user) {
  // ruleid: javascript-jwt-verification-disabled
  return jwt.sign({ sub: user.id }, null, { algorithm: "none" });
}

function decodeSimple(token) {
  // ruleid: javascript-jwt-verification-disabled
  return jwtSimple.decode(token, process.env.SECRET, true);
}

function unsecured(token) {
  // ruleid: javascript-jwt-verification-disabled
  return jose.UnsecuredJWT.decode(token);
}

function verifyStrict(token) {
  // ok: javascript-jwt-verification-disabled
  return jwt.verify(token, process.env.PUBLIC_KEY, { algorithms: ["RS256"] });
}

function issueSigned(user) {
  // ok: javascript-jwt-verification-disabled
  return jwt.sign({ sub: user.id }, process.env.SECRET, { algorithm: "HS256", expiresIn: "1h" });
}

function decodeSimpleChecked(token) {
  // ok: javascript-jwt-verification-disabled
  return jwtSimple.decode(token, process.env.SECRET);
}

function decodeSimpleAlgo(token) {
  // ok: javascript-jwt-verification-disabled
  return jwtSimple.decode(token, process.env.SECRET, false, "HS512");
}
