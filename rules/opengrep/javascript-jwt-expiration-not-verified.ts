// Annotated test file for javascript-jwt-expiration-not-verified. Deliberately vulnerable: do not run.
import jwt from "jsonwebtoken";
import { Injectable } from "@nestjs/common";
import { PassportStrategy } from "@nestjs/passport";
import { ExtractJwt, Strategy } from "passport-jwt";
import { JwtService } from "@nestjs/jwt";

const SECRET = process.env.JWT_SECRET;

export function readUser(token: string) {
  // ruleid: javascript-jwt-expiration-not-verified
  return jwt.verify(token, SECRET, { algorithms: ["HS256"], ignoreExpiration: true });
}

export function readUserCb(token: string, cb) {
  // ruleid: javascript-jwt-expiration-not-verified
  jwt.verify(token, SECRET, { ignoreExpiration: true }, cb);
}

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor() {
    // ruleid: javascript-jwt-expiration-not-verified
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: true,
      secretOrKey: SECRET,
    });
  }
}

export async function nestVerify(jwtService: JwtService, token: string) {
  // ruleid: javascript-jwt-expiration-not-verified
  return jwtService.verifyAsync(token, { secret: SECRET, ignoreExpiration: true });
}

@Injectable()
export class SafeStrategy extends PassportStrategy(Strategy) {
  constructor() {
    // ok: javascript-jwt-expiration-not-verified
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: false,
      secretOrKey: SECRET,
    });
  }
}

export function strict(token: string) {
  // ok: javascript-jwt-expiration-not-verified
  return jwt.verify(token, SECRET, { algorithms: ["HS256"], clockTolerance: 5 });
}

// Reading an expired refresh token to find its owner, then refusing it, is decoding without trust.
export function owner(token: string) {
  // ok: javascript-jwt-expiration-not-verified
  return jwt.decode(token);
}

// An unrelated option bag that happens to use the same key.
// ok: javascript-jwt-expiration-not-verified
const cacheOptions = { ignoreExpiration: true, ttl: 60 };

// An expired token is re-read only to tell "expired, please renew" from "forged".
export function classify(token: string) {
  try {
    return { ok: true, claims: jwt.verify(token, SECRET, { algorithms: ["HS256"] }) };
  } catch (error) {
    if (error instanceof jwt.TokenExpiredError) {
      // ok: javascript-jwt-expiration-not-verified
      jwt.verify(token, SECRET, { algorithms: ["HS256"], ignoreExpiration: true });
      return { ok: false, code: "expired" };
    }
    return { ok: false, code: "invalid" };
  }
}

// ---- Adversarial cases (evasions and their safe twins)

// ruleid: javascript-jwt-expiration-not-verified
jwt.verify(token, key, { algorithms: ["RS256"], ignoreExpiration: true });
// ok: javascript-jwt-expiration-not-verified
jwt.verify(token, key, { algorithms: ["RS256"], ignoreExpiration: false });
