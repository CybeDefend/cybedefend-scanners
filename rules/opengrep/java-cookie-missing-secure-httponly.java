// Annotated test file for java-cookie-missing-secure-httponly. Deliberately vulnerable: do not run.
package com.example.cookies;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Cookies {
    public void noFlags(HttpServletResponse response, String token) {
        Cookie cookie = new Cookie("session", token);
        cookie.setPath("/");
        // ruleid: java-cookie-missing-secure-httponly
        response.addCookie(cookie);
    }

    public void onlySecure(HttpServletResponse response, String token) {
        Cookie cookie = new Cookie("auth", token);
        cookie.setSecure(true);
        // ruleid: java-cookie-missing-secure-httponly
        response.addCookie(cookie);
    }

    public void explicitFalse(HttpServletResponse response, String token) {
        Cookie cookie = new Cookie("auth", token);
        // ruleid: java-cookie-missing-secure-httponly
        cookie.setSecure(false);
        cookie.setHttpOnly(true);
        response.addCookie(cookie);
    }

    public void httpOnlyOff(Cookie c) {
        // ruleid: java-cookie-missing-secure-httponly
        c.setHttpOnly(false);
    }

    // --- negatives ---

    public void both(HttpServletResponse response, String token) {
        Cookie cookie = new Cookie("session", token);
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        // ok: java-cookie-missing-secure-httponly
        response.addCookie(cookie);
    }

    public void followsRequest(HttpServletRequest request, HttpServletResponse response, String token) {
        Cookie cookie = new Cookie("session", token);
        cookie.setSecure(request.isSecure());
        cookie.setHttpOnly(true);
        // ok: java-cookie-missing-secure-httponly
        response.addCookie(cookie);
    }

    public void delete(HttpServletResponse response) {
        Cookie cookie = new Cookie("session", "");
        cookie.setMaxAge(0);
        // ok: java-cookie-missing-secure-httponly
        response.addCookie(cookie);
    }

    public void built(HttpServletResponse response, CookieFactory factory) {
        // ok: java-cookie-missing-secure-httponly
        response.addCookie(factory.sessionCookie());
    }
}

// Fully qualified servlet types.
class FullyQualified_java_cookie_missing_secure_httponly {
    public void insecureFlag(javax.servlet.http.HttpServletResponse response, String value) {
        javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("SomeCookie", value);
        // ruleid: java-cookie-missing-secure-httponly
        cookie.setSecure(false);
        cookie.setHttpOnly(true);
        cookie.setPath("/app");
        response.addCookie(cookie);
    }

    public void noFlags(jakarta.servlet.http.HttpServletResponse response, String value) {
        jakarta.servlet.http.Cookie cookie = new jakarta.servlet.http.Cookie("session", value);
        // ruleid: java-cookie-missing-secure-httponly
        response.addCookie(cookie);
    }

    public void secureFlags(javax.servlet.http.HttpServletResponse response, String value) {
        javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("SomeCookie", value);
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        // ok: java-cookie-missing-secure-httponly
        response.addCookie(cookie);
    }

    public void otherCookieClass(HttpClientContext context, String value) {
        BasicClientCookie cookie = new BasicClientCookie("upstream", value);
        // ok: java-cookie-missing-secure-httponly
        cookie.setSecure(false);
        context.getCookieStore().addCookie(cookie);
    }
}
