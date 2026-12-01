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
