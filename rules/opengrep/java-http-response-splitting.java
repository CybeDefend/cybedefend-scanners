// Annotated test file for java-http-response-splitting. Deliberately vulnerable: do not run.
package com.example.headers;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DownloadController {

    @GetMapping("/download")
    public void download(@RequestParam String name, HttpServletResponse resp) {
        // ruleid: java-http-response-splitting
        resp.setHeader("Content-Disposition", "attachment; filename=\"" + name + "\"");
    }

    public void servlet(HttpServletRequest req, HttpServletResponse resp) {
        String lang = req.getParameter("lang");
        // ruleid: java-http-response-splitting
        resp.addHeader("Content-Language", lang);
    }

    public void cookie(HttpServletRequest req, HttpServletResponse resp) {
        String theme = req.getParameter("theme");
        // ruleid: java-http-response-splitting
        resp.addCookie(new Cookie("theme", theme));
    }

    @GetMapping("/echo")
    public void echo(@RequestHeader("X-Trace") String trace, HttpServletResponse resp) {
        // ruleid: java-http-response-splitting
        resp.setHeader("X-Trace", trace);
    }

    public void stripped(HttpServletRequest req, HttpServletResponse resp) {
        String lang = req.getParameter("lang").replaceAll("[\\r\\n]", "");
        // ok: java-http-response-splitting
        resp.setHeader("Content-Language", lang);
    }

    public void encoded(@RequestParam String name, HttpServletResponse resp) {
        String safe = URLEncoder.encode(name, StandardCharsets.UTF_8);
        // ok: java-http-response-splitting
        resp.setHeader("Content-Disposition", "attachment; filename*=UTF-8''" + safe);
    }

    public void springDisposition(@RequestParam String name, HttpServletResponse resp) {
        ContentDisposition cd = ContentDisposition.attachment().filename(name, StandardCharsets.UTF_8).build();
        // ok: java-http-response-splitting
        resp.setHeader(HttpHeaders.CONTENT_DISPOSITION, cd.toString());
    }

    public void numeric(@RequestParam int page, HttpServletResponse resp) {
        // ok: java-http-response-splitting
        resp.setHeader("X-Page", String.valueOf(page));
    }

    public void constant(HttpServletResponse resp) {
        // ok: java-http-response-splitting
        resp.setHeader("Cache-Control", "no-store");
    }

    public void location(@RequestParam String next, HttpServletResponse resp) {
        // Reported by java-open-redirect instead.
        // ok: java-http-response-splitting
        resp.setHeader("Location", next);
    }

    public void corsHeader(HttpServletRequest req, HttpServletResponse resp) {
        // Reported by java-cors-origin-reflection instead.
        // ok: java-http-response-splitting
        resp.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, req.getHeader("Origin"));
    }

    public void sessionValue(HttpServletRequest req, HttpServletResponse resp) {
        String tenant = (String) req.getSession().getAttribute("tenant");
        // ok: java-http-response-splitting
        resp.setHeader("X-Tenant", tenant);
    }

    public void validated(HttpServletRequest req, HttpServletResponse resp) {
        String size = req.getParameter("size");
        // ok: java-http-response-splitting
        resp.addCookie(new Cookie("iconSize", IconSizes.validateIconSize(size)));
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_http_response_splitting {
    void headers(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) {
        String t = req.getParameter("t");
        // ruleid: java-http-response-splitting
        resp.addHeader("X-Trace", t);
        // ruleid: java-http-response-splitting
        resp.setHeader("Content-Disposition", "attachment; filename=\"" + t + "\"");
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", t.replaceAll("[\r\n]", ""));
        // ok: java-http-response-splitting
        resp.setIntHeader("X-Count", Integer.parseInt(t));
        // ok: java-http-response-splitting
        resp.setHeader("X-Trace", "constant");
    }
}
