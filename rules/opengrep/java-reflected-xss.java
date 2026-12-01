// Annotated test file for java-reflected-xss. Deliberately vulnerable: do not run.
package com.example.xss;

import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

public class GreetingServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        resp.setContentType("text/html");
        // ruleid: java-reflected-xss
        resp.getWriter().println("<h1>Hello " + name + "</h1>");
        PrintWriter out = resp.getWriter();
        // ruleid: java-reflected-xss
        out.write(req.getParameter("msg"));
        // ok: java-reflected-xss
        out.write("<p>" + Encode.forHtml(name) + "</p>");
        // ok: java-reflected-xss
        out.println(HtmlUtils.htmlEscape(req.getParameter("q")));
        // ok: java-reflected-xss
        out.println("<p>static</p>");
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        // ok: java-reflected-xss
        resp.getWriter().write("{\"echo\":\"" + req.getParameter("v") + "\"}");
    }
}

@RestController
class SearchApi {
    @GetMapping("/search")
    public String search(@RequestParam String q) {
        // ruleid: java-reflected-xss
        return "<div>No results for " + q + "</div>";
    }

    @GetMapping("/plain")
    public String plain(@RequestParam String q) {
        // ok: java-reflected-xss
        return "No results for " + q;
    }

    @GetMapping("/escaped")
    public String escaped(@RequestParam String q) {
        // ok: java-reflected-xss
        return "<div>" + HtmlUtils.htmlEscape(q) + "</div>";
    }

    @GetMapping(value = "/json", produces = MediaType.APPLICATION_JSON_VALUE)
    public String json(@RequestParam String q) {
        // ok: java-reflected-xss
        return "{\"q\":\"<" + q + ">\"}";
    }
}

@Controller
class PageController {
    @GetMapping("/page")
    @ResponseBody
    public String page(@RequestParam("title") String title) {
        // ruleid: java-reflected-xss
        return String.format("<html><title>%s</title></html>", title);
    }

    @GetMapping("/view")
    public String view(@RequestParam String title) {
        // ok: java-reflected-xss
        return "<" + title;
    }
}
