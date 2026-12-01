// Annotated test file for java-open-redirect. Deliberately vulnerable: do not run.
package com.example.redirect;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.UriBuilder;
import javax.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.view.RedirectView;

@Controller
public class LoginController {

    public void servlet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String next = req.getParameter("next");
        // ruleid: java-open-redirect
        resp.sendRedirect(next);
    }

    @GetMapping("/login/done")
    public String springView(@RequestParam("returnTo") String returnTo) {
        // ruleid: java-open-redirect
        return "redirect:" + returnTo;
    }

    @GetMapping("/go")
    public ModelAndView mav(@RequestParam String url) {
        // ruleid: java-open-redirect
        return new ModelAndView("redirect:" + url);
    }

    @GetMapping("/rv")
    public RedirectView rv(@RequestParam String target) {
        // ruleid: java-open-redirect
        return new RedirectView(target);
    }

    @GetMapping("/re")
    public ResponseEntity<Void> entity(@RequestParam String to) {
        // ruleid: java-open-redirect
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(to)).build();
    }

    public void header(HttpServletRequest req, HttpServletResponse resp) {
        // ruleid: java-open-redirect
        resp.setHeader("Location", req.getParameter("u"));
    }

    public void slashPrefix(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        // ruleid: java-open-redirect
        resp.sendRedirect("/" + req.getParameter("path"));
    }

    // --- negatives ---

    @GetMapping("/owners/new")
    public String relative(@RequestParam String ownerId) {
        // ok: java-open-redirect
        return "redirect:/owners/" + ownerId;
    }

    public void fixedPath(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        // ok: java-open-redirect
        resp.sendRedirect("/account?tab=" + req.getParameter("tab"));
    }

    public void encoded(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String next = URLEncoder.encode(req.getParameter("next"), StandardCharsets.UTF_8);
        // ok: java-open-redirect
        resp.sendRedirect(req.getContextPath() + "/login?next=" + next);
    }

    public void constant(HttpServletResponse resp) throws IOException {
        // ok: java-open-redirect
        resp.sendRedirect("/home");
    }

    public void fromConfig(HttpServletResponse resp, String logoutUrl) throws IOException {
        // ok: java-open-redirect
        resp.sendRedirect(logoutUrl);
    }
    public void tenantHome(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        TenantRecord tenant = tenants.getTenantById(req.getParameter("tenant"));
        // ok: java-open-redirect
        resp.sendRedirect(tenant.getInitialPath());
    }


    @GetMapping("/resources/{path}")
    public Response themeResource(@PathVariable String path) {
        URI target = UriBuilder.fromPath("/resources/v2").path(path).build();
        // ok: java-open-redirect
        return Response.temporaryRedirect(target).build();
    }

    @GetMapping("/jaxrs-go")
    public Response jaxrs(@RequestParam String to) {
        // ruleid: java-open-redirect
        return Response.seeOther(URI.create(to)).build();
    }

}
