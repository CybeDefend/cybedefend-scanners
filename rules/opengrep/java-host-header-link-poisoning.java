// Annotated test file for java-host-header-link-poisoning. Deliberately vulnerable: do not run.
package com.example.account;

import jakarta.mail.internet.MimeMessage;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import org.thymeleaf.context.Context;

@RestController
public class PasswordController {

    private final JavaMailSender mailSender;
    private final TemplateEngine templateEngine;

    @Value("${app.base-url}")
    private String baseUrl;

    @PostMapping("/forgot")
    public void forgot(HttpServletRequest request, @RequestParam String email) throws Exception {
        String token = tokens.create(email);
        String link = request.getScheme() + "://" + request.getServerName() + "/reset?token=" + token;
        SimpleMailMessage message = new SimpleMailMessage();
        message.setTo(email);
        // ruleid: java-host-header-link-poisoning
        message.setText("Reset your password: " + link);
        mailSender.send(message);

        String verify = ServletUriComponentsBuilder.fromCurrentContextPath().path("/verify").queryParam("t", token).toUriString();
        Context ctx = new Context();
        ctx.setVariable("url", verify);
        String html = templateEngine.process("verify", ctx);
        MimeMessage mime = mailSender.createMimeMessage();
        MimeMessageHelper helper = new MimeMessageHelper(mime, true);
        // ruleid: java-host-header-link-poisoning
        helper.setText(html, true);

        String host = request.getHeader("X-Forwarded-Host");
        // ruleid: java-host-header-link-poisoning
        emailService.sendPasswordResetEmail(email, "https://" + host + "/reset/" + token);

        // ok: java-host-header-link-poisoning
        message.setText("Reset your password: " + baseUrl + "/reset?token=" + token);
        // ok: java-host-header-link-poisoning
        message.setText("Hello " + email);
        // ok: java-host-header-link-poisoning
        log.info("reset from {}", request.getServerName());
        // ok: java-host-header-link-poisoning
        label.setText(request.getServerName());
    }

    @PostMapping("/invite")
    public void invite(@RequestHeader("Host") String host, @RequestParam String email) {
        StringBuilder sb = new StringBuilder("https://");
        sb.append(host).append("/join");
        // ruleid: java-host-header-link-poisoning
        mailer.sendInvitationEmail(email, sb.toString());
        // ok: java-host-header-link-poisoning
        mailer.sendInvitationEmail(email, baseUrl + "/join");
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_host_header_link_poisoning {

    void mail(javax.servlet.http.HttpServletRequest req, JavaMailSender mailSender) {
        String link = "https://" + req.getServerName() + "/reset?token=abc";
        SimpleMailMessage message = new SimpleMailMessage();
        // ruleid: java-host-header-link-poisoning
        message.setText("Reset your password: " + link);
        String fixed = "https://app.example.com/reset?token=abc";
        SimpleMailMessage other = new SimpleMailMessage();
        // ok: java-host-header-link-poisoning
        other.setText("Reset your password: " + fixed);
    }
}
