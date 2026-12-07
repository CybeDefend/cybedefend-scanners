// Annotated test file for kotlin-host-header-link-poisoning. Deliberately vulnerable: do not run.
package com.example.account

import io.ktor.server.application.*
import io.ktor.server.routing.*
import jakarta.servlet.http.HttpServletRequest
import org.springframework.beans.factory.annotation.Value
import org.springframework.mail.SimpleMailMessage
import org.springframework.mail.javamail.MimeMessageHelper
import org.springframework.web.bind.annotation.*
import org.springframework.web.servlet.support.ServletUriComponentsBuilder

@RestController
class PasswordController(private val mailSender: JavaMailSender, private val emailService: EmailService) {

    @Value("\${app.base-url}")
    lateinit var baseUrl: String

    @PostMapping("/forgot")
    fun forgot(request: HttpServletRequest, @RequestParam email: String) {
        val token = tokens.create(email)
        val link = "${request.scheme}://${request.serverName}/reset?token=$token"
        val message = SimpleMailMessage()
        // ruleid: kotlin-host-header-link-poisoning
        message.setText("Reset your password: $link")
        val verify = ServletUriComponentsBuilder.fromCurrentContextPath().path("/verify").toUriString()
        val helper = MimeMessageHelper(mailSender.createMimeMessage(), true)
        // ruleid: kotlin-host-header-link-poisoning
        helper.setText("<a href=\"$verify?t=$token\">Verify</a>", true)
        val host = request.getHeader("X-Forwarded-Host")
        // ruleid: kotlin-host-header-link-poisoning
        emailService.sendPasswordResetEmail(email, "https://$host/reset/$token")
        // ok: kotlin-host-header-link-poisoning
        message.setText("Reset your password: $baseUrl/reset?token=$token")
        // ok: kotlin-host-header-link-poisoning
        message.setText("Hello $email")
        // ok: kotlin-host-header-link-poisoning
        log.info("reset from {}", request.serverName)
    }

    @PostMapping("/invite")
    fun invite(@RequestHeader("Host") host: String, @RequestParam email: String) {
        // ruleid: kotlin-host-header-link-poisoning
        emailService.sendInvitationEmail(email, "https://$host/join")
        // ok: kotlin-host-header-link-poisoning
        emailService.sendInvitationEmail(email, "$baseUrl/join")
    }
}

fun Route.magicLink() {
    post("/magic") {
        val url = "https://${call.request.host()}/login?token=abc"
        // ruleid: kotlin-host-header-link-poisoning
        mailer.sendMagicLinkEmail(call.receive<String>(), url)
        // ok: kotlin-host-header-link-poisoning
        call.respondText(url)
    }
}
