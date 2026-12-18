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

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class ResetFlowController(private val mailer: ResetFlowMailer, private val mailSender: JavaMailSender) {

    // The link built from the Host header is handed to a private method and
    // to another class, which send it.
    @PostMapping("/flow/forgot")
    fun forgot(request: HttpServletRequest, @RequestParam email: String) {
        val link = "https://" + request.serverName + "/reset?token=" + tokens.create(email)
        sendLink(email, link)
        // The call to a function named like a mail sender is itself reported.
        // ruleid: kotlin-host-header-link-poisoning
        mailer.sendReset(email, link)
    }

    private fun sendLink(email: String, link: String) {
        val message = SimpleMailMessage()
        // ruleid: kotlin-host-header-link-poisoning
        message.setText("Reset your password: " + link)
        mailSender.send(message)
    }

    // The host comes from the configuration: nothing to report in the callee.
    @PostMapping("/flow/forgot-fixed")
    fun forgotFixed(@RequestParam email: String) {
        val link = "https://" + props.publicHost + "/reset?token=" + tokens.create(email)
        sendFixed(email, link)
    }

    private fun sendFixed(email: String, link: String) {
        val message = SimpleMailMessage()
        // ok: kotlin-host-header-link-poisoning
        message.setText("Reset your password: " + link)
        mailSender.send(message)
    }
}

@Service
class ResetFlowMailer(private val mailSender: JavaMailSender) {
    fun sendReset(email: String, link: String) {
        val message = SimpleMailMessage()
        // ruleid: kotlin-host-header-link-poisoning
        message.setText("Reset your password: " + link)
        mailSender.send(message)
    }
}
