// Annotated test file for kotlin-spring-cors-credentials-any-origin. Deliberately vulnerable: do not run.
package com.example.cors

import org.springframework.context.annotation.Bean
import org.springframework.web.bind.annotation.CrossOrigin
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.servlet.config.annotation.CorsRegistry
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer

@RestController
class AccountController {
    // ruleid: kotlin-spring-cors-credentials-any-origin
    @CrossOrigin(originPatterns = ["*"], allowCredentials = "true")
    @GetMapping("/me")
    fun me() = "me"

    // ok: kotlin-spring-cors-credentials-any-origin
    @CrossOrigin(origins = ["https://app.example.com"], allowCredentials = "true")
    @GetMapping("/profile")
    fun profile() = "profile"

    // ok: kotlin-spring-cors-credentials-any-origin
    @CrossOrigin(originPatterns = ["*"])
    @GetMapping("/public")
    fun pub() = "public"
}

class WebConfig : WebMvcConfigurer {
    override fun addCorsMappings(registry: CorsRegistry) {
        // ruleid: kotlin-spring-cors-credentials-any-origin
        registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true)
        // ok: kotlin-spring-cors-credentials-any-origin
        registry.addMapping("/api/**").allowedOrigins("https://app.example.com").allowCredentials(true)
    }
}

class CorsBeans {
    @Bean
    fun cors(): CorsConfiguration {
        val config = CorsConfiguration()
        // ruleid: kotlin-spring-cors-credentials-any-origin
        config.allowedOriginPatterns = listOf("*")
        config.allowCredentials = true
        return config
    }

    @Bean
    fun cors2(): CorsConfiguration {
        val config = CorsConfiguration()
        // ruleid: kotlin-spring-cors-credentials-any-origin
        config.addAllowedOriginPattern("*")
        config.allowCredentials = true
        return config
    }

    @Bean
    fun safe(): CorsConfiguration {
        val config = CorsConfiguration()
        // ok: kotlin-spring-cors-credentials-any-origin
        config.allowedOriginPatterns = listOf("https://*.example.com")
        config.allowCredentials = true
        return config
    }

    @Bean
    fun noCredentials(): CorsConfiguration {
        val config = CorsConfiguration()
        // ok: kotlin-spring-cors-credentials-any-origin
        config.addAllowedOriginPattern("*")
        config.allowCredentials = false
        return config
    }
}

fun Application.ktorCors() {
    // ruleid: kotlin-spring-cors-credentials-any-origin
    install(CORS) {
        anyHost()
        allowHeader(HttpHeaders.ContentType)
        allowCredentials = true
    }
}

fun Application.ktorCorsSafe() {
    // ok: kotlin-spring-cors-credentials-any-origin
    install(CORS) {
        allowHost("app.example.com", schemes = listOf("https"))
        allowCredentials = true
    }
    // ok: kotlin-spring-cors-credentials-any-origin
    install(CORS) {
        anyHost()
    }
}

// --- Adversarial cases ---
@Configuration
class Round5CorsConfig : WebMvcConfigurer {
    override fun addCorsMappings(registry: CorsRegistry) {
        // ok: kotlin-spring-cors-credentials-any-origin
        registry.addMapping("/api/**").allowedOriginPatterns("https://*.example.org").allowCredentials(true)
        // ok: kotlin-spring-cors-credentials-any-origin
        registry.addMapping("/public/**").allowedOriginPatterns("*")
        // ruleid: kotlin-spring-cors-credentials-any-origin
        registry.addMapping("/admin/**").allowedOriginPatterns("*").allowCredentials(true)
    }
}
