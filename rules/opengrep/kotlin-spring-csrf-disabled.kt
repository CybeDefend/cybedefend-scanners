// Annotated test file for kotlin-spring-csrf-disabled. Deliberately vulnerable: do not run.
package com.example.security

import org.springframework.context.annotation.Bean
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.config.http.SessionCreationPolicy
import org.springframework.security.web.SecurityFilterChain

class SecurityConfig {
    @Bean
    fun legacy(http: HttpSecurity): SecurityFilterChain {
        // ruleid: kotlin-spring-csrf-disabled
        http.csrf().disable()
        return http.build()
    }

    @Bean
    fun dsl(http: HttpSecurity): SecurityFilterChain {
        http {
            // ruleid: kotlin-spring-csrf-disabled
            csrf { disable() }
            formLogin { }
        }
        return http.build()
    }

    @Bean
    fun lambda(http: HttpSecurity): SecurityFilterChain {
        // ruleid: kotlin-spring-csrf-disabled
        http.csrf { it.disable() }
        return http.build()
    }

    // --- negatives ---

    @Bean
    fun statelessDsl(http: HttpSecurity): SecurityFilterChain {
        http {
            // ok: kotlin-spring-csrf-disabled
            csrf { disable() }
            sessionManagement { sessionCreationPolicy = SessionCreationPolicy.STATELESS }
        }
        return http.build()
    }

    @Bean
    fun statelessChain(http: HttpSecurity): SecurityFilterChain {
        http.sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        // ok: kotlin-spring-csrf-disabled
        http.csrf().disable()
        return http.build()
    }

    @Bean
    fun enabled(http: HttpSecurity): SecurityFilterChain {
        // ok: kotlin-spring-csrf-disabled
        http.csrf { it.ignoringRequestMatchers("/webhooks/**") }
        return http.build()
    }
}

// --- Adversarial cases ---
@Configuration
class Round5Security {
    @Bean
    fun methodReference(http: HttpSecurity): SecurityFilterChain {
        // ruleid: kotlin-spring-csrf-disabled
        http.csrf(AbstractHttpConfigurer::disable)
        return http.build()
    }

    @Bean
    fun namedLambdaParameter(http: HttpSecurity): SecurityFilterChain {
        // ruleid: kotlin-spring-csrf-disabled
        http.csrf { csrf -> csrf.disable() }
        return http.build()
    }

    @Bean
    fun webflux(http: ServerHttpSecurity): SecurityWebFilterChain {
        // ruleid: kotlin-spring-csrf-disabled
        http.csrf { it.disable() }
        return http.build()
    }

    @Bean
    fun cookieRepository(http: HttpSecurity): SecurityFilterChain {
        // ok: kotlin-spring-csrf-disabled
        http.csrf { it.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()) }
        return http.build()
    }

    @Bean
    fun ignoringOnePath(http: HttpSecurity): SecurityFilterChain {
        // ok: kotlin-spring-csrf-disabled
        http.csrf { it.ignoringRequestMatchers("/webhooks/**") }
        return http.build()
    }

    @Bean
    fun otherFeatureDisabled(http: HttpSecurity): SecurityFilterChain {
        // ok: kotlin-spring-csrf-disabled
        http.formLogin { it.disable() }
        return http.build()
    }
}
