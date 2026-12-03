// Annotated test file for kotlin-spring-actuator-permit-all. Deliberately vulnerable: do not run.
package com.example.security

import org.springframework.boot.actuate.autoconfigure.security.servlet.EndpointRequest
import org.springframework.boot.actuate.health.HealthEndpoint
import org.springframework.boot.actuate.info.InfoEndpoint
import org.springframework.context.annotation.Bean
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.web.SecurityFilterChain

class DslConfig {
    @Bean
    fun filterChain(http: HttpSecurity): SecurityFilterChain {
        http {
            authorizeHttpRequests {
                // ruleid: kotlin-spring-actuator-permit-all
                authorize(EndpointRequest.toAnyEndpoint(), permitAll)
                // ruleid: kotlin-spring-actuator-permit-all
                authorize("/actuator/**", permitAll)
                authorize(anyRequest, authenticated)
            }
        }
        return http.build()
    }

    @Bean
    fun actuatorChain(http: HttpSecurity): SecurityFilterChain {
        http {
            securityMatcher(EndpointRequest.toAnyEndpoint())
            authorizeHttpRequests {
                // ruleid: kotlin-spring-actuator-permit-all
                authorize(anyRequest, permitAll)
            }
        }
        return http.build()
    }

    @Bean
    fun excluding(http: HttpSecurity): SecurityFilterChain {
        http {
            authorizeHttpRequests {
                // ruleid: kotlin-spring-actuator-permit-all
                authorize(EndpointRequest.toAnyEndpoint().excluding("shutdown"), permitAll)
                // ruleid: kotlin-spring-actuator-permit-all
                authorize(pattern = "/management/actuator/**", access = permitAll)
            }
        }
        return http.build()
    }
}

class LambdaConfig {
    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http.authorizeHttpRequests { auth ->
            // ruleid: kotlin-spring-actuator-permit-all
            auth.requestMatchers(EndpointRequest.toAnyEndpoint()).permitAll()
            // ruleid: kotlin-spring-actuator-permit-all
            auth.requestMatchers("/actuator/**").permitAll()
            auth.anyRequest().authenticated()
        }
        return http.build()
    }

    @Bean
    fun itStyle(http: HttpSecurity): SecurityFilterChain =
        // ruleid: kotlin-spring-actuator-permit-all
        http.authorizeHttpRequests { it.requestMatchers(EndpointRequest.toAnyEndpoint()).permitAll() }.build()
}

// --- negatives ---

class SafeConfig {
    @Bean
    fun filterChain(http: HttpSecurity): SecurityFilterChain {
        http {
            authorizeHttpRequests {
                // ok: kotlin-spring-actuator-permit-all
                authorize(EndpointRequest.to(HealthEndpoint::class.java, InfoEndpoint::class.java), permitAll)
                // ok: kotlin-spring-actuator-permit-all
                authorize(EndpointRequest.toAnyEndpoint(), hasRole("ACTUATOR"))
                // ok: kotlin-spring-actuator-permit-all
                authorize("/actuator/health", permitAll)
                // ok: kotlin-spring-actuator-permit-all
                authorize(anyRequest, permitAll)
            }
        }
        return http.build()
    }

    @Bean
    fun actuatorChain(http: HttpSecurity): SecurityFilterChain {
        http {
            securityMatcher(EndpointRequest.toAnyEndpoint())
            authorizeHttpRequests {
                // ok: kotlin-spring-actuator-permit-all
                authorize(anyRequest, hasRole("ACTUATOR"))
            }
        }
        return http.build()
    }

    @Bean
    fun lambda(http: HttpSecurity): SecurityFilterChain {
        http.authorizeHttpRequests { auth ->
            // ok: kotlin-spring-actuator-permit-all
            auth.requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("ACTUATOR")
            // ok: kotlin-spring-actuator-permit-all
            auth.requestMatchers("/public/**").permitAll()
        }
        return http.build()
    }
}

// --- Adversarial cases ---
@Configuration
class Round5Actuator {
    @Bean
    fun healthOnly(http: HttpSecurity): SecurityFilterChain {
        http.authorizeHttpRequests {
            // ok: kotlin-spring-actuator-permit-all
            it.requestMatchers("/actuator/health").permitAll()
            // ok: kotlin-spring-actuator-permit-all
            it.requestMatchers(EndpointRequest.to(HealthEndpoint::class.java)).permitAll()
            // ok: kotlin-spring-actuator-permit-all
            it.requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("OPS")
        }
        return http.build()
    }

    @Bean
    fun everything(http: HttpSecurity): SecurityFilterChain {
        http.authorizeHttpRequests {
            // ruleid: kotlin-spring-actuator-permit-all
            it.requestMatchers("/actuator/**").permitAll()
        }
        return http.build()
    }
}
