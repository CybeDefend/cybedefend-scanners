// Annotated test file for java-spring-csrf-disabled. Deliberately vulnerable: do not run.
package com.example.security;

import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

public class SecurityConfig {
    @Bean
    public SecurityFilterChain legacy(HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        http.csrf().disable().authorizeRequests().anyRequest().authenticated().and().formLogin();
        return http.build();
    }

    @Bean
    public SecurityFilterChain lambda(HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        return http
            .csrf(csrf -> csrf.disable())
            .formLogin(Customizer.withDefaults())
            .build();
    }

    @Bean
    public SecurityFilterChain methodRef(HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        http.csrf(AbstractHttpConfigurer::disable);
        http.formLogin(Customizer.withDefaults());
        return http.build();
    }

    // --- negatives ---

    @Bean
    public SecurityFilterChain statelessApi(HttpSecurity http) throws Exception {
        // ok: java-spring-csrf-disabled
        return http
            .csrf(AbstractHttpConfigurer::disable)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))
            .build();
    }

    @Bean
    public SecurityFilterChain statelessSeparate(HttpSecurity http) throws Exception {
        http.sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS);
        // ok: java-spring-csrf-disabled
        http.csrf().disable();
        return http.build();
    }

    @Bean
    public SecurityFilterChain enabled(HttpSecurity http) throws Exception {
        // ok: java-spring-csrf-disabled
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/**"));
        return http.build();
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_spring_csrf_disabled {
    void configure(HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        http.csrf(csrf -> csrf.disable());
        // ruleid: java-spring-csrf-disabled
        http.csrf(AbstractHttpConfigurer::disable);
        // ok: java-spring-csrf-disabled
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhook/**"));
        // ok: java-spring-csrf-disabled
        http.csrf(Customizer.withDefaults());
    }
}
