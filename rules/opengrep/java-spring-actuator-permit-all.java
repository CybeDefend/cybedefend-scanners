// Annotated test file for java-spring-actuator-permit-all. Deliberately vulnerable: do not run.
package com.example.security;

import org.springframework.boot.actuate.autoconfigure.security.servlet.EndpointRequest;
import org.springframework.boot.actuate.health.HealthEndpoint;
import org.springframework.boot.actuate.info.InfoEndpoint;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

public class SecurityConfig {
    @Bean
    SecurityFilterChain open(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> {
            // ruleid: java-spring-actuator-permit-all
            auth.requestMatchers(EndpointRequest.toAnyEndpoint()).permitAll();
            auth.anyRequest().authenticated();
        });
        return http.build();
    }

    @Bean
    SecurityFilterChain openPath(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> {
            // ruleid: java-spring-actuator-permit-all
            auth.requestMatchers("/actuator/**").permitAll();
            auth.anyRequest().authenticated();
        });
        return http.build();
    }

    @Bean
    SecurityFilterChain legacy(HttpSecurity http) throws Exception {
        // ruleid: java-spring-actuator-permit-all
        http.authorizeRequests().antMatchers("/management/actuator/**").permitAll();
        return http.build();
    }

    @Bean
    SecurityFilterChain excluding(HttpSecurity http) throws Exception {
        // ruleid: java-spring-actuator-permit-all
        http.authorizeHttpRequests(auth -> auth.requestMatchers(EndpointRequest.toAnyEndpoint().excluding("shutdown")).permitAll());
        return http.build();
    }

    @Bean
    SecurityFilterChain healthOnly(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
                // ok: java-spring-actuator-permit-all
                .requestMatchers(EndpointRequest.to(HealthEndpoint.class, InfoEndpoint.class)).permitAll()
                // ok: java-spring-actuator-permit-all
                .requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("ACTUATOR")
                // ok: java-spring-actuator-permit-all
                .requestMatchers("/actuator/health").permitAll()
                .anyRequest().authenticated());
        return http.build();
    }
}
