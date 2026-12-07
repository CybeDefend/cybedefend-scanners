// Annotated test file for java-spring-cors-credentials-any-origin. Deliberately vulnerable: do not run.
package com.example.cors;

import java.util.Arrays;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@RestController
public class AccountController {
    // ruleid: java-spring-cors-credentials-any-origin
    @CrossOrigin(originPatterns = "*", allowCredentials = "true")
    @GetMapping("/me")
    public String me() { return "me"; }

    // ruleid: java-spring-cors-credentials-any-origin
    @CrossOrigin(allowCredentials = "true", originPatterns = {"*"}, maxAge = 3600)
    @GetMapping("/orders")
    public String orders() { return "orders"; }

    // ok: java-spring-cors-credentials-any-origin
    @CrossOrigin(origins = "https://app.example.com", allowCredentials = "true")
    @GetMapping("/profile")
    public String profile() { return "profile"; }

    // ok: java-spring-cors-credentials-any-origin
    @CrossOrigin(originPatterns = "*")
    @GetMapping("/public")
    public String pub() { return "public"; }

    // ok: java-spring-cors-credentials-any-origin
    @CrossOrigin(originPatterns = "https://*.example.com", allowCredentials = "true")
    @GetMapping("/tenant")
    public String tenant() { return "tenant"; }
}

class CorsConfig implements WebMvcConfigurer {
    @Override
    public void addCorsMappings(CorsRegistry registry) {
        // ruleid: java-spring-cors-credentials-any-origin
        registry.addMapping("/api/**").allowedOriginPatterns("*").allowedMethods("GET", "POST").allowCredentials(true);
    }
}

class CorsConfigReversed implements WebMvcConfigurer {
    @Override
    public void addCorsMappings(CorsRegistry registry) {
        // ruleid: java-spring-cors-credentials-any-origin
        registry.addMapping("/**").allowCredentials(true).allowedOriginPatterns("*");
    }
}

class CorsConfigSafe implements WebMvcConfigurer {
    @Override
    public void addCorsMappings(CorsRegistry registry) {
        // ok: java-spring-cors-credentials-any-origin
        registry.addMapping("/**").allowedOrigins("https://app.example.com").allowCredentials(true);
        // ok: java-spring-cors-credentials-any-origin
        registry.addMapping("/public/**").allowedOriginPatterns("*").allowCredentials(false);
    }
}

class CorsBeans {
    @Bean
    UrlBasedCorsConfigurationSource source() {
        CorsConfiguration config = new CorsConfiguration();
        // ruleid: java-spring-cors-credentials-any-origin
        config.addAllowedOriginPattern("*");
        config.addAllowedHeader("*");
        config.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource src = new UrlBasedCorsConfigurationSource();
        src.registerCorsConfiguration("/**", config);
        return src;
    }

    @Bean
    CorsConfiguration listForm() {
        CorsConfiguration config = new CorsConfiguration();
        // ruleid: java-spring-cors-credentials-any-origin
        config.setAllowedOriginPatterns(List.of("*"));
        config.setAllowCredentials(true);
        return config;
    }

    @Bean
    CorsConfiguration safeList() {
        CorsConfiguration config = new CorsConfiguration();
        // ok: java-spring-cors-credentials-any-origin
        config.setAllowedOriginPatterns(Arrays.asList("https://*.example.com"));
        config.setAllowCredentials(true);
        return config;
    }

    @Bean
    CorsConfiguration noCredentials() {
        CorsConfiguration config = new CorsConfiguration();
        // ok: java-spring-cors-credentials-any-origin
        config.addAllowedOriginPattern("*");
        config.setAllowCredentials(false);
        return config;
    }
}
