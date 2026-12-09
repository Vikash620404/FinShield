package com.finshield;

import com.finshield.config.AppProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

// UserDetailsServiceAutoConfiguration is excluded: FinShield authenticates with its own
// JWTs, so Spring's generated in-memory user and password must never exist.
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
@EnableConfigurationProperties(AppProperties.class)
public class FinShieldApplication {
    public static void main(String[] args) {
        SpringApplication.run(FinShieldApplication.class, args);
    }
}
