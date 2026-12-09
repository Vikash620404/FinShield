package com.finshield.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.finshield.config.AppProperties;
import com.finshield.error.ApiException;
import org.junit.jupiter.api.Test;

class LoginRateLimiterTest {

    @Test
    void blocksAnIpAfterTheLimitButNotOtherIps() {
        AppProperties props = new AppProperties();
        props.getSecurity().setLoginRateLimit(3);
        LoginRateLimiter limiter = new LoginRateLimiter(props);

        for (int i = 0; i < 3; i++) {
            limiter.check("10.0.0.1");
        }
        assertThatThrownBy(() -> limiter.check("10.0.0.1"))
                .isInstanceOf(ApiException.class)
                .matches(e -> ((ApiException) e).status() == 429);
        assertThatCode(() -> limiter.check("10.0.0.2")).doesNotThrowAnyException();
    }
}
