package com.cyberguard.auth;

import com.cyberguard.common.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthRateLimiterTest {

    @Test
    void blocksRequestsAfterThresholdExceeded() {
        AuthRateLimiter limiter = new AuthRateLimiter(3, 60);

        limiter.checkAndRecord("login:127.0.0.1");
        limiter.checkAndRecord("login:127.0.0.1");
        limiter.checkAndRecord("login:127.0.0.1");

        assertThatThrownBy(() -> limiter.checkAndRecord("login:127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getStatus()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS));
    }

    @Test
    void tracksSeparateKeysIndependently() {
        AuthRateLimiter limiter = new AuthRateLimiter(1, 60);
        limiter.checkAndRecord("login:10.0.0.1");
        limiter.checkAndRecord("login:10.0.0.2");

        assertThatThrownBy(() -> limiter.checkAndRecord("login:10.0.0.1"))
                .isInstanceOf(ApiException.class);
    }
}
