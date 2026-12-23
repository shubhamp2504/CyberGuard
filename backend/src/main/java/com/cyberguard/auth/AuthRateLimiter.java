package com.cyberguard.auth;

import com.cyberguard.common.ApiException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class AuthRateLimiter {

    private final int maxAttempts;
    private final long windowSeconds;
    private final Map<String, Deque<Instant>> attemptsByKey = new ConcurrentHashMap<>();

    public AuthRateLimiter(
            @Value("${cyberguard.auth.rate-limit.max-attempts:15}") int maxAttempts,
            @Value("${cyberguard.auth.rate-limit.window-seconds:60}") long windowSeconds
    ) {
        this.maxAttempts = maxAttempts;
        this.windowSeconds = windowSeconds;
    }

    public void checkAndRecord(String key) {
        Instant now = Instant.now();
        Instant cutoff = now.minusSeconds(windowSeconds);

        Deque<Instant> timestamps = attemptsByKey.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst().isBefore(cutoff)) {
                timestamps.pollFirst();
            }
            if (timestamps.size() >= maxAttempts) {
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                        "Too many authentication attempts. Please wait and try again.");
            }
            timestamps.addLast(now);
        }
    }
}
