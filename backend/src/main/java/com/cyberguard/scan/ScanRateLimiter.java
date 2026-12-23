package com.cyberguard.scan;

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
public class ScanRateLimiter {

    private final int maxScansPerWindow;
    private final long windowSeconds;
    private final Map<String, Deque<Instant>> buckets = new ConcurrentHashMap<>();

    public ScanRateLimiter(
            @Value("${cyberguard.scan.rate-limit.max-per-window:20}") int maxScansPerWindow,
            @Value("${cyberguard.scan.rate-limit.window-seconds:60}") long windowSeconds
    ) {
        this.maxScansPerWindow = maxScansPerWindow;
        this.windowSeconds = windowSeconds;
    }

    public void checkAndRecord(String actorKey) {
        Instant now = Instant.now();
        Instant cutoff = now.minusSeconds(windowSeconds);
        Deque<Instant> timestamps = buckets.computeIfAbsent(actorKey, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst().isBefore(cutoff)) {
                timestamps.pollFirst();
            }
            if (timestamps.size() >= maxScansPerWindow) {
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                        "Scan creation rate limit exceeded. Please wait before launching another scan.");
            }
            timestamps.addLast(now);
        }
    }
}
