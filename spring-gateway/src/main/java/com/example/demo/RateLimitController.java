package com.example.demo;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class RateLimitController {

    private final ReactiveStringRedisTemplate redisTemplate;
    private final JwtUtil jwtUtil;

    @Value("${app.rate-limits.admin:1000}")
    private int adminLimit;

    @Value("${app.rate-limits.premium:500}")
    private int premiumLimit;

    @Value("${app.rate-limits.free:200}")
    private int freeLimit;

    @Value("${app.block-duration:300}")
    private int blockDuration;

    @Value("${app.window-seconds:60}")
    private int windowSeconds;

    public RateLimitController(ReactiveStringRedisTemplate redisTemplate, JwtUtil jwtUtil) {
        this.redisTemplate = redisTemplate;
        this.jwtUtil = jwtUtil;
    }

    private void sendLog(String ip, String eventType, String endpoint, String details) {
        try {
            HttpClient client = HttpClient.newHttpClient();
            String body = String.format(
                "{\"sourceIp\":\"%s\",\"eventType\":\"%s\",\"endpoint\":\"%s\",\"ruleId\":\"\",\"details\":\"%s\"}",
                ip, eventType, endpoint, details);
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://spring-logger:8082/logs"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
            client.sendAsync(request, HttpResponse.BodyHandlers.discarding());
        } catch (Exception e) {
            // fail silently
        }
    }

    private String resolveIdentity(String authHeader, String ip) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);
            if (jwtUtil.isValid(token)) {
                String userId = jwtUtil.extractUserId(token);
                String role = jwtUtil.extractRole(token);
                return role + ":" + userId;
            }
        }
        return "free:" + ip;
    }

    private int getLimit(String role) {
        return switch (role.toLowerCase()) {
            case "admin"   -> adminLimit;
            case "premium" -> premiumLimit;
            default        -> freeLimit;
        };
    }

    @PostMapping("/check-rate-limit")
    public Mono<ResponseEntity<String>> checkRateLimit(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestBody Map<String, String> payload) {
        
        String ip = payload.getOrDefault("ip", "unknown");
        String destinationHost = payload.getOrDefault("destinationHost", "unknown");
        
        String identity = resolveIdentity(authHeader, ip);
        String role = identity.split(":")[0];
        int limit = getLimit(role);

        // Include destinationHost in the key scheme as per Phase 4
        String blockKey = "blocked:" + identity + ":" + destinationHost;
        String countKey = "count:" + identity + ":" + destinationHost;

        return redisTemplate.hasKey(blockKey)
            .flatMap(isBlocked -> {
                if (isBlocked) {
                    sendLog(ip, "RATE_LIMITED", destinationHost, "Identity blocked: " + identity);
                    return Mono.just(ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body("Blocked"));
                }

                return redisTemplate.opsForValue().increment(countKey)
                    .flatMap(count -> {
                        if (count == 1) {
                            redisTemplate.expire(countKey, Duration.ofSeconds(windowSeconds)).subscribe();
                        }

                        if (count > limit) {
                            return redisTemplate.opsForValue()
                                .set(blockKey, "1", Duration.ofSeconds(blockDuration))
                                .map(set -> {
                                    sendLog(ip, "RATE_LIMITED", destinationHost, "Threshold exceeded for role=" + role + " limit=" + limit);
                                    return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body("Rate limit exceeded");
                                });
                        }

                        sendLog(ip, "PASSED", destinationHost, "Allowed | role=" + role + " count=" + count + "/" + limit);
                        return Mono.just(ResponseEntity.ok("OK"));
                    });
            });
    }
}
