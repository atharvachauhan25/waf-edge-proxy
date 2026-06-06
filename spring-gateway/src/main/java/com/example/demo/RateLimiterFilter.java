package com.example.demo;

import io.jsonwebtoken.Claims;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

@Component
public class RateLimiterFilter implements GlobalFilter, Ordered {

    private final ReactiveStringRedisTemplate redisTemplate;
    private final JwtUtil jwtUtil;

    @Value("${app.rate-limits.admin}")
    private int adminLimit;

    @Value("${app.rate-limits.premium}")
    private int premiumLimit;

    @Value("${app.rate-limits.free}")
    private int freeLimit;

    @Value("${app.block-duration}")
    private int blockDuration;

    @Value("${app.window-seconds}")
    private int windowSeconds;

    public RateLimiterFilter(ReactiveStringRedisTemplate redisTemplate,
                              JwtUtil jwtUtil) {
        this.redisTemplate = redisTemplate;
        this.jwtUtil = jwtUtil;
    }

    private void sendLog(String ip, String eventType,
                         String endpoint, String ruleId, String details) {
        try {
            HttpClient client = HttpClient.newHttpClient();
            String body = String.format(
                "{\"sourceIp\":\"%s\",\"eventType\":\"%s\"," +
                "\"endpoint\":\"%s\",\"ruleId\":\"%s\",\"details\":\"%s\"}",
                ip, eventType, endpoint, ruleId, details);
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://spring-logger:8082/logs"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
            client.sendAsync(request, HttpResponse.BodyHandlers.discarding());
        } catch (Exception e) {
            // non-blocking, fail silently
        }
    }

    private Mono<Void> silentDrop(ServerWebExchange exchange,
                                   String ip, String endpoint, String eventType, String details) {
        sendLog(ip, eventType, endpoint, "", details);
        exchange.getResponse().setStatusCode(HttpStatus.OK);
        exchange.getResponse().getHeaders().setContentLength(0);
        return exchange.getResponse().setComplete();
    }

    private String resolveIdentity(ServerWebExchange exchange) {
        String authHeader = exchange.getRequest()
            .getHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);
            if (jwtUtil.isValid(token)) {
                String userId = jwtUtil.extractUserId(token);
                String role = jwtUtil.extractRole(token);
                return role + ":" + userId;
            }
        }
        // No valid JWT — fall back to IP-based free tier
        String ip = exchange.getRequest()
            .getRemoteAddress().getAddress().getHostAddress();
        return "free:" + ip;
    }

    private int getLimit(String role) {
        return switch (role.toLowerCase()) {
            case "admin"   -> adminLimit;
            case "premium" -> premiumLimit;
            default        -> freeLimit;
        };
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange,
                              GatewayFilterChain chain) {
        String endpoint = exchange.getRequest().getPath().value();
        
        if (endpoint.equals("/favicon.ico") || endpoint.startsWith("/.well-known/")
            || endpoint.equals("/api/check-rate-limit")) {
            return chain.filter(exchange);
        }

        String ip = exchange.getRequest()
            .getRemoteAddress().getAddress().getHostAddress();
        String identity = resolveIdentity(exchange);
        String role = identity.split(":")[0];
        int limit = getLimit(role);

        String blockKey = "blocked:" + identity;
        String countKey = "count:" + identity;

        return redisTemplate.hasKey(blockKey)
            .flatMap(isBlocked -> {
                if (isBlocked) {
                    return silentDrop(exchange, ip, endpoint, "RATE_LIMITED",
                        "Identity blocked: " + identity);
                }

                return redisTemplate.opsForValue().increment(countKey)
                    .flatMap(count -> {
                        if (count == 1) {
                            redisTemplate.expire(countKey,
                                Duration.ofSeconds(windowSeconds)).subscribe();
                        }

                        if (count > limit) {
                            return redisTemplate.opsForValue()
                                .set(blockKey, "1", Duration.ofSeconds(blockDuration))
                                .flatMap(set -> silentDrop(exchange, ip, endpoint,
                                    "RATE_LIMITED",
                                    "Threshold exceeded for role=" + role +
                                    " limit=" + limit));
                        }

                        if (!endpoint.equals("/upload")) {
                            sendLog(ip, "PASSED", endpoint, "",
                                "Allowed | role=" + role +
                                " count=" + count + "/" + limit);
                        }
                        return chain.filter(exchange);
                    });
            });
    }

    @Override
    public int getOrder() {
        return -1;
    }
}