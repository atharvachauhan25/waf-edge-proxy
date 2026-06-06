/**
 * FOR TESTING ONLY — simulates token issuance.
 * In production, replace with a dedicated Auth Service.
 */

package com.example.demo;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Map;

@RestController
@RequestMapping("/token")
public class TokenController {

    private final SecretKey key;

    public TokenController(@Value("${app.jwt.secret}") String secret) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes());
    }

    @GetMapping("/generate")
    public Map<String, String> generate(
            @RequestParam String userId,
            @RequestParam String role) {

        String token = Jwts.builder()
            .subject(userId)
            .claim("role", role)
            .issuedAt(new Date())
            .expiration(new Date(System.currentTimeMillis() + 3600000))
            .signWith(key)
            .compact();

        return Map.of(
            "token", token,
            "userId", userId,
            "role", role
        );
    }
}