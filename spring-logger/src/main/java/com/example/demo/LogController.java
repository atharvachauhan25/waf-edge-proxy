package com.example.demo;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/logs")
@RequiredArgsConstructor
@CrossOrigin(origins = "*")
public class LogController {

    private final LogRepository logRepository;

    @DeleteMapping
    public ResponseEntity<Void> clearLogs() {
        logRepository.deleteAll();
        return ResponseEntity.ok().build();
    }

    @PostMapping
    public ResponseEntity<Void> ingest(@RequestBody Map<String, String> payload) {
        LogEntry entry = LogEntry.builder()
            .timestamp(LocalDateTime.now())
            .sourceIp(payload.getOrDefault("sourceIp", "unknown"))
            .eventType(payload.getOrDefault("eventType", "UNKNOWN"))
            .endpoint(payload.getOrDefault("endpoint", "/"))
            .ruleId(payload.getOrDefault("ruleId", ""))
            .details(payload.getOrDefault("details", ""))
            .build();
        logRepository.save(entry);
        return ResponseEntity.ok().build();
    }

    @GetMapping
    public ResponseEntity<List<LogEntry>> getLogs() {
        return ResponseEntity.ok(logRepository.findAllByOrderByTimestampDesc());
    }

    @GetMapping("/waf-event")
public ResponseEntity<Void> wafEvent(
    @RequestParam(name = "sourceIp", defaultValue = "unknown") String sourceIp,
    @RequestParam(name = "endpoint", defaultValue = "/") String endpoint,
    @RequestParam(name = "attackType", required = false) String attackTypeParam
) {
    String attackType = attackTypeParam;
    if (attackType == null || attackType.isEmpty()) {
        attackType = detectAttackType(endpoint);
    }
    
    // If endpoint is /upload, it's always a malicious file upload attempt
    if (endpoint.contains("upload") && attackType.equals("Unknown")) {
        attackType = "Malicious File Upload";
    }
    
    LogEntry entry = LogEntry.builder()
        .timestamp(LocalDateTime.now())
        .sourceIp(sourceIp)
        .eventType("WAF_BLOCKED")
        .endpoint(endpoint)
        .ruleId("CRS")
        .details("Blocked by Coraza WAF | Attack type: " + attackType)
        .build();
    logRepository.save(entry);
    return ResponseEntity.ok().build();
}

@GetMapping("/upload-event")
public ResponseEntity<Void> uploadEvent(
    @RequestParam(name = "eventType", defaultValue = "UNKNOWN") String eventType,
    @RequestParam(name = "filename", defaultValue = "unknown") String filename,
    @RequestParam(name = "details", defaultValue = "") String details
) {
    LogEntry entry = LogEntry.builder()
        .timestamp(LocalDateTime.now())
        .sourceIp("backend-detected")
        .eventType(eventType)
        .endpoint("/upload")
        .ruleId("UPLOAD-CHECK")
        .details(details + " | File: " + filename)
        .build();
    logRepository.save(entry);
    return ResponseEntity.ok().build();
}

@GetMapping("/malicious-content")
public ResponseEntity<Void> maliciousContent(
    @RequestParam(name = "filename", defaultValue = "unknown") String filename,
    @RequestParam(name = "reason", defaultValue = "Unknown") String reason
) {
    LogEntry entry = LogEntry.builder()
        .timestamp(LocalDateTime.now())
        .sourceIp("backend-detected")
        .eventType("MALICIOUS_CONTENT")
        .endpoint("/upload")
        .ruleId("CONTENT-SCAN")
        .details(reason + " | File: " + filename)
        .build();
    logRepository.save(entry);
    return ResponseEntity.ok().build();
}

private String detectAttackType(String endpoint) {
    if (endpoint == null) return "Unknown";
    
    String decoded;
    try {
        decoded = java.net.URLDecoder.decode(endpoint, "UTF-8").toLowerCase();
    } catch (Exception e) {
        decoded = endpoint.toLowerCase();
    }
    
    if (decoded.contains("../") || decoded.contains("..\\") ||
        decoded.contains("%2f..") || decoded.contains("etc/passwd") ||
        decoded.contains("etc%2fpasswd") || decoded.contains("..%2f") ||
        decoded.contains("passwd") || decoded.contains("upload")) {
        // check if it's an upload endpoint with traversal
        if (decoded.contains("upload")) return "Malicious File Upload";
    }
    if (decoded.contains("../") || decoded.contains("..\\") ||
        decoded.contains("passwd") || decoded.contains("etc/")) 
        return "Path Traversal";
    if (decoded.contains("select") || decoded.contains("union") ||
        decoded.contains("or%20") || decoded.contains("%27") ||
        decoded.contains("' or") || decoded.contains("1=1"))
        return "SQLi";
    if (decoded.contains("<script") || decoded.contains("alert(") ||
        decoded.contains("onerror") || decoded.contains("javascript:"))
        return "XSS";
    if (decoded.contains("cmd=") || decoded.contains("exec(") ||
        decoded.contains(";ls") || decoded.contains("|whoami"))
        return "Command Injection";
    return "Unknown";
}
}