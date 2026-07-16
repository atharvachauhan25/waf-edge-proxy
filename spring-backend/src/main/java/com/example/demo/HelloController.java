package com.example.demo;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class HelloController {

    private static final String EICAR_SIGNATURE =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    @GetMapping(value = "/hello", produces = MediaType.TEXT_HTML_VALUE)
    public String hello() {
        return "<!DOCTYPE html>"
            + "<html>"
            + "<head>"
            + "<title>Backend Service</title>"
            + "<style>"
            + "body { font-family: sans-serif; padding: 2rem; background: #f5f5f5; }"
            + "h2 { margin-bottom: 0.5rem; }"
            + "p { color: #555; margin-bottom: 1.5rem; font-size: 14px; }"
            + ".card { background: white; border-radius: 8px; padding: 1.5rem;"
            + "        border: 1px solid #e5e5e5; max-width: 480px; }"
            + ".card h3 { font-size: 14px; font-weight: 600; margin-bottom: 1rem; }"
            + "input[type=file] { display: block; margin: 0.75rem 0;"
            + "                    font-size: 13px; color: #333; }"
            + "button { background: #1a1a1a; color: white; border: none;"
            + "         padding: 8px 20px; border-radius: 6px; cursor: pointer;"
            + "         font-size: 13px; }"
            + "button:hover { background: #333; }"
            + "#result { margin-top: 1rem; font-size: 13px; padding: 0.75rem;"
            + "          border-radius: 6px; white-space: pre-wrap; display: none;"
            + "          border: 1px solid #e5e5e5; }"
            + "</style>"
            + "</head>"
            + "<body>"
            + "<h2>Hello! Backend is running.</h2>"
            + "<p>Service is healthy and accepting requests.</p>"
            + "<div class=\"card\">"
            + "<h3>File Upload</h3>"
            + "<input type=\"file\" id=\"fileInput\" />"
            + "<button onclick=\"upload()\">Upload</button>"
            + "<div id=\"result\"></div>"
            + "</div>"
            + "<script>"
            + "async function upload() {"
            + "  var fileInput = document.getElementById('fileInput');"
            + "  var file = fileInput.files[0];"
            + "  if (!file) { alert('Select a file first.'); return; }"
            + "  var form = new FormData();"
            + "  form.append('file', file);"
            + "  var result = document.getElementById('result');"
            + "  result.style.display = 'block';"
            + "  result.style.background = '#f9f9f9';"
            + "  result.style.color = '#333';"
            + "  result.textContent = 'Uploading...';"
            + "  try {"
            + "    var res = await fetch('/upload', { method: 'POST', body: form });"
            + "    var text = await res.text();"
            + "    if (!text || text.trim() === '') {"
            + "      result.textContent = 'Upload could not be completed. Please try again later.';"
            + "      result.style.background = '#fff8f0';"
            + "      result.style.color = '#7a4800';"
            + "      return;"
            + "    }"
            + "    var data = JSON.parse(text);"
            + "    if (!res.ok || data.status === 'blocked') {"
            + "      result.style.background = '#fff8f0';"
            + "      result.style.color = '#7a4800';"
            + "      result.textContent = data.error || 'Upload could not be completed. Please try again later.';"
            + "    } else {"
            + "      result.style.background = '#f0f7f0';"
            + "      result.style.color = '#1d5c1d';"
            + "      result.textContent = 'File received' + String.fromCharCode(10)"
            + "        + 'Name : ' + data.filename + String.fromCharCode(10)"
            + "        + 'Size : ' + data.size + ' bytes' + String.fromCharCode(10)"
            + "        + 'Type : ' + data.type;"
            + "    }"
            + "  } catch (e) {"
            + "    result.textContent = 'Upload could not be completed. Please try again later.';"
            + "    result.style.background = '#fff8f0';"
            + "    result.style.color = '#7a4800';"
            + "  }"
            + "}"
            + "</script>"
            + "</body>"
            + "</html>";
    }

    @PostMapping("/upload")
    public ResponseEntity<Map<String, Object>> upload(
            @RequestParam("file") MultipartFile file) throws IOException {

        if (file.isEmpty()) {
            return ResponseEntity.badRequest()
                .body(Map.of("error", "No file provided"));
        }

        String filename = file.getOriginalFilename() == null ? "" : file.getOriginalFilename();
        long maxBytes = 2L * 1024 * 1024; // 2MB
        if (file.getSize() > maxBytes) {
            logEvent("FILE_TOO_LARGE", filename, "File exceeds 2MB limit | Size: " + file.getSize() + " bytes");
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
                .body(Map.of("error", "File size should be less than 2MB"));
        }

        byte[] bytes = file.getBytes();
        String maliciousReason = inspectFile(filename, bytes, file.getContentType());

        if (maliciousReason != null) {
            logMaliciousContent(filename, maliciousReason);
            return ResponseEntity.ok(Map.of("status", "blocked"));
        }
        logEvent("PASSED", filename, "Clean upload accepted | Size: " + file.getSize() + " bytes");

        return ResponseEntity.ok(Map.of(
            "filename", filename,
            "size", file.getSize(),
            "type", file.getContentType() != null ? file.getContentType() : "unknown",
            "status", "Upload successful"
        ));
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, Object>> handleMaxSize(MaxUploadSizeExceededException ex) {
        return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
            .body(Map.of("error", "File size should be less than 2MB"));
    }

    /**
     * Returns a short reason string if the file is malicious, or null if clean.
     */
    private String inspectFile(String filename, byte[] bytes, String contentType) {
        String lowerName = filename.toLowerCase();

        // 1. EICAR test signature - exact known string
        String asText = new String(bytes, StandardCharsets.ISO_8859_1);
        if (asText.contains(EICAR_SIGNATURE)) {
            return "EICAR Test File (malware signature detected)";
        }

        // 2. Shell metacharacters in filename (command injection attempt)
        if (lowerName.matches(".*[|;`$<>].*") || lowerName.contains("$(") || lowerName.contains("&&")) {
            return "Shell Metacharacter in Filename";
        }

        // 3. SVG content inspection - SVGs are XML, can carry script
        if (lowerName.endsWith(".svg") || (contentType != null && contentType.contains("svg"))) {
            String content = new String(bytes, StandardCharsets.UTF_8).toLowerCase();
            if (content.contains("<script") || content.contains("onload=") ||
                content.contains("onerror=") || content.contains("javascript:")) {
                return "Malicious SVG (embedded script/XSS)";
            }
        }

        // 4. File type / magic byte mismatch for common image extensions
        if (lowerName.endsWith(".jpg") || lowerName.endsWith(".jpeg")) {
            if (!matchesMagicBytes(bytes, new int[]{0xFF, 0xD8, 0xFF})) {
                return "File Type Mismatch (claimed JPEG, content does not match)";
            }
        } else if (lowerName.endsWith(".gif")) {
            if (!(matchesMagicBytes(bytes, "GIF87a".getBytes(StandardCharsets.US_ASCII)) ||
                  matchesMagicBytes(bytes, "GIF89a".getBytes(StandardCharsets.US_ASCII)))) {
                return "File Type Mismatch (claimed GIF, content does not match)";
            }
        } else if (lowerName.endsWith(".png")) {
            if (!matchesMagicBytes(bytes, new int[]{0x89, 0x50, 0x4E, 0x47})) {
                return "File Type Mismatch (claimed PNG, content does not match)";
            }
        }

        // 5. PHP / executable webshell content
        if (asText.contains("<?php") || asText.contains("<%eval") || asText.contains("system(")) {
            return "Malicious Script Content (webshell signature)";
        }

        return null;
    }

    private void logEvent(String eventType, String filename, String details) {
        try {
            HttpClient client = HttpClient.newHttpClient();
            String encodedFilename = java.net.URLEncoder.encode(filename, StandardCharsets.UTF_8);
            String encodedDetails = java.net.URLEncoder.encode(details, StandardCharsets.UTF_8);
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://spring-logger:8082/logs/upload-event?eventType="
                    + eventType + "&filename=" + encodedFilename + "&details=" + encodedDetails))
                .GET()
                .build();
            client.sendAsync(request, HttpResponse.BodyHandlers.discarding());
        } catch (Exception e) {
            // non-blocking, fail silently
        }
    }

    private boolean matchesMagicBytes(byte[] data, int[] signature) {
        if (data.length < signature.length) return false;
        for (int i = 0; i < signature.length; i++) {
            if ((data[i] & 0xFF) != signature[i]) return false;
        }
        return true;
    }

    private boolean matchesMagicBytes(byte[] data, byte[] signature) {
        if (data.length < signature.length) return false;
        for (int i = 0; i < signature.length; i++) {
            if (data[i] != signature[i]) return false;
        }
        return true;
    }

    private void logMaliciousContent(String filename, String reason) {
        try {
            HttpClient client = HttpClient.newHttpClient();
            String encodedFilename = java.net.URLEncoder.encode(filename, StandardCharsets.UTF_8);
            String encodedReason = java.net.URLEncoder.encode(reason, StandardCharsets.UTF_8);
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://spring-logger:8082/logs/malicious-content?filename="
                    + encodedFilename + "&reason=" + encodedReason))
                .GET()
                .build();
            client.sendAsync(request, HttpResponse.BodyHandlers.discarding());
        } catch (Exception e) {
            // non-blocking, fail silently
        }
    }
}