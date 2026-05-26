# Distributed WAF & Rate Limiting Edge Proxy

A high-performance, hybrid security edge proxy designed to intercept, inspect, and rate-limit outbound HTTPS traffic. This project combines a custom Man-In-The-Middle (MITM) Go proxy, the OWASP Coraza Web Application Firewall (WAF), and a Spring WebFlux/Redis distributed rate-limiter into a single, cohesive security pipeline.

## Core Features

- **Global HTTPS Interception**: A custom Go-based proxy that dynamically generates per-host TLS leaf certificates to decrypt and inspect outbound traffic.
- **Deep Packet Inspection (WAF)**: Integrates the OWASP Coraza WAF with the Core Rule Set to detect and drop malicious payloads (SQLi, XSS, Path Traversal) before they leave the network.
- **Certificate Pinning Bypass**: Implements an explicit domain bypass mechanism. Traffic bound for hyper-secure domains (e.g., `claude.ai`) is tunneled blindly via TCP to prevent connection breakage.
- **Distributed Rate Limiting**: Uses a highly-optimized Fixed Window algorithm backed by Redis and a Spring Boot REST API to enforce strict request quotas across all distributed proxy nodes.
- **Stealth Mode Defenses**: Instead of returning standard `403 Forbidden` WAF block pages, the proxy drops malicious connections and returns a blank `200 OK` response to confuse automated vulnerability scanners.
- **Fail-Open State Management**: If the Redis cluster goes offline, the proxy defaults to a fail-open state, guaranteeing that basic internet connectivity is never halted by internal monitoring failures.
- **Real-Time SOC Dashboard**: A vanilla HTML/JS frontend that polls a PostgreSQL-backed logging microservice to display real-time telemetry, rate-limit events, and threat interceptions.

## Technology Stack

- **Core Proxy**: Go (Golang), `net/http`, `crypto/tls`
- **WAF Engine**: OWASP Coraza (Caddy integration)
- **Rate Limiting Engine**: Java, Spring Boot, Spring WebFlux (Project Reactor)
- **State Management**: Redis (Distributed Fixed Window Counters)
- **Telemetry Database**: PostgreSQL (Denormalized single-table schema for ultra-fast inserts)
- **Orchestration**: Docker & Docker Compose
- **Dashboard**: HTML5, CSS3, Vanilla JavaScript, Chart.js

## Architecture Workflow

1. **Client Request**: Client sends an outbound HTTPS request through the OS-configured proxy.
2. **TLS Interception**: The Go proxy intercepts the TCP handshake and dynamically signs a fake leaf certificate using a locally trusted Root CA.
3. **WAF Scanning**: The decrypted HTTP request payload is piped through the Coraza WAF engine. If a threat (e.g., SQLi) is detected, the request is silently dropped (Stealth Mode).
4. **Rate Limit Verification**: The proxy makes an asynchronous, ultra-low-latency POST request to the Spring Boot API (`/api/check-rate-limit`).
5. **Redis Validation**: Spring Boot increments the Fixed Window counter in Redis. If the user exceeds their tier quota, the request is blocked.
6. **Telemetry Logging**: Asynchronous background processes pipe all `PASSED`, `WAF_BLOCKED`, and `RATE_LIMITED` events to the Spring Logger microservice for persistence in PostgreSQL.

## Quick Start

### Prerequisites
- Docker & Docker Compose
- A locally installed Root CA certificate (required for the MITM proxy to decrypt HTTPS traffic without browser warnings).

### Running the Project

1. **Clone the repository**
   ```bash
   git clone https://github.com/atharvachauhan25/waf-edge-proxy.git
   cd waf-edge-proxy
   ```

2. **Boot the microservices**
   ```bash
   docker-compose up --build
   ```
   *This spins up the Postgres DB, Redis Cache, Spring Logger, Spring Backend, Spring Gateway, Coraza, and the Go MITM Proxy.*

3. **Configure your OS Proxy**
   - Set your system's HTTP/HTTPS proxy to `localhost:8888`.

4. **Access the SOC Dashboard**
   - Open `diagrams.html` or your dedicated frontend dashboard file in a browser to view live traffic telemetry.

## Testing

The project includes a custom Python load-testing tool (`stress.py`) to validate the Redis Fixed Window race conditions and distributed locking mechanics. 

```bash
python stress.py
```
*Fires 250 concurrent HTTP requests to validate that the rate-limiter successfully cuts off traffic at the exact boundary of the 60-second fixed window.*

## License
This project was developed as an internship capstone. Open-sourced under the MIT License.
