# Distributed WAF & Rate Limiting Edge Proxy

## About this project

This is an internship capstone project I built solo: a hybrid security edge proxy that intercepts outbound HTTPS traffic, inspects payloads through OWASP Coraza WAF, enforces distributed fixed-window rate limits via Spring WebFlux and Redis, and logs security events to PostgreSQL. I built the Go MITM proxy, the Spring Boot microservices (`spring-gateway`, `spring-logger`, `spring-backend`), the Coraza/Caddy integration, and the dashboard. The hardest problem was coordinating low-latency TLS interception and WAF inspection with non-blocking Redis rate-limit checks and fail-open behavior so proxy traffic does not stall if downstream state is unavailable. Next, I would add automated unit/integration tests for the rate-limit and logger endpoints and strict field-level validation on `ip` and `destinationHost`.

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

## Running the backend

The backend API was verified locally using Docker Compose v2 in WSL Ubuntu.
From the repository root, create a local `.env` file (kept out of version control) with local values for `JWT_SECRET` (at least 32 characters) and `POSTGRES_PASSWORD`:

```env
JWT_SECRET=replace-with-local-32-plus-char-secret
POSTGRES_PASSWORD=replace-with-local-db-password
```

```bash
docker compose up -d --build spring-gateway
```

This starts `spring-gateway` and its dependencies (`postgres`, `redis`, `spring-backend`, and `spring-logger`). The examples below call the gateway directly on port `8080` and require no system proxy or certificate changes.

## Example API requests

Send a normal request:

```bash
curl -i http://localhost:8080/api/check-rate-limit \
  -H 'Content-Type: application/json' \
  --data '{"ip":"127.0.0.1","destinationHost":"example.com"}'
```

Observed status: `200 OK`. Response body: `OK` (plain text).

Send malformed JSON:

```bash
curl -i http://localhost:8080/api/check-rate-limit \
  -H 'Content-Type: application/json' \
  --data '{bad-json'
```

Observed status: `400 Bad Request`. The JSON response included `"path":"/api/check-rate-limit"`, `"status":400`, and `"error":"Bad Request"`. The timestamp and request ID vary by request.

## What is missing / known limitations

- **Automated tests:** The Spring services currently only include the default `contextLoads()` test stub (`DemoApplicationTests.java`). Load testing is handled separately by `stress.py`.
- **Field-level validation:** `POST /api/check-rate-limit` rejects malformed JSON with `400 Bad Request`, but individual fields (`ip`, `destinationHost`) are read from a `Map<String, String>` with `"unknown"` defaults rather than validated individually.
- **MITM proxy key:** `mitm-proxy/ca-key.pem` is excluded from version control and must be generated locally (via `mitm-proxy/cmd/gencacert`) before running the full `mitm-proxy` service.

## AI tools used

- **Claude:** Planning, architecture, and code building during the original project build.
- **ChatGPT:** Helped review the submission brief, identify gaps in the public README, and draft documentation for the backend setup and API examples.
- **Antigravity:** Debugging, code fixing, local Docker Compose verification, and final API tests.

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
   - Open `dashboard/index.html` in a browser to view live traffic telemetry.

## Testing

The project includes a custom Python load-testing tool (`stress.py`) to validate the Redis Fixed Window race conditions and distributed locking mechanics. 

```bash
python stress.py
```
*Fires 250 concurrent HTTP requests to validate that the rate-limiter successfully cuts off traffic at the exact boundary of the 60-second fixed window.*

## License
This project was developed as an internship capstone. Open-sourced under the MIT License.
