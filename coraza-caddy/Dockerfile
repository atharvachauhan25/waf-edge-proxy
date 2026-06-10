FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y python3 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY caddy /usr/local/bin/caddy
RUN chmod +x /usr/local/bin/caddy

COPY log-forwarder.py /app/log-forwarder.py

EXPOSE 80
CMD caddy run --config /etc/caddy/Caddyfile 2>&1 | tee /tmp/caddy.log & python3 /app/log-forwarder.py