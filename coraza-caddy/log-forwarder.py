import time
import json
import urllib.request
import urllib.error
import re

LOG_FILE = "/tmp/caddy.log"
LOGGER_URL = "http://spring-logger:8082/logs"

def send_log(source_ip, event_type, endpoint, rule_id, details):
    payload = json.dumps({
        "sourceIp": source_ip,
        "eventType": event_type,
        "endpoint": endpoint,
        "ruleId": rule_id,
        "details": details
    }).encode("utf-8")
    try:
        req = urllib.request.Request(
            LOGGER_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        urllib.request.urlopen(req, timeout=3)
    except Exception:
        pass

def tail(filepath):
    while not __import__("os").path.exists(filepath):
        time.sleep(1)
    with open(filepath, "r") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            yield line

for line in tail(LOG_FILE):
    line = line.strip()
    if not line:
        continue
    try:
        entry = json.loads(line)
    except json.JSONDecodeError:
        continue

    # Coraza WAF block lines contain "transaction" and "interrupted"
    tx = entry.get("transaction", {})
    if not tx:
        continue

    interrupted = tx.get("interrupted", False)
    if not interrupted:
        continue

    source_ip = tx.get("client_ip", "unknown")
    request   = tx.get("request", {})
    endpoint  = request.get("uri", "/")
    messages  = tx.get("messages", [])

    for msg in messages:
        rule_id = str(msg.get("rule", {}).get("id", ""))
        details = msg.get("message", "WAF block")
        send_log(source_ip, "WAF_BLOCK", endpoint, rule_id, details)
        break  # one log per transaction