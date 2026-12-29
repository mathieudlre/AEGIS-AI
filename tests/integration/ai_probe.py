"""Least privilege of siem-ai. Runs inside its container, with its own secrets and network.

Prints one line per check and exits with 1 at the first wrong answer.
"""

import asyncio
import pathlib
import socket
import ssl

import httpx
import nats

TLS = pathlib.Path("/etc/siem/tls")


def check(name, found, expected):
    print(f"{name}: {found}")
    if found != expected:
        raise SystemExit(f"FAILED {name}: expected {expected}")


def secret(name):
    return pathlib.Path("/run/secrets", name).read_text().strip()


def client(certificate):
    context = ssl.create_default_context(cafile=TLS / "ca.crt")
    if certificate:
        context.load_cert_chain(TLS / "client.crt", TLS / "client.key")
    return context


def outcome(call):
    try:
        return call()
    except (OSError, httpx.HTTPError) as error:
        return type(error).__name__


async def refused(subject):
    errors = []

    async def on_error(error):
        errors.append(str(error).lower())

    bus = await nats.connect("tls://nats:4222", user="ai", password=secret("nats_ai_password"), tls=client(True), error_cb=on_error, allow_reconnect=False)
    await bus.publish(subject, b"{}")
    await bus.flush()
    for _ in range(50):  # the refusal arrives after the answer to flush
        if errors:
            break
        await asyncio.sleep(0.1)
    await bus.close()
    return any("permissions violation" in e and subject.lower() in e for e in errors)


store = httpx.Client(base_url="https://opensearch:9200", auth=("siem-ai", secret("opensearch_ai_password")), verify="/etc/siem/ca/ca.crt", timeout=10)
check("reads events", store.post("/siem-events-*/_search", json={"size": 0}).status_code, 200)
check("writes an event", store.post("/siem-events-it/_doc", json={"x": 1}).status_code, 403)
check("reads alerts", store.post("/siem-alerts-*/_search", json={"size": 0}).status_code, 403)
check("forged alert refused", asyncio.run(refused("alerts.forged")), True)
check("stream administration refused", asyncio.run(refused("$JS.API.STREAM.DELETE.IT_NO_SUCH_STREAM")), True)

# The assistant only accepts siem-api, not even its own certificate
health = "https://siem-ai:9110/health"
check("own certificate", outcome(lambda: httpx.get(health, verify=client(True), timeout=5).status_code), 403)
no_certificate = outcome(lambda: httpx.get(health, verify=client(False), timeout=5).status_code)
check(f"no certificate ({no_certificate}) refused", isinstance(no_certificate, str), True)

# Documentation address and reserved name: no route, no resolution
check("route to the outside", outcome(lambda: socket.create_connection(("192.0.2.1", 443), timeout=5) and "open"), "OSError")
check("public name", outcome(lambda: socket.getaddrinfo("example.com", 443) and "resolved"), "gaierror")
print("ai-probe: 9 checks passed")
