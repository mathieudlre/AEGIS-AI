"""Access to the services of the disposable stack. Standard library only."""

import base64
import json
import pathlib
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

DATA = pathlib.Path("/data")


def wait_until(what, check, timeout=60):
    """Return the first true value of check(). Fail after timeout seconds."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = check()
            if last:
                return last
        except (OSError, KeyError, ValueError) as error:
            last = repr(error)
        time.sleep(0.5)
    raise AssertionError(f"timeout after {timeout}s: {what} (last: {last!r})")


def http(method, url, body=None, headers=None, context=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {"Content-Type": "application/json", **(headers or {})}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=15, context=context) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")


def opensearch(method, path, user, password, body=None):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    context = ssl.create_default_context(cafile="/ca/ca.crt")
    return http(method, f"https://opensearch:9200/{path}", body, {"Authorization": f"Basic {token}"}, context)


def api(method, path, token=None, body=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return http(method, f"http://siem-api:9104{path}", body, headers)


def streams():
    """JetStream streams by name, with their configuration, state and consumers."""
    _, body = http("GET", "http://nats:8222/jsz?streams=true&consumers=true&config=true")
    return {s["name"]: s for account in body["account_details"] for s in account["stream_detail"]}


def ssh_event(result, user, ip, host, when=None):
    """Send one synthetic sshd line to Vector: RFC 5424 over TCP, octet counting."""
    stamp = (when or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    line = f"<38>1 {stamp} {host} sshd 4242 - - {result} password for {user} from {ip} port 50000 ssh2".encode()
    with socket.create_connection(("vector", 5140), timeout=10) as connection:
        connection.sendall(b"%d %s" % (len(line), line))
