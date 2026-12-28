"""Access to the services of the disposable stack. Standard library only."""

import base64
import json
import os
import pathlib
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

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


def fetch(method, url, data=None, headers=None, context=None):
    """Return the status, the headers and the raw body, for errors too."""
    request = urllib.request.Request(url, data, headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def http(method, url, body=None, headers=None, context=None):
    data = None if body is None else json.dumps(body).encode()
    status, _, raw = fetch(method, url, data, {"Content-Type": "application/json", **(headers or {})}, context)
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")


def basic(user, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def ca_context():
    return ssl.create_default_context(cafile="/ca/ca.crt")


def opensearch(method, path, user, password, body=None):
    return http(method, f"https://opensearch:9200/{path}", body, basic(user, password), ca_context())


API = "http://siem-api:9104"


def token(account):
    """Token of a test account, created by integration.sh: viewer, analyst, analyst2, responder or admin."""
    return (DATA / f"{account}.token").read_text().strip()


def api(method, path, token=None, body=None, csrf=True):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if csrf and method != "GET":
        headers["X-SIEM-Request"] = "integration"
    return http(method, API + path, body, headers)


def read(path, account="viewer"):
    status, body = api("GET", path, token(account))
    assert status == 200, (path, status, body)
    return body


def metric(address, name, **labels):
    """Sum of the series of a Prometheus metric that carry these labels."""
    _, _, raw = fetch("GET", f"http://{address}/metrics")
    total = 0.0
    for line in raw.decode().splitlines():
        found = re.fullmatch(r"(\w+)(?:\{(.*)\})? (\S+)", line)
        if found and found[1] == name and all(f'{k}="{v}"' in (found[2] or "") for k, v in labels.items()):
            total += float(found[3])
    return total


def streams():
    """JetStream streams by name, with their configuration, state and consumers."""
    _, body = http("GET", "http://nats:8222/jsz?streams=true&consumers=true&config=true")
    return {s["name"]: s for account in body["account_details"] for s in account["stream_detail"]}


def drained(stream):
    """True when every consumer of the stream has read and acknowledged all its messages."""
    consumers = streams()[stream]["consumer_detail"]
    return bool(consumers) and all(c["num_pending"] == 0 and c["num_ack_pending"] == 0 for c in consumers)


def admin(method, path, body=None):
    return opensearch(method, path, "admin", os.environ["OPENSEARCH_ADMIN_PASSWORD"], body)


def stored_events(host):
    status, body = admin("POST", "siem-events-*/_count", {"query": {"term": {"host.name": host}}})
    return body["count"] if status == 200 else 0


def stored_alerts():
    status, body = admin("POST", "siem-alerts-*/_search", {"size": 1000})
    assert status == 200, body
    return [hit["_source"] for hit in body["hits"]["hits"]]


def new_alerts(send, events):
    """Call send(), wait until its events are fully processed, return the alerts they produced.

    The engine acknowledges an event after publishing its alerts, so the result is complete.
    """
    known = {a["event"]["id"] for a in stored_alerts()}
    before = streams()["EVENTS"]["state"]["messages"]
    send()
    wait_until(f"{events} events in NATS", lambda: streams()["EVENTS"]["state"]["messages"] >= before + events)
    wait_until("engine has processed the events", lambda: drained("EVENTS"))
    published = streams()["ALERTS"]["state"]["messages"]
    assert streams()["EVENTS"]["state"]["messages"] == before + events, "more events than sent"
    wait_until(f"{published} searchable alerts", lambda: len(stored_alerts()) == published)
    wait_until("API, SOAR and notifications have read the alerts", lambda: drained("ALERTS"))
    return [a for a in stored_alerts() if a["event"]["id"] not in known]


def syslog(lines):
    """Send lines to Vector: RFC 5424 over TCP, octet counting. One connection keeps their order.

    Each line is (host, program, message, time). All use the authpriv facility.
    """
    frames = [f"<86>1 {when:%Y-%m-%dT%H:%M:%S.%fZ} {host} {program} 4242 - - {message}".encode() for host, program, message, when in lines]
    with socket.create_connection(("vector", 5140), timeout=10) as connection:
        connection.sendall(b"".join(b"%d %s" % (len(frame), frame) for frame in frames))


def ssh_events(events):
    """Send synthetic sshd lines. Each event is (result, user, ip, host, time)."""
    syslog([(host, "sshd", f"{result} password for {user} from {ip} port 50000 ssh2", when) for result, user, ip, host, when in events])


def replay(source, events):
    """Send JSON events to the HTTPS input of Vector, stamped with increasing current times."""
    now = datetime.now(timezone.utc)
    stamped = [
        {"@timestamp": f"{now + timedelta(milliseconds=i):%Y-%m-%dT%H:%M:%S.%f}"[:23] + "Z", "siem_replay": {"dataset": "integration"}, **event}
        for i, event in enumerate(events)
    ]
    body = "".join(json.dumps(event) + "\n" for event in stamped).encode()
    headers = {"Content-Type": "application/x-ndjson", **basic("replay", os.environ["REPLAY_PASSWORD"])}
    status, _, raw = fetch("POST", f"https://vector:8080/{source}", body, headers, ca_context())
    assert status == 200, (status, raw)


def sample(path):
    """Events of a synthetic sample: one JSON per line, an array, or a CloudTrail export."""
    text = pathlib.Path("/samples", path).read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except ValueError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return document["Records"] if isinstance(document, dict) and "Records" in document else document


class Nats:
    """Small NATS client. Needs the client certificate, so only the "insider" service can use it."""

    def __init__(self, user, certificate=True):
        raw = socket.create_connection(("nats", 4222), timeout=10)
        assert raw.recv(65536).startswith(b"INFO ")
        context = ca_context()
        if certificate:
            context.load_cert_chain("/admin/admin.crt", "/admin/admin.key")
        self.socket = context.wrap_socket(raw, server_hostname="nats")
        self.lines = self.socket.makefile("rb")
        options = {"user": user, "pass": os.environ[f"NATS_{user.upper()}_PASSWORD"], "verbose": False, "pedantic": False, "headers": True, "protocol": 1}
        self.send(f"CONNECT {json.dumps(options)}\r\nPING\r\n".encode())
        self.receive(b"PONG")
        self.send(b"SUB _INBOX.integration 1\r\n")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.lines.close()
        self.socket.close()

    def send(self, data):
        self.socket.sendall(data)

    def receive(self, expected):
        """Next line that starts with expected. A refusal raises PermissionError."""
        while True:
            line = self.lines.readline()
            if not line:
                raise ConnectionError("NATS closed the connection")
            if line.startswith(b"-ERR"):
                raise PermissionError(line.decode().strip())
            if line.startswith(b"PING"):
                self.send(b"PONG\r\n")
            elif line.startswith(expected):
                return line

    def request(self, subject, payload=b""):
        """Publish and return the JSON answer (JetStream API or publication receipt)."""
        self.send(b"PUB %s _INBOX.integration %d\r\n%s\r\n" % (subject.encode(), len(payload), payload))
        size = int(self.receive(b"MSG").split()[-1])
        return json.loads(self.lines.read(size + 2))

    def last_message(self, stream, subject):
        return self.request(f"$JS.API.STREAM.MSG.GET.{stream}", json.dumps({"last_by_subj": subject}).encode())["message"]
