"""Refuse a Compose configuration that could touch the owner's other SIEM stack.

Usage: docker compose [OPTIONS] config --format json | python3 -I check_compose.py [PROFILE]
With PROFILE (core, ai, observability or lab), the services must also be exactly
those of core plus that profile. "core" is a plain "docker compose up".
With "lab" or "lab-network", the lab must be isolated too.
Exit codes: 0 isolated, 1 at least one violation, 2 unusable input.
"""

import json
import sys

# Host ports published by the other stack
SIEM_PORTS = {3000, 4222, 5601, 8025, 8080, 8222, 8686, 9090, 9100, 9101, 9104, 9200}

CORE = {
    "certs-init", "nats", "opensearch", "pg-backup", "postgres", "prometheus", "siem-api",
    "siem-api-migrate", "siem-engine", "siem-init", "siem-notify", "siem-soar", "storage-init", "vector",
}
PROFILES = {
    "core": set(),
    "ai": {"ollama", "siem-ai"},
    "observability": {"dashboards-init", "grafana", "opensearch-dashboards"},
    "lab": {"attacker", "lab-firewall", "mailpit", "suricata", "victim-linux", "victim-web"},
}
# Mailpit is in the lab profile but only receives mail from siem-notify
LAB = PROFILES["lab"] - {"mailpit"}
LAB_GATEWAYS = {"vector", "siem-soar"}  # logs in, response orders out

CAPABILITIES = {"NET_ADMIN", "NET_RAW", "SYS_NICE"}  # used by the lab, inside its own network
SOCKET_FOLDERS = {"", "/var", "/var/run", "/run"}


def violations(config):
    project = config.get("name", "")
    # "aegis" locally, "aegis-<something>" for a disposable run
    if project != "aegis" and not project.startswith("aegis-"):
        yield f"project name: {project!r}"
    for kind in ("networks", "volumes"):
        for key, item in config.get(kind, {}).items():
            name = (item or {}).get("name", "")
            if (item or {}).get("external") or name != f"{project}_{key}":
                yield f"{kind} {key}: name {name!r} is not scoped to the project"
    used = {}
    for service, spec in config["services"].items():
        if "container_name" in spec:
            yield f"{service}: fixed container name {spec['container_name']!r}"
        image = spec.get("image", "")
        if image.startswith("siem-lab/") or ("build" in spec and not image.startswith("aegis/")):
            yield f"{service}: image {image!r}"
        for key in ("network_mode", "pid", "ipc"):
            if str(spec.get(key, "")).startswith("container:"):
                yield f"{service}: {key} joins a container outside the project"
            elif spec.get(key) == "host":
                yield f"{service}: {key} is the one of the host"
        if any(str(source).startswith("container:") for source in spec.get("volumes_from", [])):
            yield f"{service}: uses the volumes of a container outside the project"
        if spec.get("privileged") or spec.get("devices") or set(spec.get("cap_add", [])) - CAPABILITIES:
            yield f"{service}: too many rights on the host"
        sources = [str(volume.get("source", "")) for volume in spec.get("volumes", [])]
        if any("docker.sock" in source or source.rstrip("/") in SOCKET_FOLDERS for source in sources if source):
            yield f"{service}: can control Docker"
        for port in spec.get("ports", []):
            published = str(port.get("published", ""))
            if port.get("host_ip") != "127.0.0.1":
                yield f"{service}: port {published or '?'} is not limited to 127.0.0.1"
            if not published.isdigit():
                yield f"{service}: published port {published!r} is not a single fixed port"
            elif int(published) in SIEM_PORTS:
                yield f"{service}: port {published} belongs to the other stack"
            elif published in used:
                yield f"{service}: port {published} is already used by {used[published]}"
            used[published] = service


def profile_violations(services, profile):
    expected = CORE | PROFILES[profile]
    for service in sorted(services - expected):
        yield f"{service}: must not start with profile {profile}"
    for service in sorted(expected - services):
        yield f"{service}: missing from profile {profile}"


def lab_violations(config):
    if not config.get("networks", {}).get("lab", {}).get("internal"):
        yield "networks lab: not internal"
    for service in sorted(LAB - set(config["services"])):
        yield f"{service}: missing, so not checked"
    for service, spec in config["services"].items():
        networks = set(spec.get("networks") or {})
        if service not in LAB:
            if "lab" in networks and service not in LAB_GATEWAYS:
                yield f"{service}: must not join the lab network"
            continue
        shares_victim = spec.get("network_mode") == "service:victim-linux" and service != "victim-linux"
        if networks != {"lab"} and not (shares_victim and not networks):
            yield f"{service}: must only use the lab network"
        if spec.get("ports"):
            yield f"{service}: publishes a port"


def main():
    profile = sys.argv[1] if len(sys.argv) > 1 else None
    if len(sys.argv) > 2 or (profile is not None and profile not in {*PROFILES, "lab-network"}):
        print(f"unknown profile: {sys.argv[1:]}", file=sys.stderr)
        return 2
    try:
        config = json.load(sys.stdin)
        count = len(config["services"])
    except (ValueError, KeyError, TypeError) as error:
        print(f"unusable configuration: {error!r}", file=sys.stderr)
        return 2
    if count == 0:
        print("unusable configuration: no service", file=sys.stderr)
        return 2
    found = list(violations(config))
    if profile in ("lab", "lab-network"):
        found += lab_violations(config)
    if profile in PROFILES:
        found += profile_violations(set(config["services"]), profile)
    for line in found:
        print(f"REFUSED {line}")
    print(f"services={count} violations={len(found)}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
