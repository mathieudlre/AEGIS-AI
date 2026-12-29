"""Refuse a Compose configuration that could touch the owner's other SIEM stack.

Usage: docker compose [OPTIONS] config --format json | python3 -I check_compose.py [PROFILE]
With PROFILE (core, accounts, ai, observability or lab), the services must also be exactly
those of core plus that profile. "core" is a plain "docker compose up".
With "lab" or "lab-network", the lab must be isolated too.
With "integration WORK_DIR", check all profiles against the test mount list.
Exit codes: 0 isolated, 1 at least one violation, 2 unusable input.
"""

import json
import sys
from pathlib import Path

# Host ports published by the other stack
SIEM_PORTS = {3000, 4222, 5601, 8025, 8080, 8222, 8686, 9090, 9100, 9101, 9104, 9200}

CORE = {
    "certs-init", "nats", "opensearch", "pg-backup", "postgres", "prometheus", "siem-api",
    "siem-api-migrate", "siem-engine", "siem-init", "siem-notify", "siem-soar", "storage-init", "vector",
}
PROFILES = {
    "core": set(),
    "accounts": {"siem-account", "siem-account-import"},
    "ai": {"ollama", "siem-ai"},
    "observability": {"dashboards-init", "grafana", "opensearch-dashboards"},
    "lab": {"attacker", "lab-firewall", "mailpit", "suricata", "victim-linux", "victim-web"},
}
# Mailpit is in the lab profile but only receives mail from siem-notify
LAB = PROFILES["lab"] - {"mailpit"}
LAB_GATEWAYS = {"vector", "siem-soar"}  # logs in, response orders out

CAPABILITIES = {"NET_ADMIN", "NET_RAW", "SYS_NICE"}  # used by the lab, inside its own network
SOCKET_FOLDERS = {"", "/var", "/var/run", "/run"}


def lab_binds():
    repo = Path(__file__).resolve().parents[2]
    return {
        ("victim-web", repo / "lab/nginx/nginx.conf", "/etc/nginx/nginx.conf", True),
        ("victim-web", repo / "lab/nginx/html", "/usr/share/nginx/html", True),
    }


def integration_mounts(work):
    repo = Path(__file__).resolve().parents[2]
    return {
        ("dashboards-init", repo / "dashboards/saved-objects", "/saved-objects", True),
        ("grafana", repo / "config/grafana/provisioning", "/etc/grafana/provisioning", True),
        ("grafana", repo / "config/grafana/dashboards", "/var/lib/grafana/dashboards", True),
        ("insider", repo / "tests/integration", "/tests", True),
        ("insider", repo / "tests/samples", "/samples", True),
        ("insider", work / "data", "/data", True),
        ("insider", repo / "lab/victim-linux/auditd-replay/sample.log", "/auditd/sample.log", True),
        ("nats", repo / "config/nats/nats-server.conf", "/etc/nats/nats-server.conf", True),
        ("opensearch", repo / "config/opensearch/opensearch.yml", "/usr/share/opensearch/config/opensearch.yml", True),
        ("pg-backup", repo / "config/postgres/pg-backup.sh", "/pg-backup.sh", True),
        ("postgres", repo / "config/postgres/01-comptes.sh", "/docker-entrypoint-initdb.d/01-comptes.sh", True),
        ("probe", repo / "tests/integration", "/tests", True),
        ("probe", work / "data/addresses.txt", "/addresses.txt", True),
        ("prometheus", repo / "config/prometheus/prometheus.yml", "/etc/prometheus/prometheus.yml", True),
        ("prometheus", repo / "config/prometheus/rules", "/etc/prometheus/rules", True),
        ("runner", repo / "tests/integration", "/tests", True),
        ("runner", repo / "tests/samples", "/samples", True),
        ("runner", repo / "dashboards", "/dashboards", True),
        ("runner", work / "data", "/data", True),
        ("runner", work / "data/reference.json", "/data/reference.json", False),
        ("siem-api", repo / "config/incidents", "/etc/siem/incidents", True),
        ("siem-api", repo / "config/assets", "/etc/siem/assets", True),
        ("siem-engine", repo / "rules", "/etc/siem/rules", True),
        ("siem-init", repo / "dashboards/index-templates", "/templates", True),
        ("siem-init", repo / "dashboards/ism", "/ism", True),
        ("siem-soar", repo / "rules", "/etc/siem/rules", True),
        ("siem-soar", repo / "playbooks", "/etc/siem/playbooks", True),
        ("vector", repo / "collectors/vector", "/etc/vector", True),
        *lab_binds(),
    }


def mount_violations(config, work):
    expected = integration_mounts(work)
    for service, spec in config["services"].items():
        if spec.get("volumes_from"):
            yield f"{service}: inherited mounts"
        for mount in spec.get("volumes", []):
            if mount["type"] in ("volume", "tmpfs"):
                continue
            source = Path(mount["source"])
            target = mount["target"]
            key = (service, source, target, mount.get("read_only", False))
            if mount["type"] != "bind" or key not in expected or mount.get("bind", {}).get("propagation"):
                yield f"{service}: unexpected mount at {target}"
                continue
            expected.remove(key)
            if not source.exists() or source.resolve() != source:
                yield f"{service}: missing or redirected source for {target}"
    for service, _, target, _ in sorted(expected):
        yield f"{service}: missing mount at {target}"
    for name, volume in config.get("volumes", {}).items():
        if volume.get("driver_opts") or volume.get("driver", "local") != "local":
            yield f"{name}: custom volume driver or options"
    if config.get("configs"):
        yield "unexpected Compose configs"
    files = {name: Path(spec["file"]) for name, spec in config.get("secrets", {}).items() if "file" in spec}
    if files != {"siem_users": work / "users.yml"}:
        yield "unexpected file-backed secrets"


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
        if spec.get("use_api_socket") or spec.get("provider"):
            yield f"{service}: Docker API access or external provider"
        for phase in ("post_start", "pre_stop"):
            if any(hook.get("privileged") for hook in spec.get(phase, [])):
                yield f"{service}: privileged {phase} hook"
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


LAB_LOG_MOUNTS = {
    "lab-firewall": ("firewall-logs", "/var/log/lab-firewall"),
    "suricata": ("suricata-logs", "/var/log/suricata"),
}
VICTIM_ENV = {
    "LAB_VICTIM_PASSWORD", "LAB_AGENT_TOKEN_FILE", "LAB_AGENT_ALLOWED_HOSTS",
    "LAB_AGENT_CLIENT_NAME", "LAB_AGENT_PROTECTED_HOSTS", "LAB_AGENT_LOG_COLLECTORS",
}


def lab_violations(config, *, integration=False):
    if not config.get("networks", {}).get("lab", {}).get("internal"):
        yield "networks lab: not internal"
    token = config.get("secrets", {}).get("lab_agent_token")
    if token is not None and token.get("environment") != "LAB_AGENT_TOKEN":
        yield "lab_agent_token: unexpected secret source"
    for service in sorted(LAB - set(config["services"])):
        yield f"{service}: missing, so not checked"
    for service, spec in config["services"].items():
        networks = set(spec.get("networks") or {})
        mode = spec.get("network_mode") or ""
        shares_victim = (mode == "service:victim-linux"
                         and service in {"lab-firewall", "suricata", "victim-web"})
        if mode.startswith("service:") and not shares_victim:
            yield f"{service}: unexpected shared network namespace"
        elif integration and mode and mode != "none" and not shares_victim:
            yield f"{service}: unexpected integration network mode"
        if spec.get("pid") or spec.get("ipc"):
            yield f"{service}: unexpected PID or IPC namespace"
        if integration and service == "probe":
            if any(spec.get(key) for key in ("post_start", "pre_stop")):
                yield "probe: unexpected namespace or lifecycle hook"
            if networks != {"lab"} or mode:
                yield "probe: must only use the lab network"
            if spec.get("environment") or spec.get("secrets") or spec.get("env_file"):
                yield "probe: unexpected environment or secrets"
            for mount in spec.get("volumes", []):
                if mount["type"] == "volume" and not (
                    mount.get("source") == "certs" and mount.get("target") == "/ca"
                    and mount.get("read_only") and mount.get("volume", {}).get("subpath") == "public"
                ):
                    yield "probe: only the public CA volume is allowed"
            continue
        if service not in LAB:
            if "lab" in networks and service not in LAB_GATEWAYS:
                yield f"{service}: must not join the lab network"
            continue
        if spec.get("volumes_from") or spec.get("configs"):
            yield f"{service}: unexpected inherited mounts or configs"
        if spec.get("post_start") or spec.get("pre_stop"):
            yield f"{service}: unexpected lab lifecycle hook"
        allowed_env = VICTIM_ENV if service == "victim-linux" else set()
        if spec.get("env_file") or set(spec.get("environment") or {}) - allowed_env:
            yield f"{service}: unexpected lab environment"
        for secret in spec.get("secrets", []):
            if service != "victim-linux" or secret.get("source") != "lab_agent_token":
                yield f"{service}: unexpected lab secret"
        for mount in spec.get("volumes", []):
            if mount["type"] != "volume":
                source = Path(mount.get("source") or "")
                key = (service, source, mount.get("target"), mount.get("read_only", False))
                if (mount["type"] != "bind" or key not in lab_binds()
                        or mount.get("bind", {}).get("propagation")
                        or not source.exists() or source.resolve() != source):
                    yield f"{service}: unexpected lab mount"
                continue
            if mount.get("source") != "certs":
                if (mount.get("source"), mount.get("target")) != LAB_LOG_MOUNTS.get(service):
                    yield f"{service}: unexpected lab volume"
            elif not (
                service == "victim-linux" and mount.get("read_only")
                and mount.get("target") == "/etc/siem/tls"
                and mount.get("volume", {}).get("subpath") == "lab-agent"
            ):
                yield f"{service}: unexpected lab certificate access"
        if networks != {"lab"} and not (shares_victim and not networks):
            yield f"{service}: must only use the lab network"
        if spec.get("ports"):
            yield f"{service}: publishes a port"


def integration_network_violations(config):
    yield from lab_violations(config, integration=True)
    if "probe" not in config["services"]:
        yield "probe: missing, so not checked"
    for name, network in config.get("networks", {}).items():
        if name != "lab" and not network.get("internal"):
            yield f"networks {name}: not internal"
    for service, spec in config["services"].items():
        if spec.get("ports") and service not in LAB:
            yield f"{service}: publishes a port"


def main():
    profile = sys.argv[1] if len(sys.argv) > 1 else None
    if profile == "integration" and len(sys.argv) == 3:
        work = Path(sys.argv[2]).resolve()
    elif len(sys.argv) > 2 or (profile is not None and profile not in {*PROFILES, "lab-network"}):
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
    if profile == "integration":
        found += mount_violations(config, work)
        found += integration_network_violations(config)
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
