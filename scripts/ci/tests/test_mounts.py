import importlib.util
import tempfile
import unittest
from pathlib import Path


spec = importlib.util.spec_from_file_location("check_compose", Path(__file__).parents[1] / "check_compose.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class IntegrationNetworkTests(unittest.TestCase):
    def setUp(self):
        self.services = {
            "victim-linux": {"networks": {"lab": None}},
            "attacker": {"networks": {"lab": None}},
            "probe": {"networks": {"lab": None}, "volumes": [
                {"type": "volume", "source": "certs", "target": "/ca",
                 "read_only": True, "volume": {"subpath": "public"}}]},
            "siem-api-migrate": {"networks": {"siem": None}},
            "vector": {"networks": {"lab": None, "siem": None}},
        }
        for service in ("lab-firewall", "suricata", "victim-web"):
            self.services[service] = {"network_mode": "service:victim-linux"}
        self.config = {"services": self.services,
                       "networks": {"lab": {"internal": True}, "siem": {"internal": True}}}

    def errors(self):
        return list(checker.integration_network_violations(self.config))

    def test_isolated_overlay(self):
        self.assertEqual(self.errors(), [])

    def test_namespace_sharing(self):
        del self.services["probe"]
        for service in ("siem-api-migrate", "attacker", "victim-linux"):
            with self.subTest(service=service):
                original = self.services[service]
                self.services[service] = {"network_mode": "service:victim-linux"}
                self.assertIn(f"{service}: unexpected shared network namespace",
                              list(checker.lab_violations(self.config)))
                self.services[service] = original

    def test_probe_is_unprivileged(self):
        probe = self.services.pop("probe")
        self.assertIn("probe: missing, so not checked", self.errors())
        for change in ({"networks": {"lab": None, "siem": None}},
                       {"environment": {"TOKEN": "synthetic"}}, {"secrets": ["test"]},
                       {"env_file": ["test.env"]}, {"ports": [{"published": "12345"}]},
                       {"pid": "service:runner"}, {"ipc": "service:runner"},
                       {"post_start": [{"user": "root"}]}, {"pre_stop": [{"user": "root"}]}):
            with self.subTest(change=change):
                self.services["probe"] = {**probe, **change}
                self.assertTrue(self.errors())

    def test_overlay_blocks_egress_and_host_ports(self):
        self.services["siem-api-migrate"] = {"network_mode": "bridge"}
        self.config["networks"]["siem"].pop("internal")
        self.services["vector"]["ports"] = [{"published": "18686"}]
        self.assertCountEqual(self.errors(), ["networks siem: not internal", "vector: publishes a port",
                                              "siem-api-migrate: unexpected integration network mode"])

    def test_probe_cannot_mount_private_certificates(self):
        mount = self.services["probe"]["volumes"][0]
        for options in ({}, {"subpath": "admin"}):
            with self.subTest(options=options):
                mount["volume"] = options
                self.assertEqual(self.errors(), ["probe: only the public CA volume is allowed"])

    def test_lab_token_source(self):
        self.config["secrets"] = {"lab_agent_token": {"environment": "PG_ADMIN_PASSWORD"}}
        self.assertEqual(self.errors(), ["lab_agent_token: unexpected secret source"])

    def test_lab_resource_boundaries(self):
        self.services["siem-api"] = {"networks": {"siem": None}}
        _, source, target, _ = sorted(checker.lab_binds())[0]
        nginx = {"type": "bind", "source": str(source), "target": target, "read_only": True}
        for service, key, value, reason in (
            ("siem-api", "pid", "service:attacker", "PID or IPC namespace"),
            ("siem-api", "ipc", "service:attacker", "PID or IPC namespace"),
            ("attacker", "volumes_from", ["postgres"], "inherited mounts or configs"),
            ("attacker", "configs", [{"source": "private"}], "inherited mounts or configs"),
            ("attacker", "volumes", [{**nginx, "source": "/deploy/secrets"}], "lab mount"),
            ("attacker", "volumes", [nginx], "lab mount"),
            ("victim-web", "volumes", [{**nginx, "read_only": False}], "lab mount"),
            ("attacker", "post_start", [{"environment": {"TOKEN": "fake"}}], "lab lifecycle hook"),
            ("attacker", "pre_stop", [{"environment": {"TOKEN": "fake"}}], "lab lifecycle hook"),
            ("attacker", "volumes", [{"type": "volume", "source": "pg-data"}], "lab volume"),
            ("suricata", "volumes", [{"type": "volume", "source": "firewall-logs"}], "lab volume"),
            ("attacker", "secrets", [{"source": "siem_users"}], "lab secret"),
            ("victim-linux", "secrets", [{"source": "siem_users"}], "lab secret"),
            ("attacker", "pid", "service:siem-api", "PID or IPC namespace"),
            ("victim-web", "ipc", "service:siem-api", "PID or IPC namespace"),
            ("attacker", "environment", {"SIEM_PASSWORD": "fake"}, "lab environment"),
            ("victim-linux", "environment", {"SIEM_PASSWORD": "fake"}, "lab environment"),
        ):
            with self.subTest(service=service, key=key):
                self.services[service][key] = value
                expected = [f"{service}: unexpected {reason}"]
                self.assertEqual(self.errors(), expected)
                base = {**self.config, "services": {k: v for k, v in self.services.items() if k != "probe"}}
                self.assertEqual(list(checker.lab_violations(base)), expected)
                del self.services[service][key]

    def test_lab_certificates_are_scoped_to_the_agent(self):
        mount = {"type": "volume", "source": "certs", "target": "/etc/siem/tls",
                 "read_only": True, "volume": {"subpath": "lab-agent"}}
        self.services["victim-linux"]["volumes"] = [mount]
        self.assertEqual(self.errors(), [])
        self.services["attacker"]["volumes"] = [{**mount, "volume": {"subpath": "admin"}}]
        self.assertEqual(self.errors(), ["attacker: unexpected lab certificate access"])
        del self.services["attacker"]["volumes"]
        mount["read_only"] = False
        self.assertEqual(self.errors(), ["victim-linux: unexpected lab certificate access"])


class MountTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name).resolve()
        (self.work / "data").mkdir()
        for path in ("users.yml", "data/reference.json", "data/addresses.txt"):
            (self.work / path).touch()
        self.services = {}
        self.config = {
            "services": self.services,
            "secrets": {"siem_users": {"file": str(self.work / "users.yml")}},
        }
        for service, source, target, readonly in checker.integration_mounts(self.work):
            mounts = self.services.setdefault(service, {"volumes": []})["volumes"]
            mounts.append(dict(type="bind", source=str(source), target=target, read_only=readonly))

    def errors(self):
        return list(checker.mount_violations(self.config, self.work))

    def test_allowed_writes(self):
        self.assertEqual(self.errors(), [])
        writes = {(name, mount["target"]) for name, service in self.services.items()
                  for mount in service["volumes"] if not mount["read_only"]}
        self.assertEqual(writes, {("runner", "/data/reference.json"), ("siemctl", "/users.yml")})

    def test_allowed_sources_are_confined(self):
        repo = Path(__file__).resolve().parents[3]
        mounts = checker.integration_mounts(self.work)
        restricted = {"probe", "attacker", "victim-linux", "victim-web", "suricata", "lab-firewall"}
        self.assertEqual({m for m in mounts if m[0] in restricted or m[1].is_relative_to(self.work)}, {
            ("probe", repo / "tests/integration", "/tests", True),
            ("probe", self.work / "data/addresses.txt", "/addresses.txt", True),
            ("victim-web", repo / "lab/nginx/nginx.conf", "/etc/nginx/nginx.conf", True),
            ("victim-web", repo / "lab/nginx/html", "/usr/share/nginx/html", True),
            ("siemctl", self.work / "users.yml", "/users.yml", False),
            ("runner", self.work / "data", "/data", True),
            ("runner", self.work / "data/reference.json", "/data/reference.json", False),
            ("insider", self.work / "data", "/data", True),
        })
        for service, source, target, _ in mounts:
            with self.subTest(service=service, target=target):
                path = source.resolve(strict=True)
                if not path.is_relative_to(self.work):
                    self.assertTrue(path.is_relative_to(repo))
                    self.assertIn(path.relative_to(repo).parts[0], {
                        "collectors", "config", "dashboards", "lab", "playbooks", "rules", "tests",
                    })

    def test_privileged_compose_features(self):
        for change in ({"use_api_socket": True}, {"provider": {"type": "example"}},
                       {"post_start": [{"privileged": True}]}, {"pre_stop": [{"privileged": True}]}):
            with self.subTest(change=change):
                config = {"name": "aegis", "services": {"sample": change}}
                self.assertEqual(len(list(checker.violations(config))), 1)

    def test_extra_mounts(self):
        mounts = self.services["probe"]["volumes"]
        for path in ("/", "/var/run/docker.sock", self.work, self.work / "private/env", self.work / "data/../users.yml"):
            with self.subTest(path=path):
                mounts.append(dict(type="bind", source=str(path), target="/extra", read_only=True))
                self.assertTrue(self.errors())
                mounts.pop()

    def test_changed_mount(self):
        mount = self.services["probe"]["volumes"][0]
        for change in (dict(read_only=False), dict(target="/other"), dict(source=str(self.work / "users.yml")),
                       dict(bind={"propagation": "shared"})):
            with self.subTest(change=change):
                self.services["probe"]["volumes"][0] = {**mount, **change}
                self.assertTrue(self.errors())

    def test_redirected_file(self):
        path = self.work / "data/addresses.txt"
        path.unlink()
        self.assertTrue(self.errors())
        path.symlink_to(self.work / "users.yml")
        self.assertTrue(self.errors())

    def test_indirect_mounts(self):
        for key, value in (("volumes", {"data": {"driver_opts": {"o": "bind", "device": "/"}}}),
                           ("configs", {"config": {"file": "/etc/hosts"}}),
                           ("secrets", {"siem_users": {"file": "/etc/hosts"}})):
            with self.subTest(key=key):
                self.assertTrue(list(checker.mount_violations({**self.config, key: value}, self.work)))
        self.services["probe"]["volumes_from"] = ["runner"]
        self.assertTrue(self.errors())


if __name__ == "__main__":
    unittest.main()
