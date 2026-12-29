import importlib.util
import tempfile
import unittest
from pathlib import Path


spec = importlib.util.spec_from_file_location("check_compose", Path(__file__).parents[1] / "check_compose.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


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
