"""Run the complete locked audit. Accept only the dated AEGIS-003 finding."""
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

CVE = "CVE-2026-137940"
START, END = "2026-12-29", "2027-01-05"
ROW = "\t".join((CVE, "pip-audit", "pillow==13.0.0", START, END))


def locked_packages(root):
    return {line.split()[0] for name in ("requirements.txt", "requirements-dev.txt")
            for line in (root / name).read_text().splitlines() if line and line[0].isalnum()}


def evaluate(status, output, register, today, expected):
    rows = register.splitlines()
    active = ROW in rows
    if active and not START <= today < END:
        raise ValueError(f"{CVE} exception outside validity period")
    deps = json.loads(output)["dependencies"]
    if not isinstance(deps, list) or not deps or any("skip_reason" in d for d in deps):
        raise ValueError("incomplete audit")
    audited = {d["name"] + "==" + d["version"] for d in deps}
    if audited != expected or len(deps) != len(expected):
        raise ValueError("audit does not match the locks")
    findings = []
    for dep in deps:
        if not isinstance(dep["vulns"], list):
            raise ValueError("invalid vulnerabilities")
        for vuln in dep["vulns"]:
            finding = (dep["name"], dep["version"], vuln["id"], vuln["fix_versions"])
            findings.append(finding)
            print("pip-audit:", repr(finding))
    if status == 0 and not findings:
        return
    if status == 1 and active and findings == [("pillow", "13.0.0", CVE, [])]:
        print(f"WARNING: temporary exception for {CVE} expires {END} UTC")
        return
    raise ValueError(f"unapproved finding or audit failure (exit {status})")


if __name__ == "__main__":
    result = subprocess.run([
        "pip-audit", "--strict", "--progress-spinner", "off", "--require-hashes",
        "--disable-pip", "--format", "json", "-r", "/ai/requirements.txt",
        "-r", "/ai/requirements-dev.txt",
    ], stdout=subprocess.PIPE, check=False)
    try:
        evaluate(result.returncode, result.stdout, Path("/exceptions.tsv").read_text(),
                 datetime.now(timezone.utc).date().isoformat(), locked_packages(Path("/ai")))
    except (ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"pip-audit refused: {error}") from error
