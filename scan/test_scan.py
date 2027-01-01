"""Tests of what fails and what does not. Run: python3 -m unittest discover -s scan"""
import json
import re
import subprocess
import unittest
from pathlib import Path

import scan

SHA, DIGEST = "a" * 40, "@sha256:" + "b" * 64


class Pins(unittest.TestCase):
    def test_dockerfile(self):
        text = f"""# syntax=docker/dockerfile:1
FROM --platform=linux/amd64 golang:1.27{DIGEST} AS build
FROM build AS test
COPY --from=build /a /a
COPY --from=0 /a /a
COPY --from=busybox:1 /a /a
RUN --mount=type=bind,from=alpine:3,target=/x true
FROM scratch
FROM node:26
FROM ${{BASE}}
"""
        self.assertEqual([n for n, _ in scan.dockerfile_pins(text)], [1, 6, 7, 9, 10])

    def test_workflow(self):
        text = f"""on: pull_request_target
jobs:
  a:
    container: node:26
    services: {{}}
    steps:
      - uses: actions/checkout@{SHA} # v7
      - uses: actions/checkout@v7
      - uses: ./local
      - uses: $/scan
      - uses: "docker://alpine:3"
      - uses: docker://alpine:3{DIGEST}
"""
        self.assertEqual([n for n, _ in scan.yaml_pins(text, True)], [1, 4, 8, 11])

    def test_our_own_repos(self):
        """Only the repo ci, only by full version."""
        workflow = ".github/workflows/security-scan.yml"
        for call, allowed in {
            f"chienhalan5000-ecm/ci/{workflow}@v1.0.0": True,
            "chienhalan5000-ecm/ci/migrations@v1.0.0": True,
            f"chienhalan5000-ecm/ci/{workflow}@main": False,
            f"chienhalan5000-ecm/ci/{workflow}@v1": False,
            f"chienhalan5000-ecm/ci/{workflow}@v1.0.0-try": False,
            f"chienhalan5000-ecm/ci/{workflow}@{SHA}": False,
            f"chienhalan5000-ecm/ci-evil/{workflow}@v1.0.0": False,
            f"chienhalan5000-ecm/infra/{workflow}@v2.0.0": False,
            f"chienhalan5000-ecm/infra/{workflow}@{SHA}": False,
            f"Chienhalan5000-ECM/Infra/{workflow}@{SHA}": False,  # GitHub ignores upper and lower case
        }.items():
            with self.subTest(call):
                self.assertEqual(not list(scan.yaml_pins(f"    uses: {call}", True)), allowed)

    def test_compose(self):
        text = f"""services:
  a: # image: in a comment
    image: postgres:18
  b:
    image: "postgres:18{DIGEST}"
  c:
    image: ecm-dev/pricing
"""
        self.assertEqual([n for n, _ in scan.yaml_pins(text, False)], [3])


class Judges(unittest.TestCase):
    def test_dependencies(self):
        def group(*ids, score=""):
            return {"ids": list(ids), "max_severity": score}
        report = {"results": [{"source": {"path": "/r/package-lock.json"}, "packages": [{
            "package": {"name": "p", "version": "1"},
            "groups": [group("GHSA-1", score="7.0"), group("GHSA-2", score="6.9"), group("GO-1"), group("MAL-1")]}]}]}
        fail, info = scan.judge_dependencies(report, "/r")
        self.assertEqual([len(fail), len(info)], [2, 2])
        self.assertIn("package-lock.json: p 1 GHSA-1, CVSS 7.0", fail)

    def test_code(self):
        def finding(severity, confidence, category="security"):
            return {"path": "a.go", "start": {"line": 1}, "check_id": "x", "extra": {
                "severity": severity, "metadata": {"confidence": confidence, "category": category}}}
        fail, info = scan.judge_code({"errors": [], "results": [
            finding("ERROR", "HIGH"), finding("ERROR", "LOW"), finding("WARNING", "HIGH"), finding("WARNING", "LOW"),
            finding("ERROR", "HIGH", "best-practice")]})
        self.assertEqual([len(fail), len(info)], [1, 2])
        with self.assertRaises(scan.CheckError):
            scan.judge_code({"errors": [{"level": "error"}], "results": []})

    def test_image(self):
        def vulnerability(severity):
            return {"PkgName": "p", "InstalledVersion": "1", "FixedVersion": "2", "VulnerabilityID": "C", "Severity": severity}
        fail, info = scan.judge_image({"Results": [{"Target": "t", "Vulnerabilities": [
            vulnerability("CRITICAL"), vulnerability("HIGH")], "Secrets": [{"StartLine": 1, "RuleID": "s"}]}]})
        self.assertEqual([len(fail), len(info)], [2, 1])


class BuildSecrets(unittest.TestCase):
    def test_taken_out_of_the_environment(self):
        env = {"PATH": "/bin", "NPM_TOKEN": "t"}
        self.assertEqual(scan.build_secrets(env), {"NPM_TOKEN": "t"})
        self.assertEqual(env, {"PATH": "/bin"})
        self.assertEqual(scan.build_secrets({"NPM_TOKEN": ""}), {})  # an empty one would hide that it is missing


class OwnRules(unittest.TestCase):
    def test_examples(self):
        """Downloads opengrep on the first run."""
        folder = Path(__file__).parent
        out = subprocess.run([scan.tool("opengrep"), "scan", "--json", "--quiet", "--x-ignore-semgrepignore-files",
                              f"--config={folder / 'rules'}", str(folder / "test")], capture_output=True, text=True).stdout
        found = {(Path(f["path"]).name, f["start"]["line"], f["check_id"].split(".")[-1]) for f in json.loads(out)["results"]}
        expected = {(sample.name, n + 1, m[1]) for sample in (folder / "test").iterdir()
                    for n, line in enumerate(sample.read_text().splitlines(), 1) if (m := re.match(r"\W*ruleid: (\S+)", line))}
        self.assertEqual(found, expected)


if __name__ == "__main__":
    unittest.main()
