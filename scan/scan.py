#!/usr/bin/env python3
"""Security checks shared by every ECM repo. Runs in CI and on a developer machine (Linux x64, Python 3.10+, git).

    scan.py source <repo> [--skip DIR ...]                    secrets, dependencies, code, Dockerfiles, pins
    scan.py images <repo> --image "CONTEXT [TARGET]" ...      build each image and scan it; needs Docker

Exit code: 0 clean or only reported findings, 1 a finding that fails the build, 2 a check could not run.
What fails and what is only reported is decided in this file; the reasons are in RESULTS.md. A repo records its
exceptions in .github/scan/: betterleaks-ignore, osv-scanner.toml, trivyignore.yaml.

An image build that needs a secret gets it from the environment variable NPM_TOKEN, GO_PLATFORM_KEY, OUTBOX_KEY or
INBOX_KEY. The Dockerfile reads it with --mount=type=secret,id=npm_token, the same name in lower case.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

GITHUB = "https://github.com"
# name: (URL, SHA-256 of the download). To update: change both, run test_scan.py and a scan, wait 7 days after a release.
TOOLS = {
    "betterleaks": (f"{GITHUB}/betterleaks/betterleaks/releases/download/v2.0.3/betterleaks_2.0.3_linux_x64.tar.gz",
                    "08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac"),
    "osv-scanner": (f"{GITHUB}/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64",
                    "8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494"),
    "opengrep": (f"{GITHUB}/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86",
                 "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"),
    "trivy": (f"{GITHUB}/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz",
              "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"),
}
# Semgrep Rules License 1.0: free for internal business use, not for redistribution. So the rules are fetched, never
# copied into a repo. The commit id is the checksum.
RULES_REPO, RULES_COMMIT = f"{GITHUB}/semgrep/semgrep-rules", "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"
RULES = ["go", "javascript", "typescript", "php", "python", "bash", "yaml", "generic/html-templates", "generic/nginx",
         "generic/unicode"]  # trivy reads the Dockerfiles
OWN_RULES = Path(__file__).resolve().parent / "rules"

BUILD_SECRETS = ("NPM_TOKEN", "GO_PLATFORM_KEY", "OUTBOX_KEY", "INBOX_KEY")

CACHE = Path(os.environ.get("ECM_SCAN_CACHE", Path.home() / ".cache" / "ecm-scan"))


class CheckError(Exception):
    """The check could not run, which must never look like a clean result."""


# --- tools

def tool(name):
    url, sha256 = TOOLS[name]
    path = CACHE / f"{name}-{sha256[:12]}"
    if path.exists():
        return str(path)
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        download = Path(tmp, "download")
        with urllib.request.urlopen(url, timeout=120) as r, open(download, "wb") as f:
            shutil.copyfileobj(r, f)
        got = hashlib.sha256(download.read_bytes()).hexdigest()
        if got != sha256:
            raise CheckError(f"{name}: SHA-256 is {got}, expected {sha256}")
        if url.endswith(".tar.gz"):
            with tarfile.open(download) as tar:
                binary = Path(tmp, "binary")
                binary.write_bytes(tar.extractfile(name).read())
            download = binary
        download.chmod(0o755)
        download.rename(path)
    return str(path)


def rules():
    path = CACHE / f"rules-{RULES_COMMIT[:12]}"
    if not path.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            for args in (["init", "-q"], ["fetch", "-q", "--depth", "1", RULES_REPO, RULES_COMMIT],
                         ["checkout", "-q", "FETCH_HEAD"]):
                run(["git", "-C", tmp, *args], ok=(0,))
            shutil.copytree(tmp, path)
    return path


def run(command, ok, cwd=None, keys={}):
    """Runs a command without a shell. An exit code that is not in ok means the check did not run."""
    env = {**os.environ, "TRIVY_CACHE_DIR": str(CACHE / "trivy"), **keys}
    p = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, errors="replace")
    if p.returncode not in ok:
        raise CheckError(f"{Path(command[0]).name} ended with {p.returncode}: {(p.stderr or p.stdout)[-1500:]}")
    return p


def run_json(command, ok, cwd):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp, "out.json")
        p = run([a.replace("{out}", str(out)) for a in command], ok, cwd)
        return p.returncode, json.loads(out.read_text()) if out.exists() else None


def exceptions(repo, name, flag):
    path = repo / ".github" / "scan" / name
    return [f"{flag}={path}"] if path.exists() else []


# --- checks: each returns (failures, reports), two lists of text

def secrets(repo, skip):
    """Everything fails, in every commit: a secret that was pushed once has to be replaced, not hidden."""
    # Skipped folders are read too. Inline "allow" comments are off, so betterleaks-ignore is the only place to review.
    # HEAD, because the default is every branch, and then a secret on one branch turns all the others red.
    _, report = run_json([tool("betterleaks"), "git", ".", "--revision=HEAD", "--no-banner", "--silent",
                          "--redact", "--no-allow-signatures", "--output={out}",
                          *exceptions(repo, "betterleaks-ignore", "--ignore-file")], (0, 1), repo)
    if report["scan"]["state"] != "complete":
        raise CheckError(f"betterleaks: scan is {report['scan']['state']}")
    return [f"{f['location']['path']}:{f['location'].get('start_line', '?')} {f['rule_id']}, commit "
            f"{f['attributes'].get('git.sha', '?')[:10]}, fingerprint {f['match'].get('fingerprint')}"
            for f in report["findings"]], []


def dependencies(repo, skip):
    """High and critical (CVSS 7 and up) and known malicious packages fail. Lower and unscored ones are reported."""
    # Unscored are mostly Go entries; govulncheck in the CI of each Go repo knows whether the code reaches them.
    status, report = run_json([tool("osv-scanner"), "scan", "source", "--recursive", "--format=json",
                               "--output-file={out}", *exceptions(repo, "osv-scanner.toml", "--config"),
                               *[f"--experimental-exclude={d}" for d in skip], "."], (0, 1, 128), repo)
    if status == 128:
        return [], ["no lock file found"]
    return judge_dependencies(report, repo)


def judge_dependencies(report, repo):
    fail, info = [], []
    for source in report["results"]:
        path = os.path.relpath(source["source"]["path"], repo)
        for package in source["packages"]:
            for group in package.get("groups", []):
                score, p = group.get("max_severity") or "", package["package"]
                bad = any(i.startswith("MAL-") for i in group["ids"]) or (score and float(score) >= 7)
                (fail if bad else info).append(
                    f"{path}: {p['name']} {p['version']} {' '.join(group['ids'])}, CVSS {score or 'unknown'}")
    return fail, info


def code(repo, skip):
    """Rules that call themselves an error with medium or high confidence fail. Other errors and warnings are reported."""
    # Test folders are left out by the default ignore list of the tool.
    configs = [f"--config={path}" for path in (OWN_RULES, *[rules() / r for r in RULES])]
    _, report = run_json([tool("opengrep"), "scan", *configs, "--json", "--output={out}", "--quiet",
                          *[f"--exclude=/{d}" for d in skip], "."], (0, 1), repo)
    return judge_code(report)


def judge_code(report):
    fail, info = [], []
    for error in report["errors"]:
        if error.get("level") == "error":
            raise CheckError(f"opengrep: {str(error)[:500]}")
        info.append(f"not fully scanned: {str(error.get('message', error))[:200]}")
    for f in report["results"]:
        meta, severity = f["extra"]["metadata"], f["extra"]["severity"]
        confidence = meta.get("confidence", "unknown").lower()
        rule = re.sub(r"^.*\brules(-[0-9a-f]+)?\.", "", f["check_id"])
        if rule.endswith(".github-actions-mutable-action-tag"):
            continue  # pins() does this and knows our own actions
        # Warnings with low confidence are left out: 18 of 33 reports on our code, and none was a problem.
        if meta.get("category") == "security" and (severity == "ERROR" or confidence != "low"):
            bad = severity == "ERROR" and confidence in ("medium", "high")
            (fail if bad else info).append(
                f"{f['path']}:{f['start']['line']} {rule}, {severity.lower()}, confidence {confidence}")
    return fail, info


def dockerfiles(repo, skip):
    """High and critical fail, for example a container that runs as root. Lower ones are matters of taste, not shown."""
    # The checks inside the binary are used, so a result changes only with the pinned version.
    _, report = run_json([tool("trivy"), "config", "--quiet", "--skip-check-update", "--severity=HIGH,CRITICAL",
                          "--format=json", "--output={out}", *exceptions(repo, "trivyignore.yaml", "--ignorefile"),
                          *[f"--skip-dirs={d}" for d in skip], "."], (0,), repo)
    return [f"{r['Target']}:{m.get('CauseMetadata', {}).get('StartLine', 1)} {m['ID']} {m['Title']}, {m['Severity'].lower()}"
            for r in report.get("Results") or [] for m in r.get("Misconfigurations") or [] if m["Status"] == "FAIL"], []


OWN_IMAGES = ("ecm-dev/", "ecm/")  # built here, never pulled
OWN_REPO = re.compile(r"chienhalan5000-ecm/", re.I)
OWN_ACTION = re.compile(r"chienhalan5000-ecm/ci/[^@]+@v\d+\.\d+\.\d+$")  # the repo ci by full version, see README.md
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
VALUE = r"""\s*(?:-\s+)?["']?%s["']?\s*:\s*["']?([^\s"'#]+)"""


def pins(repo, skip):
    """Everything fails: a tag can be moved to other code, as happened to trivy-action in March 2026."""
    fail = []
    for name in filter(None, run(["git", "ls-files", "-z"], (0,), repo).stdout.split("\0")):
        path = repo / name
        if any(name.startswith(d.rstrip("/") + "/") for d in skip) or not path.is_file():
            continue
        if re.search(r"(^|/)([^/]*\.)?Dockerfile(\.[^/]*)?$", name):
            found = dockerfile_pins(path.read_text())
        elif name.endswith((".yml", ".yaml")):
            workflow = name.startswith(".github/workflows/") or re.search(r"(^|/)action\.ya?ml$", name)
            found = yaml_pins(path.read_text(), workflow)
        else:
            continue
        fail += [f"{name}:{line} {problem}" for line, problem in found]
    return fail, []


def dockerfile_pins(text):
    stages = {"scratch"}
    for n, line in enumerate(text.splitlines(), 1):
        image = stage = None
        if m := re.match(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I):
            image, stage = m[1], m[2]
        elif m := re.match(r"\s*(?:COPY|ADD|RUN)\s.*?(?:--|,)(?:mount=)?from=([^\s,]+)", line, re.I):
            image = None if m[1].isdigit() else m[1]
        elif m := re.match(r"#\s*syntax\s*=\s*(\S+)", line, re.I):
            image = m[1]
        if image and image.lower() not in stages and not DIGEST.search(image):
            yield n, f"image without digest: {image}"
        if stage:
            stages.add(stage.lower())


def yaml_pins(text, workflow):
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(VALUE % "(?:image|container)", line):
            if not DIGEST.search(m[1]) and not m[1].startswith((*OWN_IMAGES, "&", "*", "|", ">")):
                yield n, f"image without digest: {m[1]}"
        if not workflow:
            continue
        if m := re.match(VALUE % "uses", line):
            if m[1].startswith("docker://"):
                pinned = DIGEST.search(m[1])
            elif OWN_REPO.match(m[1]):
                pinned = OWN_ACTION.match(m[1])
            else:
                pinned = re.search(r"@[0-9a-f]{40}$", m[1]) or m[1].startswith(("./", "$/"))
            if not pinned:
                yield n, f"action without commit SHA (ours: only the repo ci, by a tag such as v1.0.0): {m[1]}"
        if re.search(r"\bpull_request_target\b", line.split("#")[0]):
            yield n, "pull_request_target gives code from a pull request the rights of main"


def build_secrets(env):
    """Takes the secrets out of env, so that only `docker build` gets them and not the scanners."""
    found = {name: value for name in BUILD_SECRETS if (value := env.pop(name, ""))}
    # `gh secret set` drops the last line break, and ssh refuses a key without it.
    return {name: value.rstrip("\n") + "\n" if name.endswith("_KEY") else value for name, value in found.items()}


def image(repo, spec, keys):
    """Critical with a fix available, and any secret, fail. High with a fix is reported."""
    # Most findings are in base images, where the only remedy is to wait for a new one. Our own packages are held to a
    # stricter rule by dependencies().
    context, _, target = spec.partition(" ")
    tag = "ecm-scan/" + re.sub(r"[^a-z0-9]+", "-", f"{repo.name}-{spec}".lower()).strip("-")
    run(["docker", "build", "--quiet", "--tag", tag, *(["--target", target] if target else []),
         *[f"--secret=id={name.lower()},env={name}" for name in keys], context], (0,), repo, keys)
    _, report = run_json([tool("trivy"), "image", "--quiet", "--scanners=vuln,secret", "--severity=HIGH,CRITICAL",
                          "--ignore-unfixed", "--format=json", "--output={out}",
                          *exceptions(repo, "trivyignore.yaml", "--ignorefile"), tag], (0,), repo)
    return judge_image(report)


def judge_image(report):
    fail, info = [], []
    for r in report.get("Results") or []:
        fail += [f"{r['Target']}:{s['StartLine']} secret {s['RuleID']}" for s in r.get("Secrets") or []]
        high = set()
        for v in r.get("Vulnerabilities") or []:
            if v["Severity"] == "CRITICAL":
                fail.append(f"{r['Target']}: {v['PkgName']} {v['InstalledVersion']} {v['VulnerabilityID']} critical, "
                            f"fixed in {v['FixedVersion']}")
            else:
                high.add(v["VulnerabilityID"])
        if high:
            info.append(f"{r['Target']}: {len(high)} high, a newer version fixes them: {' '.join(sorted(high))}")
    return fail, info


# --- output

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=["source", "images"])
    parser.add_argument("repo", type=Path)
    parser.add_argument("--skip", action="append", default=[], help="folder that only the secret scan reads")
    parser.add_argument("--image", action="append", default=[], help='"CONTEXT [TARGET]" of an image to build and scan')
    args = parser.parse_args()
    repo, keys = args.repo.resolve(), build_secrets(os.environ)
    if args.what == "source":
        checks = [(f.__name__, lambda f=f: f(repo, args.skip)) for f in (secrets, dependencies, code, dockerfiles, pins)]
    else:
        checks = [(f"image {spec}", lambda spec=spec: image(repo, spec, keys)) for spec in args.image]
    worst, lines = 0, []
    for name, check in checks:
        try:
            fail, info = check()
        except (CheckError, OSError, LookupError, TypeError, ValueError) as e:
            worst, state, fail, info = 2, "ERROR", [f"could not run: {type(e).__name__}: {e}"], []
        else:
            worst, state = max(worst, int(bool(fail))), "FAIL" if fail else "ok"
        lines.append(f"{state:5} {name}: {len(fail)} failing, {len(info)} reported")
        # Names in findings come from the repo. The first word keeps the runner from reading one as a ::command::.
        lines += [f"        {kind} {' '.join(t.split())}" for kind, texts in (("FAIL  ", fail), ("report", info)) for t in texts]
    print("\n".join(lines))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write("```text\n" + "\n".join(lines).replace("```", "'''") + "\n```\n")
    return worst


if __name__ == "__main__":
    sys.exit(main())
