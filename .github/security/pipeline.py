"""Run independent Snyk lanes and retain native SARIF with execution provenance."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

LANES = {
    "code": "Source Code: Snyk Code",
    "dependencies": "Dependencies: Snyk Open Source",
    "iac": "Infrastructure: Snyk IaC",
    "container": "TPL Build: Container Image",
}
REPORTS = Path("security-reports")


def required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value or "\r" in value or "\n" in value:
        raise ValueError(f"{name} must be configured as a nonempty single-line value")
    return value


def validate_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path.rstrip("/").endswith("/api/v2")
    ):
        raise ValueError("DEFECTDOJO_URL must be an HTTPS base URL without /api/v2")
    return value.rstrip("/")


def configure() -> None:
    for name in ("SNYK_TOKEN", "SNYK_ORG", "DEFECTDOJO_TOKEN"):
        required(name)
    validate_url(required("DEFECTDOJO_URL"))
    print("Required configuration is present; credentials were not printed.")


def provenance() -> dict[str, str]:
    return {
        "repository": required("GITHUB_REPOSITORY"),
        "sha": required("GITHUB_SHA"),
        "run_id": required("GITHUB_RUN_ID"),
        "ref": required("GITHUB_REF_NAME"),
    }


def sarif_results(path: Path) -> int:
    with path.open(encoding="utf-8") as stream:
        report = json.load(stream)
    if not isinstance(report, dict) or report.get("version") != "2.1.0":
        raise ValueError("Expected native SARIF 2.1.0")
    runs = report.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF must contain at least one tool run")
    count = 0
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("Invalid SARIF tool run")
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if not isinstance(driver, dict) or not driver.get("name"):
            raise ValueError("SARIF tool provenance is missing")
        results = run.get("results", [])
        if not isinstance(results, list) or any(not isinstance(r, dict) for r in results):
            raise ValueError("Invalid SARIF results")
        count += len(results)
    return count


def command(lane: str, report: Path) -> list[str]:
    commands = {
        "code": ["snyk", "code", "test", "."],
        "dependencies": [
            "snyk", "test", "--file=requirements.txt", "--package-manager=pip",
            "--command=.venv-sca/bin/python",
        ],
        "iac": ["snyk", "iac", "test", "."],
        "container": [
            "snyk", "container", "test", f"backend-security:{required('GITHUB_SHA')}",
            "--file=Dockerfile.backend_security",
        ],
    }
    return commands[lane] + [
        f"--org={required('SNYK_ORG')}", f"--sarif-file-output={report.resolve()}",
    ]


def scan(lane: str) -> None:
    directory = REPORTS / lane
    directory.mkdir(parents=True, exist_ok=True)
    report = directory / "results.sarif"
    report.unlink(missing_ok=True)
    status: dict[str, object] = {
        **provenance(), "lane": lane, "status": "failed",
        "attempt": required("GITHUB_RUN_ATTEMPT"),
    }
    try:
        if lane == "container":
            subprocess.run([
                "docker", "build", "--file", "Dockerfile.backend_security",
                "--tag", f"backend-security:{required('GITHUB_SHA')}", ".",
            ], check=True)
        result = subprocess.run(command(lane, report), check=False)
        status["exit_code"] = result.returncode
        if lane == "iac" and result.returncode == 3:
            status["status"] = "not_applicable"
            print("IaC NOT APPLICABLE: Snyk detected no supported infrastructure projects.")
        elif result.returncode in (0, 1):
            status["results"] = sarif_results(report)
            status["status"] = "completed"
            print(f"{lane}: completed; native SARIF results={status['results']}")
        else:
            raise RuntimeError(f"Snyk {lane} failed with exit code {result.returncode}")
    finally:
        (directory / "status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")


def load_report(lane: str) -> tuple[dict[str, object], Path]:
    prefix = f"snyk-{lane}-{required('GITHUB_RUN_ID')}-"
    artifacts = list(REPORTS.glob(prefix + "*"))
    artifact = max(artifacts, key=lambda p: int(p.name[len(prefix):])) if artifacts else None
    directory = artifact / lane if artifact is not None else REPORTS / lane
    status = json.loads((directory / "status.json").read_text(encoding="utf-8"))
    if not isinstance(status, dict):
        raise ValueError(f"{lane}: invalid scan status")
    expected = {**provenance(), "lane": lane}
    if any(status.get(key) != value for key, value in expected.items()):
        raise ValueError(f"{lane}: report provenance does not match this workflow run")
    attempt = int(str(status.get("attempt", "0")))
    if not 1 <= attempt <= int(required("GITHUB_RUN_ATTEMPT")):
        raise ValueError(f"{lane}: invalid report attempt")
    if artifact is not None and attempt != int(artifact.name[len(prefix):]):
        raise ValueError(f"{lane}: artifact and report attempts do not match")
    report = directory / "results.sarif"
    if status.get("status") == "not_applicable" and lane == "iac" and status.get("exit_code") == 3:
        return status, report
    if status.get("status") != "completed" or status.get("exit_code") not in (0, 1):
        raise ValueError(f"{lane}: scan did not complete successfully")
    if sarif_results(report) != status.get("results"):
        raise ValueError(f"{lane}: SARIF results do not match recorded status")
    return status, report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("configure", "scan"))
    parser.add_argument("lane", nargs="?", choices=tuple(LANES))
    args = parser.parse_args()
    if args.operation == "configure":
        configure()
    elif args.lane:
        scan(args.lane)
    else:
        parser.error("scan requires a lane")


if __name__ == "__main__":
    main()
