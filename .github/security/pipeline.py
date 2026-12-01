"""Run the release Code/Image lanes and retain their native scan evidence."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

LANES = {
    "code": "Source Code: Snyk Code",
    "image": "TPL Build: Container Image",
}
REPORT_FILES = {"code": "test-code.sarif", "image": "trivy_results.sarif"}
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


def image_results(path: Path) -> int:
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ValueError("Expected a native Trivy JSON report with SchemaVersion 2")
    metadata = report.get("Metadata")
    operating_system = metadata.get("OS") if isinstance(metadata, dict) else None
    family = operating_system.get("Family") if isinstance(operating_system, dict) else None
    if not isinstance(family, str) or family.lower() in ("", "none", "unknown"):
        raise ValueError("Trivy did not identify the Python image's operating system")
    results = report.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy report is missing its Results list")
    count = 0
    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Invalid Trivy result")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list) or any(
            not isinstance(item, dict) for item in vulnerabilities
        ):
            raise ValueError("Invalid Trivy vulnerability list")
        count += len(vulnerabilities)
    return count


def scan_code(report: Path) -> int:
    result = subprocess.run([
        "snyk", "code", "test", ".", f"--org={required('SNYK_ORG')}",
        "--sarif", f"--sarif-file-output={report.resolve()}",
    ], check=False)
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Snyk Code failed with exit code {result.returncode}")
    return result.returncode


def scan_image(report: Path) -> int:
    image = f"backend-security:{required('GITHUB_SHA')}"
    raw = report.with_name("trivy_raw.json")
    raw.unlink(missing_ok=True)
    subprocess.run([
        "docker", "build", "--file", "Dockerfile.backend_security",
        "--tag", image, ".",
    ], check=True)
    subprocess.run([
        "trivy", "image", "--image-src", "docker", "--scanners", "vuln",
        "--pkg-types", "os,library", "--exit-code", "0", "--timeout", "30m",
        "--format", "json", "--output", str(raw), image,
    ], check=True)
    image_results(raw)
    subprocess.run([
        "trivy", "convert", "--format", "sarif",
        "--output", str(report), str(raw),
    ], check=True)
    return 0


def scan(lane: str) -> None:
    directory = REPORTS / lane
    directory.mkdir(parents=True, exist_ok=True)
    report = directory / REPORT_FILES[lane]
    report.unlink(missing_ok=True)
    status: dict[str, object] = {
        **provenance(), "lane": lane, "status": "failed",
        "attempt": required("GITHUB_RUN_ATTEMPT"),
    }
    try:
        status["scanner"] = "Snyk Code" if lane == "code" else "Trivy"
        status["exit_code"] = scan_code(report) if lane == "code" else scan_image(report)
        status["results"] = sarif_results(report)
        if lane == "image" and status["results"] != image_results(directory / "trivy_raw.json"):
            raise ValueError("Trivy SARIF lost findings from the native JSON report")
        status["status"] = "completed"
        print(f"{lane}: completed; native SARIF results={status['results']}")
    finally:
        (directory / "status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")


def load_report(lane: str) -> tuple[dict[str, object], Path]:
    prefix = f"release-{lane}-{required('GITHUB_RUN_ID')}-"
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
    report = directory / REPORT_FILES[lane]
    allowed_exits = (0, 1) if lane == "code" else (0,)
    if status.get("status") != "completed" or status.get("exit_code") not in allowed_exits:
        raise ValueError(f"{lane}: scan did not complete successfully")
    if sarif_results(report) != status.get("results"):
        raise ValueError(f"{lane}: SARIF results do not match recorded status")
    if lane == "image" and image_results(directory / "trivy_raw.json") != status["results"]:
        raise ValueError("Trivy SARIF lost findings from the native JSON report")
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
