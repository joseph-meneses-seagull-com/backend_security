"""Append release scan evidence to DefectDojo without reimport or remote fetching."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request
import uuid

from pipeline import LANES, load_report, provenance, required, validate_url

PRODUCT_TYPE = 23
PRODUCT = "Product X Release 1.0"
VERSION = "1.0"


class ApiError(RuntimeError):
    def __init__(self, code: int, method: str, path: str) -> None:
        super().__init__(f"DefectDojo {method} {path}: HTTP {code}")
        self.code = code


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: urllib.request.Request, fp: object, code: int, msg: str,
        headers: object, newurl: str,
    ) -> None:
        return None


def identifier(value: object) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError("DefectDojo response is missing a positive integer ID")
    return value


def multipart(fields: dict[str, object], report: Path) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
        for key, value in fields.items()
    ]
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="results.sarif"\r\n'
        "Content-Type: application/sarif+json\r\n\r\n".encode()
        + report.read_bytes() + b"\r\n"
    )
    return b"".join(parts) + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"


class Client:
    def __init__(self, base: str, token: str) -> None:
        self.base = validate_url(base)
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect())

    def request(
        self, method: str, path: str, fields: dict[str, object] | None = None,
        report: Path | None = None,
    ) -> dict[str, object]:
        data, content_type = None, "application/json"
        if report is not None:
            data, content_type = multipart(fields or {}, report)
        elif fields is not None:
            data = json.dumps(fields).encode()
        request = urllib.request.Request(
            f"{self.base}/api/v2/{path}", data=data, method=method,
            headers={
                "Authorization": f"Token {self.token}", "Content-Type": content_type,
                "User-Agent": "github-release-security-scan",
            },
        )
        try:
            with self.opener.open(request, timeout=300) as response:
                document = json.load(response)
        except urllib.error.HTTPError as error:
            error.close()
            raise ApiError(error.code, method, path.split("?")[0]) from None
        if not isinstance(document, dict):
            raise ValueError(f"DefectDojo {path}: expected a JSON object")
        return document

    def find(self, path: str, expected: dict[str, object]) -> dict[str, object] | None:
        matches = []
        for offset in range(0, 2000, 100):
            query = urllib.parse.urlencode({**expected, "limit": 100, "offset": offset})
            page = self.request("GET", f"{path}?{query}")
            rows = page.get("results")
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise ValueError(f"DefectDojo {path}: invalid pagination results")
            matches.extend(row for row in rows if all(row.get(k) == v for k, v in expected.items()))
            if not page.get("next"):
                if len(matches) > 1:
                    raise ValueError(f"DefectDojo {path}: ambiguous exact matches")
                return matches[0] if matches else None
            if not rows:
                raise ValueError(f"DefectDojo {path}: pagination did not advance")
        raise ValueError(f"DefectDojo {path}: exceeded the bounded 2000-row lookup")

    def ensure(self, path: str, expected: dict[str, object], metadata: dict[str, object]) -> int:
        existing = self.find(path, expected)
        if existing is not None:
            return identifier(existing.get("id"))
        try:
            created = self.request("POST", path, {**metadata, **expected})
        except ApiError as error:
            if error.code not in (400, 409):
                raise
            existing = self.find(path, expected)
            if existing is None:
                raise
            return identifier(existing.get("id"))
        if any(created.get(key) != value for key, value in expected.items()):
            raise ValueError(f"DefectDojo {path}: created object is outside the requested scope")
        return identifier(created.get("id"))


def engagement_metadata(context: dict[str, str]) -> dict[str, object]:
    repository_url = f"https://github.com/{context['repository']}"
    today = datetime.now(timezone.utc).date().isoformat()
    return {
        "description": "\n".join([
            "Automated security evidence from a push to this repository.",
            "Business product: Product X", f"Release name: {PRODUCT}",
            f"Source repository: {context['repository']}",
            f"Repository URL: {repository_url}", f"Commit SHA: {context['sha']}",
            f"Source ref: {context['ref']}", f"Deployed version: {VERSION}",
            f"GitHub Actions run: {repository_url}/actions/runs/{context['run_id']}",
            "Each completed lane is imported once. No reimport or automatic closure.",
        ]),
        "engagement_type": "CI/CD", "status": "In Progress",
        "target_start": today, "target_end": today,
        "source_code_management_uri": repository_url, "version": VERSION,
        "build_id": context["run_id"], "branch_tag": context["ref"],
        "deduplication_on_engagement": True,
    }


def import_report(client: Client, engagement: int, lane: str, report: Path) -> int:
    expected = {"engagement": engagement, "title": LANES[lane]}
    existing = client.find("tests/", expected)
    if existing is not None:
        test = identifier(existing.get("id"))
        print(f"{lane}: retaining already-imported Test {test} unchanged")
        return test
    context = provenance()
    result = client.request("POST", "import-scan/", {
        "engagement": engagement, "test_title": LANES[lane], "scan_type": "SARIF",
        "scan_date": datetime.now(timezone.utc).date().isoformat(),
        "minimum_severity": "Info", "active": "true", "verified": "false",
        "close_old_findings": "false", "version": VERSION,
        "build_id": context["run_id"], "branch_tag": context["ref"],
        "commit_hash": context["sha"],
    }, report)
    test = result.get("test_id") or result.get("test")
    return identifier(test.get("id") if isinstance(test, dict) else test)


def publish() -> None:
    context = provenance()
    client = Client(required("DEFECTDOJO_URL"), required("DEFECTDOJO_TOKEN"))
    if identifier(client.request("GET", f"product_types/{PRODUCT_TYPE}/").get("id")) != PRODUCT_TYPE:
        raise ValueError("Unexpected DefectDojo Product Type")
    product = client.ensure("products/", {"name": PRODUCT, "prod_type": PRODUCT_TYPE}, {
        "description": "Product X, release 1.0. Automated Snyk security scan evidence.",
    })
    name = f"{context['repository']}:{VERSION} (run {context['run_id']})"
    engagement = client.ensure(
        "engagements/", {"name": name, "product": product}, engagement_metadata(context),
    )
    lines = ["## Product X Release 1.0", "", "| Lane | Outcome |", "|---|---|"]
    errors = []
    for lane in LANES:
        try:
            status, report = load_report(lane)
            if status["status"] == "not_applicable":
                outcome = "NOT APPLICABLE: no supported IaC projects; no Test imported"
            else:
                test = import_report(client, engagement, lane, report)
                outcome = (
                    f"Test {test}; native report attempt {status['attempt']}: "
                    f"{status['results']} SARIF results; Snyk exit {status['exit_code']}"
                )
            print(f"{lane}: {outcome}")
            lines.append(f"| {lane} | {outcome} |")
        except (OSError, ValueError, RuntimeError) as error:
            print(f"ERROR {lane}: {error}")
            errors.append(lane)
            lines.append(f"| {lane} | FAILED: see job log; no successful scan claimed |")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
    if errors:
        raise RuntimeError("Incomplete publication; failed lanes: " + ", ".join(errors))


if __name__ == "__main__":
    publish()
