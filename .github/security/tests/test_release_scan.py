"""Offline behavioral regressions: no real scanner or DefectDojo calls."""

import contextlib
from email import policy
from email.parser import BytesParser
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import defectdojo
import pipeline


ENVIRONMENT = {
    "SNYK_TOKEN": "unit-test-placeholder",
    "SNYK_ORG": "unit-test-org",
    "DEFECTDOJO_TOKEN": "unit-test-placeholder",
    "DEFECTDOJO_URL": "https://dojo.example.test",
    "GITHUB_REPOSITORY": "example/backend_security",
    "GITHUB_SHA": "a" * 40,
    "GITHUB_RUN_ID": "123",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_REF_NAME": "feature/security-scan",
}


def sarif(count: int = 1, scanner: str = "Snyk") -> dict:
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": scanner}},
            "results": [{"ruleId": "example-rule"} for _ in range(count)],
        }],
    }


def trivy_report(count: int = 1) -> dict:
    return {
        "SchemaVersion": 2,
        "ArtifactName": "backend-security:unit-test",
        "ArtifactType": "container_image",
        "Metadata": {"OS": {"Family": "debian", "Name": "12"}},
        "Results": [{
            "Target": "Debian 12", "Class": "os-pkgs", "Type": "debian",
            "Vulnerabilities": [{
                "VulnerabilityID": f"CVE-2099-{index + 1:04d}",
                "PkgName": "fixture-package", "InstalledVersion": "1.0",
                "FixedVersion": "1.1", "Severity": "HIGH",
                "Title": "Synthetic converter regression fixture",
                "Description": "Not a real scan finding.",
                "PrimaryURL": "https://example.test/synthetic-finding",
                "CweIDs": ["CWE-125"],
                "CVSS": {"nvd": {"V3Score": 7.5}},
            } for index in range(count)],
        }],
    }


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.enterContext(patch.object(pipeline, "REPORTS", self.root))
        self.enterContext(patch.dict(os.environ, ENVIRONMENT, clear=True))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def evidence(self, lane: str, exit_code: int | None = None) -> Path:
        directory = self.root / lane
        directory.mkdir(exist_ok=True)
        report = directory / ("test-code.sarif" if lane == "code" else "trivy_results.sarif")
        scanner = "Snyk Code" if lane == "code" else "Trivy"
        report.write_text(json.dumps(sarif(scanner=scanner)), encoding="utf-8")
        if lane == "image":
            (directory / "trivy_raw.json").write_text(json.dumps(trivy_report()), encoding="utf-8")
        status = {
            **pipeline.provenance(), "lane": lane, "status": "completed",
            "exit_code": exit_code if exit_code is not None else (1 if lane == "code" else 0),
            "results": 1, "attempt": os.environ["GITHUB_RUN_ATTEMPT"], "scanner": scanner,
        }
        (directory / "status.json").write_text(json.dumps(status), encoding="utf-8")
        return report


class ScanTests(Fixture):
    def test_configuration_rejects_missing_secrets_and_unsafe_urls(self) -> None:
        pipeline.configure()
        for value in ("", "one\ntwo", "one\rtwo"):
            with self.subTest(value=value), patch.dict(os.environ, {"SNYK_TOKEN": value}):
                with self.assertRaisesRegex(ValueError, "SNYK_TOKEN"):
                    pipeline.configure()
        for value in (
            "http://dojo.example.test", "https:///missing-host",
            "https://user:password@dojo.example.test", "https://user@dojo.example.test",
            "https://dojo.example.test?token=x", "https://dojo.example.test#part",
            "https://dojo.example.test/api/v2/",
        ):
            with self.subTest(url=value), self.assertRaises(ValueError):
                pipeline.validate_url(value)
        self.assertEqual(pipeline.validate_url("https://dojo.example.test/subpath/"),
                         "https://dojo.example.test/subpath")

    def test_release_lanes_keep_their_formats_and_image_builds_before_trivy(self) -> None:
        for lane in pipeline.LANES:
            with self.subTest(lane=lane):
                def execute(args, **kwargs):
                    if args[0] == "snyk":
                        output = next(a.split("=", 1)[1] for a in args if a.startswith("--sarif-file-output="))
                        Path(output).write_text(json.dumps(sarif()), encoding="utf-8")
                    elif args[:2] == ["trivy", "image"]:
                        Path(args[args.index("--output") + 1]).write_text(json.dumps(trivy_report()))
                    elif args[:2] == ["trivy", "convert"]:
                        Path(args[args.index("--output") + 1]).write_text(json.dumps(sarif(scanner="Trivy")))
                    return subprocess.CompletedProcess(args, 1 if args[0] == "snyk" else 0)

                with patch.object(pipeline.subprocess, "run", side_effect=execute) as run:
                    pipeline.scan(lane)
                status, report = pipeline.load_report(lane)

                commands = [call.args[0] for call in run.call_args_list]
                if lane == "image":
                    self.assertEqual((status["exit_code"], report.name), (0, "trivy_results.sarif"))
                    self.assertEqual(json.loads(report.read_text()), sarif(scanner="Trivy"))
                    self.assertEqual(commands[0], [
                        "docker", "build", "--file", "Dockerfile.backend_security",
                        "--tag", f"backend-security:{ENVIRONMENT['GITHUB_SHA']}", ".",
                    ])
                    self.assertEqual(commands[1], [
                        "trivy", "image", "--image-src", "docker", "--scanners", "vuln",
                        "--pkg-types", "os,library", "--exit-code", "0", "--timeout", "30m",
                        "--format", "json", "--output", str(report.with_name("trivy_raw.json")),
                        f"backend-security:{ENVIRONMENT['GITHUB_SHA']}",
                    ])
                    self.assertEqual(commands[2], [
                        "trivy", "convert", "--format", "sarif", "--output",
                        str(report), str(report.with_name("trivy_raw.json")),
                    ])
                else:
                    self.assertEqual((status["exit_code"], report.name), (1, "test-code.sarif"))
                    self.assertEqual(json.loads(report.read_text()), sarif())
                    self.assertEqual(commands, [[
                        "snyk", "code", "test", ".", "--org=unit-test-org", "--sarif",
                        f"--sarif-file-output={report.resolve()}",
                    ]])

    def test_clean_native_scan_is_not_treated_as_missing_evidence(self) -> None:
        def execute(args, **kwargs):
            output = next(a.split("=", 1)[1] for a in args if a.startswith("--sarif-file-output="))
            Path(output).write_text(json.dumps(sarif(0)), encoding="utf-8")
            return subprocess.CompletedProcess(args, 0)

        with patch.object(pipeline.subprocess, "run", side_effect=execute):
            pipeline.scan("code")

        self.assertEqual(pipeline.load_report("code")[0]["results"], 0)

    def test_malformed_or_os_blind_trivy_reports_cannot_look_clean(self) -> None:
        documents = [
            [], {}, {**trivy_report(), "SchemaVersion": 1},
            {**trivy_report(), "Metadata": None},
            {**trivy_report(), "Metadata": {"OS": {"Family": "none"}}},
            {**trivy_report(), "Results": None},
            {**trivy_report(), "Results": [None]},
            {**trivy_report(), "Results": [{"Vulnerabilities": {}}]},
            {**trivy_report(), "Results": [{"Vulnerabilities": [None]}]},
        ]
        path = self.root / "trivy_raw.json"
        for document in documents:
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.subTest(document=document), self.assertRaises(ValueError):
                pipeline.image_results(path)
        path.write_text(json.dumps({**trivy_report(), "Results": [{"Vulnerabilities": None}]}))
        self.assertEqual(pipeline.image_results(path), 0)

    def test_tool_errors_and_missing_reports_never_reuse_stale_success(self) -> None:
        for exit_code in (2, 3, 0):
            with self.subTest(exit=exit_code):
                self.evidence("code")
                with patch.object(pipeline.subprocess, "run", return_value=subprocess.CompletedProcess([], exit_code)):
                    with self.assertRaises((RuntimeError, FileNotFoundError)):
                        pipeline.scan("code")
                status = json.loads((self.root / "code/status.json").read_text())
                self.assertEqual(status["status"], "failed")
                with self.assertRaisesRegex(ValueError, "did not complete"):
                    pipeline.load_report("code")

    def test_failed_image_build_records_failure_and_never_calls_trivy(self) -> None:
        with patch.object(pipeline.subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["docker"])) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                pipeline.scan("image")

        self.assertEqual(run.call_count, 1)
        self.assertEqual(json.loads((self.root / "image/status.json").read_text())["status"], "failed")

    def test_trivy_errors_missing_reports_and_dropped_findings_fail_closed(self) -> None:
        for failure in ("image", "convert", "missing-json", "missing-sarif", "dropped-findings"):
            with self.subTest(failure=failure):
                self.evidence("image")
                def execute(args, **kwargs):
                    if args[0] == "trivy":
                        stage = args[1]
                        if stage == failure:
                            raise subprocess.CalledProcessError(1, args)
                        output = Path(args[args.index("--output") + 1])
                        if stage == "image" and failure != "missing-json":
                            output.write_text(json.dumps(trivy_report()))
                        elif stage == "convert" and failure != "missing-sarif":
                            count = 0 if failure == "dropped-findings" else 1
                            output.write_text(json.dumps(sarif(count, "Trivy")))
                    return subprocess.CompletedProcess(args, 0)

                with patch.object(pipeline.subprocess, "run", side_effect=execute):
                    with self.assertRaises((subprocess.CalledProcessError, ValueError, FileNotFoundError)):
                        pipeline.scan("image")
                self.assertEqual(json.loads((self.root / "image/status.json").read_text())["status"], "failed")
                with self.assertRaisesRegex(ValueError, "did not complete"):
                    pipeline.load_report("image")

    def test_image_replay_checks_native_json_count_and_exit_contract(self) -> None:
        report = self.evidence("image", exit_code=1)
        with self.assertRaisesRegex(ValueError, "did not complete"):
            pipeline.load_report("image")
        self.evidence("image")
        report.with_name("trivy_raw.json").write_text(json.dumps(trivy_report(0)))
        with self.assertRaisesRegex(ValueError, "lost findings"):
            pipeline.load_report("image")

    def test_rejects_malformed_sarif_or_missing_tool_provenance(self) -> None:
        documents = [
            [], {}, {"version": "2.1.0"}, {"version": "2.1.0", "runs": []},
            {"version": "2.1.0", "runs": [None]},
            {"version": "2.1.0", "runs": [{}]},
        ]
        for results in (None, {}, [None]):
            document = sarif()
            document["runs"][0]["results"] = results
            documents.append(document)
        for document in documents:
            with self.subTest(document=document):
                path = self.root / "invalid.sarif"
                path.write_text(json.dumps(document), encoding="utf-8")
                with self.assertRaises(ValueError):
                    pipeline.sarif_results(path)

    def test_publication_requires_matching_execution_lane_and_result_count(self) -> None:
        changes = [
            {"sha": "another-commit"}, {"run_id": "another-run"},
            {"repository": "another/repository"}, {"lane": "image"},
            {"results": 100}, {"status": "not_applicable", "exit_code": 3},
            {"status": "completed", "exit_code": 2},
            {"attempt": "0"}, {"attempt": "2"},
        ]
        for change in changes:
            with self.subTest(change=change):
                self.evidence("code")
                path = self.root / "code/status.json"
                path.write_text(json.dumps({**json.loads(path.read_text()), **change}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    pipeline.load_report("code")
        path.write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "invalid scan status"):
            pipeline.load_report("code")

    def test_partial_rerun_reuses_previous_lanes_but_never_hides_a_newer_failure(self) -> None:
        self.evidence("code")
        first = self.root / "release-code-123-1"
        first.mkdir()
        (self.root / "code").rename(first / "code")
        with patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": "2"}):
            self.assertEqual(pipeline.load_report("code")[0]["attempt"], "1")
            self.evidence("code")
            second = self.root / "release-code-123-2"
            second.mkdir()
            (self.root / "code").rename(second / "code")
            self.assertEqual(pipeline.load_report("code")[0]["attempt"], "2")
            path = second / "code/status.json"
            status = json.loads(path.read_text())
            path.write_text(json.dumps({**status, "status": "failed"}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "did not complete"):
                pipeline.load_report("code")
            path.write_text(json.dumps({**status, "attempt": "1"}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "attempts do not match"):
                pipeline.load_report("code")

    def test_cli_routes_configure_scan_and_rejects_missing_lane(self) -> None:
        with patch.object(sys, "argv", ["pipeline.py", "configure"]), patch.object(pipeline, "configure") as configure:
            pipeline.main()
            configure.assert_called_once()
        with patch.object(sys, "argv", ["pipeline.py", "scan", "code"]), patch.object(pipeline, "scan") as scan:
            pipeline.main()
            scan.assert_called_once_with("code")
        with patch.object(sys, "argv", ["pipeline.py", "scan"]), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                pipeline.main()
        self.assertEqual(error.exception.code, 2)
        for removed_lane in ("dependencies", "iac", "container"):
            with patch.object(sys, "argv", ["pipeline.py", "scan", removed_lane]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    pipeline.main()
            self.assertEqual(error.exception.code, 2)


class DefectDojoTests(Fixture):
    def client(self) -> defectdojo.Client:
        return defectdojo.Client(ENVIRONMENT["DEFECTDOJO_URL"], ENVIRONMENT["DEFECTDOJO_TOKEN"])

    def test_transport_uses_token_timeout_and_rejects_redirects_and_invalid_bodies(self) -> None:
        client = self.client()
        client.opener = Mock()
        client.opener.open.return_value = io.BytesIO(b'{"id": 23}')

        self.assertEqual(client.request("GET", "product_types/23/"), {"id": 23})
        request = client.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://dojo.example.test/api/v2/product_types/23/")
        self.assertEqual(request.get_header("Authorization"), "Token unit-test-placeholder")
        self.assertEqual(client.opener.open.call_args.kwargs["timeout"], 300)
        self.assertIsNone(defectdojo.NoRedirect().redirect_request(request, None, 302, "", {}, "https://other.example.test"))
        for code in (302, 401, 403, 500):
            client.opener.open.side_effect = urllib.error.HTTPError(request.full_url, code, "failure", {}, None)
            with self.assertRaises(defectdojo.ApiError) as error:
                client.request("GET", "product_types/23/")
            self.assertEqual(error.exception.code, code)
        client.opener.open.side_effect = None
        client.opener.open.return_value = io.BytesIO(b"[]")
        with self.assertRaisesRegex(ValueError, "JSON object"):
            client.request("GET", "products/")

    def test_json_creation_encodes_only_requested_metadata(self) -> None:
        client = self.client()
        client.opener = Mock()
        client.opener.open.return_value = io.BytesIO(b'{"id": 8}')
        fields = {"name": defectdojo.PRODUCT, "prod_type": 23}

        client.request("POST", "products/", fields)

        request = client.opener.open.call_args.args[0]
        self.assertEqual(request.method, "POST")
        self.assertEqual(json.loads(request.data), fields)

    def test_multipart_preserves_native_bytes_and_import_metadata(self) -> None:
        client = self.client()
        client.opener = Mock()
        client.opener.open.return_value = io.BytesIO(b'{"test": 99}')
        report = self.evidence("code")

        result = client.request("POST", "import-scan/", {"engagement": 7, "scan_type": "SARIF"}, report)

        self.assertEqual(result["test"], 99)
        request = client.opener.open.call_args.args[0]
        message = BytesParser(policy=policy.default).parsebytes(
            f"Content-Type: {request.get_header('Content-type')}\r\n\r\n".encode() + request.data
        )
        parts = list(message.iter_parts())
        self.assertEqual([p.get_param("name", header="content-disposition") for p in parts],
                         ["engagement", "scan_type", "file"])
        self.assertEqual(parts[-1].get_payload(decode=True), report.read_bytes())
        self.assertEqual(parts[-1].get_filename(), "test-code.sarif")

    def test_lookup_is_exact_scoped_and_paginates_without_following_next_url(self) -> None:
        client = self.client()
        with patch.object(client, "request", side_effect=[
            {"results": [{"id": 1, "name": "partial", "prod_type": 23}], "next": "https://other.example.test"},
            {"results": [{"id": 2, "name": "release", "prod_type": 23}], "next": None},
        ]) as request:
            found = client.find("products/", {"name": "release", "prod_type": 23})

        self.assertEqual(found["id"], 2)
        self.assertIn("prod_type=23", request.call_args.args[1])
        self.assertIn("offset=100", request.call_args.args[1])
        self.assertTrue(request.call_args.args[1].startswith("products/?"))

    def test_image_import_preserves_release_tpl_test_and_sarif_format(self) -> None:
        client = self.client()
        client.opener = Mock()
        client.opener.open.return_value = io.BytesIO(b'{"test": 99}')
        report = self.evidence("image")

        with patch.object(client, "find", return_value=None) as find:
            test = defectdojo.import_report(client, 7, "image", report)

        find.assert_called_once_with("tests/", {"engagement": 7, "title": "TPL Build: Container Image"})
        self.assertEqual(test, 99)
        request = client.opener.open.call_args.args[0]
        message = BytesParser(policy=policy.default).parsebytes(
            f"Content-Type: {request.get_header('Content-type')}\r\n\r\n".encode() + request.data
        )
        parts = {
            part.get_param("name", header="content-disposition"): part
            for part in message.iter_parts()
        }
        self.assertEqual(parts["test_title"].get_payload(decode=True), b"TPL Build: Container Image")
        self.assertEqual(parts["scan_type"].get_payload(decode=True), b"SARIF")
        self.assertEqual(parts["file"].get_filename(), "trivy_results.sarif")
        self.assertEqual(parts["file"].get_payload(decode=True), report.read_bytes())

    def test_lookup_rejects_ambiguity_malformed_and_nonadvancing_pages(self) -> None:
        client = self.client()
        for page in (
            {}, {"results": [None]}, {"results": [], "next": "next"},
            {"results": [{"name": "same"}, {"name": "same"}]},
        ):
            with self.subTest(page=page), patch.object(client, "request", return_value=page):
                with self.assertRaises(ValueError):
                    client.find("products/", {"name": "same"})
        with patch.object(client, "request", return_value={"results": [{"name": "different"}], "next": "next"}) as request:
            with self.assertRaisesRegex(ValueError, "bounded"):
                client.find("products/", {"name": "same"})
        self.assertEqual(request.call_count, 20)

    def test_ensure_creates_only_exact_scope_and_preserves_existing_objects(self) -> None:
        client = self.client()
        expected = {"name": defectdojo.PRODUCT, "prod_type": 23}
        with patch.object(client, "find", return_value={"id": 8}), patch.object(client, "request") as request:
            self.assertEqual(client.ensure("products/", expected, {}), 8)
            request.assert_not_called()
        with patch.object(client, "find", return_value=None), patch.object(client, "request", return_value={**expected, "id": 9}) as request:
            self.assertEqual(client.ensure("products/", expected, {"description": "release"}), 9)
            self.assertEqual(request.call_args.args, ("POST", "products/", {"description": "release", **expected}))
        with patch.object(client, "find", return_value=None), patch.object(client, "request", return_value={**expected, "prod_type": 99, "id": 9}):
            with self.assertRaisesRegex(ValueError, "outside"):
                client.ensure("products/", expected, {})
        for value in (None, False, -1, "9"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                defectdojo.identifier(value)

    def test_ensure_recovers_only_confirmed_creation_races_and_propagates_failures(self) -> None:
        client = self.client()
        for code in (400, 409, 403):
            error = defectdojo.ApiError(code, "POST", "products/")
            with patch.object(client, "find", side_effect=[None, {"id": 8}]), patch.object(client, "request", side_effect=error):
                if code == 403:
                    with self.assertRaises(defectdojo.ApiError):
                        client.ensure("products/", {"name": "release"}, {})
                else:
                    self.assertEqual(client.ensure("products/", {"name": "release"}, {}), 8)
        with patch.object(client, "find", return_value=None), patch.object(client, "request", side_effect=defectdojo.ApiError(400, "POST", "products/")):
            with self.assertRaises(defectdojo.ApiError):
                client.ensure("products/", {"name": "release"}, {})

    def test_import_uses_sarif_without_reimport_and_retry_reuses_existing_test(self) -> None:
        client = self.client()
        report = self.evidence("code")
        for response in ({"test_id": 41}, {"test": 41}, {"test": {"id": 41}}):
            with patch.object(client, "find", return_value=None), patch.object(client, "request", return_value=response) as request:
                self.assertEqual(defectdojo.import_report(client, 7, "code", report), 41)
                method, endpoint, fields, imported = request.call_args.args
                self.assertEqual((method, endpoint, imported), ("POST", "import-scan/", report))
                self.assertEqual(fields["scan_type"], "SARIF")
                self.assertEqual(fields["minimum_severity"], "Info")
                self.assertEqual(fields["close_old_findings"], "false")
                self.assertEqual(fields["commit_hash"], ENVIRONMENT["GITHUB_SHA"])
        with patch.object(client, "find", return_value={"id": 41}), patch.object(client, "request") as request:
            self.assertEqual(defectdojo.import_report(client, 7, "code", report), 41)
            request.assert_not_called()

    def test_publish_has_fixed_product_type_release_and_independent_run_identity(self) -> None:
        for lane in pipeline.LANES:
            self.evidence(lane)
        client = Mock(spec=defectdojo.Client)
        client.request.return_value = {"id": 23}
        client.ensure.side_effect = [8, 9]
        summary = self.root / "summary.md"

        with patch.object(defectdojo, "Client", return_value=client), patch.object(defectdojo, "import_report", return_value=41) as upload, patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
            defectdojo.publish()

        self.assertEqual(client.ensure.call_args_list[0].args[1], {"name": "Product X Release 1.0", "prod_type": 23})
        self.assertEqual(client.ensure.call_args_list[1].args[1], {"name": "example/backend_security:1.0 (run 123)", "product": 8})
        metadata = client.ensure.call_args_list[1].args[2]
        self.assertEqual(metadata["source_code_management_uri"], "https://github.com/example/backend_security")
        self.assertIn("Commit SHA: " + ENVIRONMENT["GITHUB_SHA"], metadata["description"])
        self.assertEqual([call.args[2] for call in upload.call_args_list], ["code", "image"])
        self.assertIn("Test 41; native report attempt 1: 1 SARIF results; Snyk Code exit 1", summary.read_text())
        self.assertIn("Test 41; native report attempt 1: 1 SARIF results; Trivy exit 0", summary.read_text())
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "124"}):
            for lane in pipeline.LANES:
                self.evidence(lane)
            client.ensure.side_effect = [8, 10]
            with patch.object(defectdojo, "Client", return_value=client), patch.object(defectdojo, "import_report", return_value=42):
                defectdojo.publish()
            self.assertEqual(client.ensure.call_args.args[1], {
                "name": "example/backend_security:1.0 (run 124)", "product": 8,
            })

    def test_publish_marks_missing_lane_failure_without_claiming_full_coverage(self) -> None:
        self.evidence("code")
        client = Mock(spec=defectdojo.Client)
        client.request.return_value = {"id": 23}
        client.ensure.side_effect = [8, 9]
        summary = self.root / "summary.md"

        with patch.object(defectdojo, "Client", return_value=client), patch.object(defectdojo, "import_report", return_value=41) as upload, patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
            with self.assertRaisesRegex(RuntimeError, "failed lanes: image"):
                defectdojo.publish()

        self.assertEqual(upload.call_count, 1)
        self.assertIn("FAILED", summary.read_text())

    def test_publish_rejects_wrong_product_type_before_writing(self) -> None:
        client = Mock(spec=defectdojo.Client)
        client.request.return_value = {"id": 99}
        with patch.object(defectdojo, "Client", return_value=client):
            with self.assertRaisesRegex(ValueError, "Unexpected"):
                defectdojo.publish()
        client.ensure.assert_not_called()


if __name__ == "__main__":
    unittest.main()
