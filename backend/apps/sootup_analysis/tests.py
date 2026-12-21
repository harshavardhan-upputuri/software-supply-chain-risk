from datetime import timedelta
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import skipUnless
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from apps.dependency_graph.models import (
    PackageVulnerabilityCache, Project, ProjectGraph, ProjectGraphNode,
    ProjectPackage, VulnerabilityFinding,
)
from . import prepare, revision, service
from .profile import ENTRIES, MAPPINGS, PACKAGE, PLEXUS, VERSION

CVE = "CVE-2023-42503"
REPO = PLEXUS["repository"]
TAG = "GITHUB_MANIFEST:" + PLEXUS["tag"]
BUILD = {"reason": "READY", "identity": PLEXUS}


class PlexusTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.project = Project.objects.create(ecosystem="MAVEN", project_type="GITHUB",
            project_name=REPO, homepage="https://github.com/" + REPO, source_type="GITHUB")
        ProjectPackage.objects.create(project=cls.project, package_name=PACKAGE,
                                      version=VERSION, relation_type="DIRECT", relation_provenance=TAG)
        cls.user = get_user_model().objects.create(username="tester", is_staff=True)

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.url = f"/api/sootup/projects/{self.project.pk}/analyze/"

    def post(self, entry="read", cve=CVE):
        response = self.client.post(self.url, {"entry": entry, "cve": cve}, format="json")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["project_id"], self.project.pk)
        self.assertEqual(data["entry_point"], ENTRIES[entry])
        return data

    def test_permissions_and_input(self):
        self.assertEqual(self.client.post(self.url, {}).status_code, 400)
        payload = dict(entry=ENTRIES["read"], revision=PLEXUS["revision"],
                       target=MAPPINGS[CVE, PACKAGE, VERSION]["method"])
        for invalid in (dict(cve=CVE), dict(entry="../bad"), dict(revision="main"),
                        dict(target=payload["entry"])):
            self.assertEqual(self.client.post(self.url, payload | invalid, format="json").status_code, 400)
        with patch.object(service, "worker") as launch:
            data = self.client.post(self.url, payload | {"revision": "0" * 40}, format="json").json()
            self.assertEqual(data["reason"], "REVISION_MISMATCH")
            launch.assert_not_called()
        self.client.force_authenticate(None)
        self.assertIn(self.client.post(self.url, {}).status_code, (401, 403))

    @patch.object(service, "prepared_build", return_value=BUILD)
    def test_metadata(self, _):
        with patch.object(service, "worker") as launch:
            self.assertEqual(self.post(cve="CVE-2023-99999")["reason"], "NO_VERIFIED_MAPPING")
            self.project.packages.update(version="")
            self.assertEqual(self.post()["reason"], "METADATA_MISMATCH")
            self.project.homepage = ""
            self.project.save()
            self.assertEqual(self.post()["reason"], "MISSING_REPOSITORY")
            launch.assert_not_called()

    @patch.object(service, "prepared_build", return_value=BUILD)
    def test_revision_guards(self, _):
        with patch.object(service, "worker") as launch:
            for ref, reason in [("", "REVISION_MISSING"), ("GITHUB_MANIFEST:main", "REVISION_MISMATCH"),
                                ("GITHUB_MANIFEST:" + "0" * 40, "REVISION_MISMATCH")]:
                self.project.packages.update(relation_provenance=ref)
                data = self.post()
                self.assertEqual(data["reason"], reason)
                self.assertEqual(data["classification"], "UNVERIFIED")
                for key in ("release", "revision", "source_sha256", "dependency", "vulnerable_method"):
                    self.assertIsNone(data[key])
            ProjectPackage.objects.create(project=self.project, package_name="javax.inject:javax.inject",
                                          version="1", relation_provenance=TAG)
            self.assertEqual(self.post()["reason"], "REVISION_AMBIGUOUS")
            self.project.homepage += "-fork"
            self.project.save()
            self.assertEqual(self.post()["reason"], "REPOSITORY_MISMATCH")
            launch.assert_not_called()

    def test_unbound_build(self):
        with patch.object(service, "prepared_build", return_value={"reason": "READY"}), \
                patch.object(service, "worker") as launch:
            self.assertEqual(self.post()["reason"], "BUILD_IDENTITY_MISSING")
            launch.assert_not_called()

    def test_isolation_and_integrity(self):
        with TemporaryDirectory() as tmp, patch.object(revision, "TARGET", Path(tmp)):
            folder = revision.build_directory(REPO, PLEXUS["revision"])
            folder.mkdir(parents=True)
            status = dict(BUILD, module=".", scope="compile", jars=[], classes_sha256="test")
            status["fingerprint"] = revision.fingerprint(status)
            prepare.publish(folder, status)
            self.assertEqual(service.prepared_build(self.project), status)
            self.project.project_name = REPO + "-fork"
            self.assertEqual(service.prepared_build(self.project)["reason"], "REVISION_MISMATCH")
            self.project.packages.update(relation_provenance="GITHUB_MANIFEST:" + PLEXUS["revision"])
            self.assertEqual(service.prepared_build(self.project)["reason"], "BUILD_NOT_PREPARED")
            self.project.project_name = REPO
            self.project.packages.update(relation_provenance="GITHUB_MANIFEST:" + "1" * 40)
            self.assertEqual(service.prepared_build(self.project)["reason"], "BUILD_NOT_PREPARED")
            self.project.packages.update(relation_provenance=TAG)
            status["scope"] = "runtime"
            prepare.publish(folder, status)
            self.assertEqual(self.post()["reason"], "BUILD_IDENTITY_MISMATCH")
            status["jars"] = [{"file": "changed.jar", "sha256": "0" * 64}]
            status["fingerprint"] = revision.fingerprint(status)
            bundle = revision.bundle_directory(status["fingerprint"])
            bundle.mkdir()
            (bundle / "changed.jar").write_bytes(b"changed")
            prepare.publish(folder, status)
            self.assertEqual(self.post()["reason"], "CLASSPATH_INVALID")

    def test_reactor_classpath(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            bundle = root / "bundle"
            bundle.mkdir()
            app = root / "app/target/classes"
            library = root / "lib/target/classes"
            for directory, name in [(app, "Main"), (library, "Library")]:
                (directory / "com/example").mkdir(parents=True)
                (directory / f"com/example/{name}.class").write_bytes(name.encode())
            jar = root / "renamed.jar"
            jar.write_bytes(b"artifact")
            report = root / "dependencies.txt"
            report.write_text(f"com.example:lib:jar:1:compile:{library}\n"
                              f"com.example:tool:jar:1:runtime:{jar} -- module tool\n")
            jars = prepare.collect(root, app, report, bundle)
            self.assertEqual(jars[0]["gav"], "com.example:tool:1")
            self.assertEqual((bundle / jars[0]["file"]).read_bytes(), b"artifact")
            self.assertTrue((bundle / "classes/com/example/Library.class").exists())
            self.assertTrue((bundle / "classes/com/example/Main.class").exists())
            jar.unlink()
            with self.assertRaises(ValueError):
                list(prepare.coordinates(report))

    def test_effective_pom_with_duplicate_prolog(self):
        with TemporaryDirectory() as tmp:
            pom, report = Path(tmp) / "pom.xml", Path(tmp) / "effective.xml"
            pom.write_text("<project><artifactId>app</artifactId></project>")
            report.write_text('<?xml version="1.0"?>\n<!-- Maven -->\n<?xml version="1.0"?>\n'
                              '<project><groupId>g</groupId><artifactId>app</artifactId>'
                              '<version>1</version><build><outputDirectory>classes</outputDirectory>'
                              '</build></project>')
            self.assertEqual(prepare.effective_module(report, pom)[0], "g:app:1")

    def test_select_reactor_by_entry_class(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            projects = []
            for name in ("first", "second"):
                module = root / name
                classes = module / "target/classes/app"
                classes.mkdir(parents=True)
                (classes / (name + ".class")).touch()
                (module / "target/sootup-dependencies.txt").touch()
                model = (f"<project><groupId>g</groupId><artifactId>{name}</artifactId><version>1</version>"
                         f"<build><outputDirectory>{classes.parent}</outputDirectory></build></project>")
                (module / "pom.xml").write_text(model)
                projects.append(model)
            report = root / "effective.xml"
            report.write_text("<projects>" + "".join(projects) + "</projects>")
            with self.assertRaises(ValueError):
                prepare.select_module(root, root, report, None)
            module, gav, output = prepare.select_module(root, root, report, "app.second")
            self.assertEqual((module, gav, output), (root / "second", "g:second:1", classes.parent))

    @patch.object(service, "prepared_build", return_value=BUILD)
    def test_failure_contract(self, _):
        for error, reason in [(subprocess.TimeoutExpired("java", 60), "TIMEOUT"),
                              (subprocess.CalledProcessError(1, "java"), "WORKER_FAILED"),
                              (FileNotFoundError(), "INPUT_OR_RUNTIME_MISSING"),
                              (ValueError(), "INVALID_CONTRACT")]:
            with patch.object(service, "worker", side_effect=error):
                data = self.post()
                self.assertEqual(data["reason"], reason)
                self.assertEqual(data["classification"], "UNVERIFIED")
                self.assertFalse(data["call_path"])

    def test_existing_endpoints(self):
        graph = ProjectGraph.objects.create(project=self.project, status="COMPLETE", input_fingerprint="test")
        ProjectGraphNode.objects.create(project_graph=graph, system="MAVEN", name=PACKAGE, version=VERSION)
        now = timezone.now()
        cache = PackageVulnerabilityCache.objects.create(ecosystem="MAVEN", package_name=PACKAGE,
            package_version=VERSION, check_status="vulnerable", last_checked_at=now,
            next_check_at=now + timedelta(days=1))
        VulnerabilityFinding.objects.create(cache=cache, vulnerability_id=CVE, raw_data={"id": CVE})
        base = f"/api/projects/{self.project.pk}/"
        for url in (base, base + "dependency-graph/"):
            self.assertEqual(self.client.get(url).status_code, 200)
        response = self.client.post(base + "vulnerabilities/analyze/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(CVE, json.dumps(response.json()["findings"]))

    @skipUnless(os.getenv("SOOTUP_INTEGRATION") == "1", "requires prepared Plexus build")
    def test_real_worker(self):
        build = service.prepared_build(self.project)
        self.assertEqual(build["identity"]["pom_sha256"], PLEXUS["pom_sha256"])
        self.assertEqual(len(build["jars"]), 8)
        for entry in ("read", "close"):
            if entry == "close":
                self.project.packages.update(relation_provenance="GITHUB_MANIFEST:" + PLEXUS["revision"])
            data = self.post(entry)
            self.assertEqual(data["revision"], PLEXUS["revision"])
            self.assertEqual(data["release"], PLEXUS["release"])
            self.assertEqual(data["source_sha256"], build["identity"]["source_sha256"])
            if "tag" in build["identity"]:
                self.assertEqual(data["source_sha256"], PLEXUS["source_sha256"])
            self.assertEqual(data["diagnostics"]["build_fingerprint"], build["fingerprint"])
            print(json.dumps(data), flush=True)
            self.assertEqual(data["vulnerable_method"], MAPPINGS[CVE, PACKAGE, VERSION]["method"])
            if entry == "read":
                self.assertEqual(data["classification"], "REACHABLE")
                self.assertEqual(data["caller_lines"], [123, 148, 168, 201, 509, 244, 2034, 1691])
                self.assertEqual(data["call_path"][-1], data["vulnerable_method"])
            else:
                self.assertEqual(data["classification"], "UNVERIFIED")
                self.assertEqual(data["reason"], "NO_PATH")
                self.assertFalse(data["call_path"])
                self.assertGreater(data["diagnostics"]["calls"], 0)
        with patch.object(service, "classes_digest", return_value="0" * 64), \
                patch.object(service.subprocess, "run") as launch:
            self.assertEqual(self.post()["reason"], "BYTECODE_MISMATCH")
            launch.assert_not_called()
        with patch.object(service, "TIMEOUT", 0.001):
            self.assertEqual(self.post()["reason"], "TIMEOUT")
        with patch.dict(ENTRIES, read=ENTRIES["read"].replace("getInputStream", "missing")):
            self.assertEqual(self.post()["reason"], "ENTRY_UNRESOLVED")
        self.project.refresh_from_db()
        self.assertEqual(self.project.run_metrics, {})
