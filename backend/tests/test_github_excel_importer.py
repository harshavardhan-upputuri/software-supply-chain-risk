"""Unit tests for GitHub URL / Excel batch import and VEX-Bench isolation."""

import io
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import django
import openpyxl
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
os.environ.setdefault("USE_SQLITE", "1")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework.test import APIClient

from apps.dependency_graph.models import Project, ProjectPackage
from apps.dependency_graph.services.github_manifest_importer import (
    GitHubManifestImporter,
    parse_github_url,
    parse_pom_xml,
    parse_pyproject_toml,
    parse_requirements_txt,
)

SAMPLE_POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <properties>
    <jackson.version>2.15.2</jackson.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-lang3</artifactId>
        <version>3.12.0</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"""

SAMPLE_REQUIREMENTS = """
# Comment
requests==2.31.0
flask>=2.3.0
-r dev.txt
pydantic[email]~=2.5.0 ; python_version >= "3.10"
"""

SAMPLE_PYPROJECT = """
[project]
name = "sample"
dependencies = [
  "fastapi==0.110.0",
  "uvicorn>=0.27.0",
]
"""


def test_parse_github_url_valid_and_invalid():
    assert parse_github_url("https://github.com/apache/flink") == (
        "apache",
        "flink",
        "https://github.com/apache/flink",
    )
    assert parse_github_url("https://github.com/apache/flink.git/") == (
        "apache",
        "flink",
        "https://github.com/apache/flink",
    )
    assert parse_github_url("github.com/pallets/flask/tree/main") == (
        "pallets",
        "flask",
        "https://github.com/pallets/flask",
    )

    with pytest.raises(ValueError):
        parse_github_url("https://gitlab.com/org/repo")
    with pytest.raises(ValueError):
        parse_github_url("not-a-url")
    with pytest.raises(ValueError):
        parse_github_url("https://github.com/onlyowner")


def test_manifest_parsers():
    maven_pkgs = parse_pom_xml(SAMPLE_POM)
    assert ("com.fasterxml.jackson.core:jackson-databind", "2.15.2", "DIRECT") in maven_pkgs
    assert ("org.apache.commons:commons-lang3", "3.12.0", "DIRECT") in maven_pkgs
    assert all("junit" not in pkg[0] for pkg in maven_pkgs)

    req_pkgs = parse_requirements_txt(SAMPLE_REQUIREMENTS)
    assert ("requests", "2.31.0", "DIRECT") in req_pkgs
    assert ("flask", "2.3.0", "DIRECT") in req_pkgs
    assert ("pydantic", "2.5.0", "DIRECT") in req_pkgs

    toml_pkgs = parse_pyproject_toml(SAMPLE_PYPROJECT)
    assert ("fastapi", "0.110.0", "DIRECT") in toml_pkgs
    assert ("uvicorn", "0.27.0", "DIRECT") in toml_pkgs


def _mock_github_session():
    session = MagicMock()

    def fake_get(url, timeout=20):
        resp = MagicMock()
        if url.endswith("/repos/acme/demo-java"):
            resp.status_code = 200
            resp.json.return_value = {
                "default_branch": "main",
                "stargazers_count": 42,
                "forks_count": 7,
                "open_issues_count": 3,
                "description": "Demo Java repo",
                "license": {"spdx_id": "Apache-2.0"},
            }
        elif "/git/trees/main" in url and "acme/demo-java" in url:
            resp.status_code = 200
            resp.json.return_value = {
                "tree": [
                    {"type": "blob", "path": "pom.xml"},
                    {"type": "blob", "path": "src/test/pom.xml"},
                ]
            }
        elif url.endswith("/acme/demo-java/main/pom.xml"):
            resp.status_code = 200
            resp.text = SAMPLE_POM
        elif url.endswith("/repos/acme/demo-py"):
            resp.status_code = 200
            resp.json.return_value = {
                "default_branch": "main",
                "stargazers_count": 10,
                "forks_count": 2,
                "open_issues_count": 1,
                "description": "Demo Python repo",
                "license": None,
            }
        elif "/git/trees/main" in url and "acme/demo-py" in url:
            resp.status_code = 200
            resp.json.return_value = {
                "tree": [{"type": "blob", "path": "requirements.txt"}]
            }
        elif url.endswith("/acme/demo-py/main/requirements.txt"):
            resp.status_code = 200
            resp.text = SAMPLE_REQUIREMENTS
        else:
            resp.status_code = 404
            resp.text = "Not Found"
        return resp

    session.get.side_effect = fake_get
    return session


def _patch_importer(mock_session):
    import threading
    def _init(self, session=None, token=None):
        self.session = mock_session
        self._pom_cache = {}
        self._pom_cache_lock = threading.Lock()
    return patch.object(GitHubManifestImporter, "__init__", _init)


class GitHubExcelImporterAPITests(TestCase):
    def test_import_github_endpoint_and_vex_bench_isolation(self):
        # Seed an isolated VEX-Bench project
        bench_proj = Project.objects.create(
            ecosystem="MAVEN",
            project_type="GITHUB",
            project_name="prestodb/presto [CVE-2024-47535]",
            source_type="VEX_BENCH",
            is_benchmark=True,
        )

        mock_session = _mock_github_session()
        with _patch_importer(mock_session):
            client = APIClient()
            resp = client.post(
                "/api/projects/import-github/",
                {"repo_url": "https://github.com/acme/demo-java"},
                format="json",
            )

        assert resp.status_code == 201
        data = resp.json()
        assert data["status"] == "imported"
        assert len(data["projects"]) == 1
        created_id = data["projects"][0]["id"]

        proj = Project.objects.get(id=created_id)
        assert proj.source_type == "GITHUB"
        assert proj.is_benchmark is False
        assert proj.package_count == 2
        assert ProjectPackage.objects.filter(project=proj).count() == 2

        # Explorer listing must exclude VEX-Bench by default
        list_resp = client.get("/api/projects/")
        assert list_resp.status_code == 200
        listed_ids = [p["id"] for p in list_resp.json()["results"]]
        assert created_id in listed_ids
        assert bench_proj.id not in listed_ids

    def test_import_excel_xlsx_batch_dedup_and_malformed(self):
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.append(["repo_url", "notes"])
        ws.append(["https://github.com/acme/demo-java", "valid 1"])
        ws.append(["https://github.com/acme/demo-java", "duplicate in sheet"])
        ws.append(["https://gitlab.com/bad/host", "malformed"])
        ws.append(["https://github.com/acme/demo-py", "valid 2"])

        buf = io.BytesIO()
        wb.save(buf)
        buf.seek(0)

        upload = SimpleUploadedFile(
            "repos.xlsx",
            buf.read(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

        mock_session = _mock_github_session()
        with _patch_importer(mock_session):
            client = APIClient()
            resp = client.post("/api/projects/import-excel/", {"file": upload}, format="multipart")

        assert resp.status_code == 201
        payload = resp.json()
        assert payload["summary"] == {
            "total_rows": 4,
            "imported": 2,
            "skipped_duplicate": 1,
            "failed": 1,
        }
        assert len(payload["results"]) == 4
        assert Project.objects.filter(source_type="GITHUB", is_benchmark=False).count() == 2

    def test_delete_project_and_protect_benchmark(self):
        bench_proj = Project.objects.create(
            ecosystem="MAVEN",
            project_type="GITHUB",
            project_name="apache/pulsar [CVE-2024-51504]",
            source_type="VEX_BENCH",
            is_benchmark=True,
        )
        user_proj = Project.objects.create(
            ecosystem="PYPI",
            project_type="GITHUB",
            project_name="acme/removable-app",
            source_type="GITHUB",
            is_benchmark=False,
        )
        ProjectPackage.objects.create(project=user_proj, package_name="flask", version="2.3.0")

        client = APIClient()
        del_resp = client.delete(f"/api/projects/{user_proj.id}/")
        assert del_resp.status_code == 200
        assert not Project.objects.filter(id=user_proj.id).exists()
        assert ProjectPackage.objects.filter(project_id=user_proj.id).count() == 0

        # Benchmark projects must remain protected
        bench_del = client.delete(f"/api/projects/{bench_proj.id}/")
        assert bench_del.status_code == 403
        assert Project.objects.filter(id=bench_proj.id).exists()

    def test_maven_bom_import_resolution(self):
        root_pom = """<project>
          <groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0.0</version>
          <dependencyManagement><dependencies>
            <dependency>
              <groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId>
              <version>2.17.0</version><type>pom</type><scope>import</scope>
            </dependency>
          </dependencies></dependencyManagement>
        </project>"""
        child_pom = """<project>
          <dependencies>
            <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>
          </dependencies>
        </project>"""
        bom_pom = """<project>
          <dependencyManagement><dependencies>
            <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.17.0</version></dependency>
          </dependencies></dependencyManagement>
        </project>"""

        session = MagicMock()
        def fake_get(url, timeout=20):
            r = MagicMock()
            if url.endswith("/repos/acme/bom-app"):
                r.status_code = 200
                r.json.return_value = {"default_branch": "main"}
            elif "/git/trees/main" in url:
                r.status_code = 200
                r.json.return_value = {"tree": [{"type": "blob", "path": "pom.xml"}, {"type": "blob", "path": "core/pom.xml"}]}
            elif url.endswith("/acme/bom-app/main/pom.xml"):
                r.status_code, r.text = 200, root_pom
            elif url.endswith("/acme/bom-app/main/core/pom.xml"):
                r.status_code, r.text = 200, child_pom
            elif "jackson-bom/2.17.0/jackson-bom-2.17.0.pom" in url:
                r.status_code, r.text = 200, bom_pom
            else:
                r.status_code = 404
            return r
        session.get.side_effect = fake_get

        res = GitHubManifestImporter(session=session).import_repository("https://github.com/acme/bom-app")
        assert res["status"] == "imported"
        proj = res["projects"][0]
        pkg = ProjectPackage.objects.get(project=proj, package_name="com.fasterxml.jackson.core:jackson-databind")
        assert pkg.version == "2.17.0"
