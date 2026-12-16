"""Tests for in-memory GitHubClient."""

from unittest.mock import MagicMock, patch
from apps.reachability_analysis.services.github_client import GitHubClient


def test_parse_repo_coords():
    assert GitHubClient.parse_repo_coords("https://github.com/psf/requests.git") == ("psf", "requests")
    assert GitHubClient.parse_repo_coords("https://github.com/pallets/flask") == ("pallets", "flask")
    assert GitHubClient.parse_repo_coords("django/django") == ("django", "django")
    assert GitHubClient.parse_repo_coords("git@github.com:torvalds/linux.git") == ("torvalds", "linux")
    assert GitHubClient.parse_repo_coords("invalid-string") is None


def test_filter_source_files_pypi():
    client = GitHubClient()
    paths = [
        "requirements.txt",
        "requirements-dev.txt",
        "setup.py",
        "src/app/main.py",
        "src/app/utils.py",
        "tests/test_main.py",
        "docs/conf.py",
        ".venv/lib/site.py",
        "README.md",
    ]
    res = client.filter_source_files(paths, ecosystem="PYPI")
    assert "requirements.txt" in res["manifests"]
    assert "requirements-dev.txt" in res["manifests"]
    assert "setup.py" in res["manifests"]
    assert "src/app/main.py" in res["source_files"]
    assert "src/app/utils.py" in res["source_files"]

    # Tests, docs, venv, readme excluded from source_files
    assert "tests/test_main.py" not in res["source_files"]
    assert "docs/conf.py" not in res["source_files"]
    assert ".venv/lib/site.py" not in res["source_files"]
    assert "README.md" not in res["source_files"]


@patch("requests.Session.get")
def test_get_repo_tree(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "tree": [
            {"path": "app.py", "type": "blob"},
            {"path": "tests", "type": "tree"},
            {"path": "tests/test.py", "type": "blob"},
        ]
    }
    mock_get.return_value = mock_resp

    client = GitHubClient()
    files, err = client.get_repo_tree("testowner", "testrepo")
    assert err is None
    assert files == ["app.py", "tests/test.py"]
