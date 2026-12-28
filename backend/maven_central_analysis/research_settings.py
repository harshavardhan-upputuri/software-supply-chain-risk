"""Private database for the Maven Central CLI. Never use the web application's DB."""
from config.settings import *  # noqa: F403
from pathlib import Path

GRAPH_DB = Path(__file__).resolve().parent.parent / ".validation-cache/maven-central/graphs.sqlite3"
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": GRAPH_DB}}

