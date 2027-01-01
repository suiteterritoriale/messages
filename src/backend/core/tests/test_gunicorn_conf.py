"""Tests of the configuration of the web server."""

import json
import os
import subprocess
import sys

from django.conf import settings

import pytest

# In its own process: the configuration file may change the interpreter.
PRINT_CONFIG = """
import json
from gunicorn.app.wsgiapp import WSGIApplication
cfg = WSGIApplication().cfg
print(json.dumps([cfg.workers, cfg.threads, cfg.worker_class_str]))
"""


@pytest.mark.parametrize(
    "env,expected",
    [
        ({}, [3, 1, "sync"]),
        ({"WEB_CONCURRENCY": "5", "WEB_THREADS": ""}, [5, 1, "sync"]),
        ({"WEB_THREADS": "4"}, [3, 4, "gthread"]),
    ],
)
def test_processes_and_threads(env, expected):
    """Gunicorn takes both from the environment."""
    ignored = ("WEB_CONCURRENCY", "WEB_THREADS", "GUNICORN_CMD_ARGS")
    inherited = {k: v for k, v in os.environ.items() if k not in ignored}
    process = subprocess.run(
        [
            sys.executable,
            "-c",
            PRINT_CONFIG,
            "-c",
            os.path.join(settings.BASE_DIR, "gunicorn.conf.py"),
            "messages.wsgi:application",
        ],
        env={**inherited, **env},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    assert json.loads(process.stdout) == expected
