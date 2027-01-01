"""Gunicorn-django settings"""
# pylint: disable=invalid-name

import gc
import os

bind = ["0.0.0.0:8000"]
name = "messages"
python_path = "/app"

# Run
graceful_timeout = 90
timeout = 90
# Platforms such as Heroku and Scalingo set WEB_CONCURRENCY
workers = int(os.environ.get("WEB_CONCURRENCY", "3"))
# Per worker. Above 1, gunicorn uses its "gthread" worker
threads = int(os.environ.get("WEB_THREADS") or 1)

# Load the application once, before the fork, so that the workers share its
# memory. The garbage collector writes to the objects it visits, which would
# copy them into each worker: it stays off until gc.freeze() hides them from it.
preload_app = True
gc.disable()


def when_ready(server):  # pylint: disable=unused-argument
    """Load the views too: Django only imports them at the first request."""
    # pylint: disable-next=import-outside-toplevel
    from django.urls import get_resolver

    _ = get_resolver().url_patterns


def pre_fork(server, worker):  # pylint: disable=unused-argument
    """Hide what is loaded from the garbage collector, before the first fork."""
    if not gc.get_freeze_count():
        gc.collect()
        gc.freeze()


def post_fork(server, worker):  # pylint: disable=unused-argument
    """Turn the garbage collector on in the worker."""
    gc.enable()


# Logging
# Using '-' for the access log file makes gunicorn log accesses to stdout
accesslog = "-"
# Using '-' for the error log file makes gunicorn log errors to stderr
errorlog = "-"
loglevel = "info"
