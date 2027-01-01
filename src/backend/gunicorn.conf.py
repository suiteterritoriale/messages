"""Gunicorn-django settings"""
# pylint: disable=invalid-name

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

# Logging
# Using '-' for the access log file makes gunicorn log accesses to stdout
accesslog = "-"
# Using '-' for the error log file makes gunicorn log errors to stderr
errorlog = "-"
loglevel = "info"
