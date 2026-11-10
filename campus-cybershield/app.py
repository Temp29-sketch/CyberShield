"""Campus CyberShield entry point.

    Development:  python app.py
    Production:   APP_ENV=production gunicorn -w 4 --threads 4 "app:app"   (see README.md)

Importing this module builds the app (and applies database migrations), so WSGI
servers work exactly as before; misconfiguration fails fast with a clear message.
"""
from __future__ import annotations

import os

from cybershield import create_app
from cybershield.envfile import load_env_file

# Convenience for local runs: read ./.env if it exists. Variables already set in the real environment always win.
load_env_file(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

app = create_app()

if __name__ == "__main__":
    settings = app.extensions["cybershield"].settings
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=settings.debug)
