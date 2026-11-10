"""Minimal .env loader (no extra dependency).

Reads KEY=VALUE lines from a file and puts them into the environment WITHOUT overriding variables that are already
set, so real environment settings (systemd, docker, your shell) always win. Supports blank lines, `# comment` lines,
an optional `export ` prefix and single/double quotes around a value. Inline `# comments` after a value are NOT
supported (they would be part of the value), so keep comments on their own lines.
"""
from __future__ import annotations

import os
import re
from typing import MutableMapping

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


def parse_env_text(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def load_env_file(path: str, environ: MutableMapping[str, str] | None = None) -> list[str]:
    """Load `path` into `environ` (default os.environ) without overriding existing variables. Returns the keys set."""
    environ = os.environ if environ is None else environ
    try:
        with open(path, encoding="utf-8") as fh:
            values = parse_env_text(fh.read())
    except OSError:
        return []
    loaded = []
    for key, value in values.items():
        if key not in environ:
            environ[key] = value
            loaded.append(key)
    return loaded
