#!/usr/bin/env python3
"""Generate separate local benchmark secrets without printing their values."""

from pathlib import Path
import os
import secrets
import sys


ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / ".env.benchmark.example"
DESTINATION = ROOT / ".env.benchmark.local"


def main():
    replacements = {
        "__GENERATE_SECRET_KEY__": secrets.token_urlsafe(48),
        "__GENERATE_JWT_SECRET_KEY__": secrets.token_hex(32),
        "__GENERATE_DB_PASSWORD__": secrets.token_hex(24),
        "__GENERATE_MYSQL_ROOT_PASSWORD__": secrets.token_hex(24),
    }
    try:
        content = TEMPLATE.read_text(encoding="utf-8")
        for marker, value in replacements.items():
            if content.count(marker) != 1:
                raise ValueError("Invalid benchmark environment template")
            content = content.replace(marker, value)

        # Exclusive creation: do not overwrite an environment tied to an existing DB.
        with DESTINATION.open("x", encoding="utf-8", newline="\n") as handle:
            if os.name != "nt":
                os.fchmod(handle.fileno(), 0o600)
            handle.write(content)
    except FileExistsError:
        print("ERROR: .env.benchmark.local already exists; not overwritten.", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("ERROR: benchmark environment creation failed.", file=sys.stderr)
        return 1

    print("Created .env.benchmark.local; credentials are not displayed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
