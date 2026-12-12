"""Create a local ``.env`` from ``.env.example`` with freshly generated secrets.

Usage (from the project root):  py -m config.generate_env

It never overwrites an existing ``.env`` and never prints the secrets.
"""
from __future__ import annotations

import secrets
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    example = PROJECT_ROOT / ".env.example"
    target = PROJECT_ROOT / ".env"
    if target.exists():
        print(f"{target.name} already exists - leaving it untouched.")
        return 0
    if not example.is_file():
        print(".env.example is missing; cannot create .env", file=sys.stderr)
        return 1
    text = example.read_text(encoding="utf-8")
    text = text.replace("JWT_SECRET=CHANGE_ME_JWT_SECRET", f"JWT_SECRET={secrets.token_hex(32)}")
    text = text.replace("HMAC_KEY=CHANGE_ME_HMAC_KEY", f"HMAC_KEY={secrets.token_hex(32)}")
    if "CHANGE_ME" in text:
        print("Unexpected placeholder left in .env.example; fill .env by hand.", file=sys.stderr)
        return 1
    target.write_text(text, encoding="utf-8")
    print("Created .env with new, distinct JWT_SECRET and HMAC_KEY (values not shown).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
