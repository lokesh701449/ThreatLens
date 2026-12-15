"""Secure CLI procedure to create an initial ADMIN user with zero hardcoded credentials."""

from __future__ import annotations

import argparse
from getpass import getpass
import os
import sys

from backend import db
from backend.auth import hash_password, normalize_username, validate_password_policy


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Bootstrap the initial ThreatLens ADMIN account securely."
    )
    parser.add_argument(
        "--username",
        default=os.getenv("THREATLENS_ADMIN_USERNAME"),
        help="Administrator username (or set THREATLENS_ADMIN_USERNAME).",
    )
    parser.add_argument(
        "--password",
        default=os.getenv("THREATLENS_ADMIN_PASSWORD"),
        help="Administrator password (optional; interactive getpass prompt used when omitted).",
    )
    parser.add_argument(
        "--allow-additional",
        action="store_true",
        help="Allow creating another ADMIN account even if users already exist.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    db.init_db()

    raw_username = args.username or input("Admin username: ").strip()
    try:
        username = normalize_username(raw_username)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    password = args.password
    if not password:
        password = getpass("Admin password (min 12 chars): ")
        confirm = getpass("Confirm admin password: ")
        if password != confirm:
            print("Error: Passwords do not match.", file=sys.stderr)
            return 1

    try:
        validate_password_policy(password, username=username)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    pw_hash = hash_password(password)
    try:
        if args.allow_additional:
            user = db.create_user(
                username=username,
                password_hash=pw_hash,
                role="ADMIN",
            )
        else:
            user = db.bootstrap_first_admin(
                username=username,
                password_hash=pw_hash,
            )
    except (db.BootstrapNotAllowedError, db.UserAlreadyExistsError, db.UserValidationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Created ADMIN user '{user['username']}' (id={user['id']}) in {db.get_db_path()}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
