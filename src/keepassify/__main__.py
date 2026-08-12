"""Command-line interface for keepassify.

Currently provides a single subcommand, ``associate``, which performs the
initial pairing with KeePassXC (prompting the user to approve the
connection in the KeePassXC GUI) and writes the resulting association file.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ._store import SecretStore, default_association_path, write_association
from .errors import KeePassXCError


def _associate(args: argparse.Namespace) -> int:
    path = Path(args.path) if args.path else default_association_path()
    store = SecretStore(urls=(), timeout=args.timeout, association_path=path)
    print("Waiting for approval in KeePassXC...", file=sys.stderr)
    try:
        association = store.associate()
    except KeePassXCError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    written = write_association(association, path)
    print(f"Wrote association to {written}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keepassify", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    associate_parser = subparsers.add_parser(
        "associate",
        help="pair with KeePassXC and write an association file",
    )
    associate_parser.add_argument(
        "--path",
        default=None,
        help="association file path to write (default: resolved via env vars / XDG config)",
    )
    associate_parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="seconds to wait for the user to approve the connection in KeePassXC (default: 60)",
    )
    associate_parser.set_defaults(func=_associate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
