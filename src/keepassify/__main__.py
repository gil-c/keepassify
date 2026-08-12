"""Command-line interface for keepassify.

Provides two subcommands:

``associate``
    Performs the initial pairing with KeePassXC (prompting the user to
    approve the connection in the KeePassXC GUI) and writes the resulting
    association file.

``list``
    Fetches matching entries for one or more URLs and prints their names
    (and value lengths, never the values themselves) — useful for sanity
    checking a pairing without touching ``os.environ``.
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
    print(f"Associated as {association['id']!r}; saved to {written}")
    return 0


def _list(args: argparse.Namespace) -> int:
    path = Path(args.path) if args.path else default_association_path()
    store = SecretStore(urls=args.url, timeout=args.timeout, association_path=path)
    try:
        values = store.fetch()
    except KeePassXCError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not values:
        print("No matching entries found.")
        return 0
    for name, value in sorted(values.items()):
        print(f"{name} ({len(value)} chars)")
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

    list_parser = subparsers.add_parser(
        "list",
        help="list matching KeePassXC entry names (and value lengths) for given URLs",
    )
    list_parser.add_argument(
        "--url",
        dest="url",
        action="append",
        required=True,
        help="entry URL to query; may be repeated for multiple URLs",
    )
    list_parser.add_argument(
        "--path",
        default=None,
        help="association file path to read (default: resolved via env vars / XDG config)",
    )
    list_parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="seconds to wait for KeePassXC to respond (default: 60)",
    )
    list_parser.set_defaults(func=_list)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
