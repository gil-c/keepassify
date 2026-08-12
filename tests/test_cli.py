"""Tests for the `python -m keepassify` CLI (associate + list subcommands)."""

from __future__ import annotations

import json
import stat
import sys

from keepassify.__main__ import main


def test_cli_associate_writes_file(patched_socket, tmp_path, capsys):
    patched_socket.associate_response = {"id": "cli-app", "success": "true"}
    path = tmp_path / "nested" / "association.json"

    exit_code = main(["associate", "--path", str(path), "--timeout", "2"])

    assert exit_code == 0
    written = json.loads(path.read_text())
    assert written["id"] == "cli-app"
    assert "key" in written
    out = capsys.readouterr().out
    assert "Associated as 'cli-app'" in out
    assert str(path) in out


def test_cli_associate_restricts_file_permissions(patched_socket, tmp_path):
    if sys.platform == "win32":
        return  # POSIX permission bits don't apply on Windows
    patched_socket.associate_response = {"id": "cli-app", "success": "true"}
    path = tmp_path / "association.json"

    main(["associate", "--path", str(path), "--timeout", "2"])

    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def test_cli_associate_reports_error(patched_socket, tmp_path, capsys):
    patched_socket.associate_response = {"success": "false"}
    path = tmp_path / "association.json"

    exit_code = main(["associate", "--path", str(path), "--timeout", "2"])

    assert exit_code == 1
    assert not path.exists()
    assert "error:" in capsys.readouterr().err


def test_cli_list_prints_entry_names_and_lengths(patched_socket, tmp_path, capsys):
    path = tmp_path / "association.json"
    path.write_text(json.dumps({"id": "x", "key": "y"}))
    patched_socket.entries_by_url["https://a.example"] = [{"login": "FOO", "password": "12345"}]

    exit_code = main(["list", "--url", "https://a.example", "--path", str(path), "--timeout", "2"])

    assert exit_code == 0
    out = capsys.readouterr().out
    assert "FOO (5 chars)" in out
    assert "12345" not in out


def test_cli_list_reports_error_on_missing_association(tmp_path, capsys):
    path = tmp_path / "missing.json"

    exit_code = main(["list", "--url", "https://a.example", "--path", str(path), "--timeout", "2"])

    assert exit_code == 1
    assert "error:" in capsys.readouterr().err
