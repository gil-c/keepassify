"""Tests for the `python -m keepassify associate` CLI."""

from __future__ import annotations

import json

from keepassify.__main__ import main


def test_cli_associate_writes_file(patched_socket, tmp_path, capsys):
    patched_socket.associate_response = {"id": "cli-app", "success": "true"}
    path = tmp_path / "nested" / "association.json"

    exit_code = main(["associate", "--path", str(path), "--timeout", "2"])

    assert exit_code == 0
    written = json.loads(path.read_text())
    assert written["id"] == "cli-app"
    assert "key" in written
    assert "Wrote association" in capsys.readouterr().out


def test_cli_associate_reports_error(patched_socket, tmp_path, capsys):
    patched_socket.associate_response = {"success": "false"}
    path = tmp_path / "association.json"

    exit_code = main(["associate", "--path", str(path), "--timeout", "2"])

    assert exit_code == 1
    assert not path.exists()
    assert "error:" in capsys.readouterr().err
