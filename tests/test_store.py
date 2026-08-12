"""Tests for keepassify._store.SecretStore and path resolution."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from keepassify import KeePassXCError, SecretStore
from keepassify._store import default_association_path, write_association


def _write_association(path, association):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(association))


def test_fetch_returns_matching_entries(patched_socket, tmp_path):
    association_path = tmp_path / "association.json"
    _write_association(association_path, {"id": "x", "key": "y"})
    patched_socket.entries_by_url["https://a.example"] = [{"login": "FOO", "password": "bar"}]
    patched_socket.entries_by_url["https://b.example"] = [{"name": "BAZ", "password": "qux"}]

    store = SecretStore(urls=["https://a.example", "https://b.example"], association_path=association_path)
    assert store.fetch() == {"FOO": "bar", "BAZ": "qux"}


def test_fetch_is_cached(patched_socket, tmp_path):
    association_path = tmp_path / "association.json"
    _write_association(association_path, {"id": "x", "key": "y"})
    patched_socket.entries_by_url["https://a.example"] = [{"login": "FOO", "password": "bar"}]

    store = SecretStore(urls=["https://a.example"], association_path=association_path)
    first = store.fetch()
    patched_socket.entries_by_url["https://a.example"] = []  # would return nothing if refetched
    second = store.fetch()
    assert first == second == {"FOO": "bar"}


def test_fetch_raises_when_association_file_missing(tmp_path):
    store = SecretStore(urls=["https://a.example"], association_path=tmp_path / "missing.json")
    with pytest.raises(KeePassXCError, match="no KeePassXC association"):
        store.fetch()


def test_inject_does_not_overwrite_existing_env(patched_socket, tmp_path, monkeypatch):
    association_path = tmp_path / "association.json"
    _write_association(association_path, {"id": "x", "key": "y"})
    patched_socket.entries_by_url["https://a.example"] = [{"login": "FOO", "password": "new"}]
    monkeypatch.setenv("FOO", "existing")

    store = SecretStore(urls=["https://a.example"], association_path=association_path)
    added = store.inject()

    assert added == 0
    assert os.environ["FOO"] == "existing"


def test_inject_sets_missing_env_and_counts(patched_socket, tmp_path, monkeypatch):
    association_path = tmp_path / "association.json"
    _write_association(association_path, {"id": "x", "key": "y"})
    patched_socket.entries_by_url["https://a.example"] = [{"login": "FOO", "password": "new"}]
    monkeypatch.delenv("FOO", raising=False)

    store = SecretStore(urls=["https://a.example"], association_path=association_path)
    added = store.inject()

    assert added == 1
    assert os.environ["FOO"] == "new"


def test_inject_skips_when_ci_env_set(patched_socket, tmp_path, monkeypatch):
    association_path = tmp_path / "association.json"  # deliberately not written
    monkeypatch.setenv("CI", "true")

    store = SecretStore(urls=["https://a.example"], association_path=association_path)
    assert store.inject() == 0
    assert store.fetch() == {}


def test_inject_does_not_skip_ci_when_disabled(tmp_path, monkeypatch):
    monkeypatch.setenv("CI", "true")
    store = SecretStore(urls=["https://a.example"], association_path=tmp_path / "missing.json", skip_in_ci=False)
    with pytest.raises(KeePassXCError):
        store.fetch()  # proves it actually tried, instead of short-circuiting


def test_default_association_path_uses_xdg_config_home(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "/config")
    assert str(default_association_path()) == "/config/keepassxc-secrets/association.json"


def test_default_association_path_falls_back_to_home(monkeypatch, tmp_path):
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert default_association_path() == tmp_path / ".config" / "keepassxc-secrets" / "association.json"


def test_default_association_path_uses_appdata_on_windows(monkeypatch):
    monkeypatch.setattr("sys.platform", "win32")
    monkeypatch.setenv("APPDATA", r"C:\Users\alice\AppData\Roaming")
    monkeypatch.setenv("XDG_CONFIG_HOME", "/should/be/ignored/on/windows")
    path = default_association_path()
    assert str(path) == str(Path(r"C:\Users\alice\AppData\Roaming") / "keepassxc-secrets" / "association.json")


def test_default_association_path_falls_back_to_home_on_windows_without_appdata(monkeypatch, tmp_path):
    monkeypatch.setattr("sys.platform", "win32")
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert default_association_path() == tmp_path / "keepassxc-secrets" / "association.json"


def test_secrets_home_env_overrides_xdg_config_home(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "/config")
    monkeypatch.setenv("KEEPASSXC_SECRETS_HOME", "/custom-secrets-dir")
    assert str(default_association_path()) == "/custom-secrets-dir/association.json"


def test_association_path_env_overrides_everything(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "/config")
    monkeypatch.setenv("KEEPASSXC_SECRETS_HOME", "/custom-secrets-dir")
    monkeypatch.setenv("KEEPASSIFY_ASSOCIATION_PATH", "/explicit/path.json")
    assert str(default_association_path()) == "/explicit/path.json"


def test_explicit_association_path_arg_wins_over_env(monkeypatch, tmp_path):
    monkeypatch.setenv("KEEPASSIFY_ASSOCIATION_PATH", "/explicit/path.json")
    store = SecretStore(urls=["https://a.example"], association_path=tmp_path / "override.json")
    assert store.association_path == tmp_path / "override.json"


def test_store_associate_delegates_to_client(patched_socket):
    patched_socket.associate_response = {"id": "paired", "success": "true"}
    store = SecretStore(urls=())
    association = store.associate()
    assert association["id"] == "paired"


def test_write_association_is_never_readable_before_chmod(tmp_path, monkeypatch):
    """The file must be created with 0o600 from the start, not write-then-chmod.

    We simulate a hostile/loose umask (0o022, the common default that would
    otherwise leave a 0o644 file momentarily readable by other users) and
    assert the file is 0o600 the instant it exists.
    """
    if sys.platform == "win32":
        pytest.skip("POSIX permission bits don't apply on Windows")
    path = tmp_path / "association.json"
    original_open = os.open
    modes_seen = []

    def spying_open(file, flags, mode=0o777):
        modes_seen.append(mode)
        return original_open(file, flags, mode)

    monkeypatch.setattr(os, "open", spying_open)
    old_umask = os.umask(0o022)
    try:
        write_association({"id": "x", "key": "y"}, path)
    finally:
        os.umask(old_umask)

    assert modes_seen == [0o600]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_write_association_rerun_overwrites_existing_regular_file(tmp_path):
    path = tmp_path / "association.json"
    write_association({"id": "first", "key": "a"}, path)
    write_association({"id": "second", "key": "b"}, path)

    assert json.loads(path.read_text())["id"] == "second"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_write_association_rejects_preexisting_symlink(tmp_path):
    if sys.platform == "win32":
        pytest.skip("symlink creation requires elevated privileges on Windows")
    target = tmp_path / "outside-target.json"
    target.write_text("do not overwrite me")
    link = tmp_path / "association.json"
    link.symlink_to(target)

    with pytest.raises(OSError):
        write_association({"id": "x", "key": "y"}, link)

    assert target.read_text() == "do not overwrite me"
