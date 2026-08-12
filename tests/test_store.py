"""Tests for keepassify._store.SecretStore and path resolution."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from keepassify import KeePassXCError, SecretStore
from keepassify._store import default_association_path


@pytest.fixture(autouse=True)
def _clear_ci_env(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("KEEPASSIFY_ASSOCIATION_PATH", raising=False)
    monkeypatch.delenv("KEEPASSXC_SECRETS_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)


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
