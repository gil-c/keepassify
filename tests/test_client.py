"""Tests for keepassify._client.Client."""

from __future__ import annotations

import sys

import pytest

from keepassify import KeePassXCError
from keepassify._client import SERVER_NAME, Client, socket_address


def test_socket_address_on_darwin_uses_tmpdir(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("TMPDIR", "/tmp/mac-tmp")
    assert socket_address() == f"/tmp/mac-tmp/{SERVER_NAME}"


def test_socket_address_on_linux_uses_xdg_runtime_dir(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    assert socket_address() == f"/run/user/1000/{SERVER_NAME}"


def test_socket_address_on_linux_falls_back_to_tmp(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    assert socket_address() == f"/tmp/{SERVER_NAME}"


def test_socket_address_on_windows_uses_named_pipe(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("USERNAME", "alice")
    assert socket_address() == rf"\\.\pipe\{SERVER_NAME}_alice"


def test_handshake_and_get_logins(patched_socket):
    patched_socket.entries_by_url["https://example.local"] = [
        {"login": "API_KEY", "password": "s3cret"},
    ]
    association = {"id": "test-id", "key": "irrelevant-for-fake-server"}
    with Client(timeout=2) as client:
        client.authenticate(association)
        entries = client.logins("https://example.local", association)
    assert entries == [{"login": "API_KEY", "password": "s3cret"}]


def test_get_logins_retries_after_database_unlocked(patched_socket):
    patched_socket.lock_remaining = 1
    patched_socket.entries_by_url["https://example.local"] = [
        {"login": "TOKEN", "password": "abc123"},
    ]
    association = {"id": "test-id", "key": "irrelevant-for-fake-server"}
    with Client(timeout=2) as client:
        entries = client.logins("https://example.local", association)
    assert entries == [{"login": "TOKEN", "password": "abc123"}]
    assert patched_socket.lock_remaining == 0


def test_associate_returns_id_and_key(patched_socket):
    patched_socket.associate_response = {"id": "my-app", "success": "true"}
    with Client(timeout=2) as client:
        association = client.associate()
    assert association["id"] == "my-app"
    assert "key" in association and association["key"]


def test_associate_raises_without_id(patched_socket):
    patched_socket.associate_response = {"success": "false"}
    with Client(timeout=2) as client:
        with pytest.raises(KeePassXCError, match="did not return an association id"):
            client.associate()
