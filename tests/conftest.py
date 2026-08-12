"""Shared test fixtures: a fake KeePassXC browser-integration server.

Speaks the real NaCl-encrypted protocol (using PyNaCl on both ends) so the
production :class:`keepassify._client.Client` code exercises its actual
encrypt/decrypt/retry logic against something that behaves like the real
KeePassXC socket, without needing KeePassXC itself or macOS.
"""

from __future__ import annotations

import base64
import json
import queue
import threading
from unittest import mock

import pytest
from nacl.public import Box, PrivateKey, PublicKey
from nacl.utils import random as random_bytes


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text)


@pytest.fixture(autouse=True)
def _clear_env(monkeypatch):
    """Ensure ambient env vars (notably CI/GITHUB_ACTIONS on CI runners)
    never leak into these tests, since most of them intentionally exercise
    the "talk to KeePassXC" path that `skip_in_ci` would otherwise
    short-circuit.
    """
    for name in (
        "CI",
        "GITHUB_ACTIONS",
        "KEEPASSIFY_ASSOCIATION_PATH",
        "KEEPASSXC_SECRETS_HOME",
        "XDG_CONFIG_HOME",
    ):
        monkeypatch.delenv(name, raising=False)


class FakeSocket:
    """Stand-in for the AF_UNIX socket, backed by a :class:`FakeServer`."""

    def __init__(self, server: "FakeServer") -> None:
        self._server = server
        self._out: "queue.Queue[bytes]" = queue.Queue()

    def connect(self, address: object) -> None:  # noqa: D401 - matches socket API
        pass

    def sendall(self, data: bytes) -> None:
        self._server.handle(json.loads(data.decode()), self)

    def recv(self, _n: int) -> bytes:
        return self._out.get()

    def close(self) -> None:
        pass

    def push(self, obj: dict) -> None:
        self._out.put(json.dumps(obj).encode())


class FakeServer:
    """A minimal fake KeePassXC browser-integration endpoint."""

    def __init__(self) -> None:
        self.private = PrivateKey.generate()
        self.box: Box | None = None
        self.entries_by_url: dict[str, list[dict]] = {}
        self.lock_remaining = 0  # number of get-logins calls that should report "locked" first
        self.associate_response: dict | None = None  # override for associate() tests

    def handle(self, envelope: dict, sock: FakeSocket) -> None:
        action = envelope.get("action")
        if action == "change-public-keys":
            client_pub = _unb64(envelope["publicKey"])
            self.box = Box(self.private, PublicKey(client_pub))
            sock.push(
                {
                    "action": "change-public-keys",
                    "publicKey": _b64(bytes(self.private.public_key)),
                    "success": "true",
                }
            )
            return

        assert self.box is not None, "handshake must happen before encrypted requests"
        nonce = _unb64(envelope["nonce"])
        message = _unb64(envelope["message"])
        inner = json.loads(self.box.decrypt(message, nonce).decode())
        self._respond(inner, sock)

    def _respond(self, inner: dict, sock: FakeSocket) -> None:
        action = inner["action"]
        if action == "get-logins" and self.lock_remaining > 0:
            self.lock_remaining -= 1
            sock.push({"action": action, "errorCode": "1", "error": "Database is locked!"})
            threading.Timer(0.02, lambda: sock.push({"action": "database-unlocked"})).start()
            return

        if action == "test-associate":
            result: dict = {"success": "true"}
        elif action == "get-logins":
            entries = self.entries_by_url.get(inner["url"], [])
            result = {"count": len(entries), "entries": entries, "success": "true"}
        elif action == "associate":
            result = self.associate_response or {"id": "fake-client", "success": "true"}
        else:
            raise AssertionError(f"unexpected action: {action}")

        reply_nonce = random_bytes(24)
        ciphertext = self.box.encrypt(json.dumps(result).encode(), reply_nonce).ciphertext
        sock.push({"action": action, "message": _b64(ciphertext), "nonce": _b64(reply_nonce)})


@pytest.fixture
def fake_server():
    return FakeServer()


@pytest.fixture
def patched_socket(fake_server, monkeypatch):
    """Patch keepassify._client so `Client()` talks to `fake_server` instead of a real socket."""
    monkeypatch.setattr("keepassify._client.socket_address", lambda: "/tmp/fake-socket")

    def fake_socket_factory(*_args, **_kwargs):
        return FakeSocket(fake_server)

    with mock.patch("keepassify._client.socket.socket", side_effect=fake_socket_factory):
        yield fake_server
