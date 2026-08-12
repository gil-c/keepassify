"""Low-level KeePassXC Browser Integration protocol client.

Implements the NaCl-encrypted JSON protocol spoken over a local transport
(a Unix domain socket on macOS/Linux, a named pipe on Windows) by the
`keepassxc-browser <https://github.com/keepassxreboot/keepassxc-browser>`_
proxy that KeePassXC exposes when "Browser Integration" is enabled in its
settings. See the project README for background on the wire format.

This module is intentionally free of any consumer-specific configuration
(no hardcoded URLs, env var names, or association file locations) — those
concerns live in :mod:`keepassify._store`.
"""

from __future__ import annotations

import base64
import json
import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from nacl.public import Box, PrivateKey, PublicKey
from nacl.utils import random as random_bytes

from .errors import KeePassXCError

#: Well-known name of the KeePassXC browser-integration Unix domain socket.
SERVER_NAME = "org.keepassxc.KeePassXC.BrowserServer"

#: Default request timeout, in seconds, used when a client doesn't override it.
DEFAULT_TIMEOUT = 60.0

_DATABASE_LOCKED_ERROR_CODE = "1"
_UNLOCKED_ACTION = "database-unlocked"
_PUSH_ACTIONS = {"database-locked", _UNLOCKED_ACTION}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text)


def socket_address() -> str:
    """Return the address of the KeePassXC browser-integration endpoint.

    - macOS: a Unix domain socket under ``$TMPDIR`` (or ``/tmp``).
    - Linux: a Unix domain socket under ``$XDG_RUNTIME_DIR`` (or ``/tmp``).
    - Windows: a named pipe, ``\\\\.\\pipe\\<SERVER_NAME>_<USERNAME>``.
    """
    if sys.platform == "win32":
        return rf"\\.\pipe\{SERVER_NAME}_{os.environ.get('USERNAME', '')}"
    if sys.platform == "darwin":
        return str(Path(os.environ.get("TMPDIR", "/tmp")) / SERVER_NAME)
    return str(Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / SERVER_NAME)


class Client:
    """A single connection to KeePassXC's browser-integration proxy.

    Use as a context manager. Each instance performs its own NaCl
    handshake on construction, so it corresponds to one authenticated
    session with KeePassXC.
    """

    def __init__(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout
        self._private = PrivateKey.generate()
        self._client_id = _b64(random_bytes(24))
        self._box: Box | None = None
        self._buffer = b""
        self._decoder = json.JSONDecoder()
        self._open()
        try:
            self._handshake()
        except BaseException:
            self._close()
            raise

    def _open(self) -> None:
        address = socket_address()
        try:
            if sys.platform == "win32":
                pipe = open(address, "r+b", buffering=0)
                self._close = pipe.close
                self._write, read = pipe.write, lambda: pipe.read(65536)
            else:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(address)
                self._close = sock.close
                self._write, read = sock.sendall, lambda: sock.recv(65536)
        except OSError as exc:
            raise KeePassXCError(
                f"KeePassXC is not running or browser integration is disabled ({address}: {exc})"
            ) from exc
        # Named pipes have no read timeout of their own, so reads always
        # happen in a daemon thread and the deadline is enforced on the queue.
        self._chunks: queue.Queue[bytes] = queue.Queue()
        threading.Thread(target=self._pump, args=(read,), daemon=True).start()

    def _pump(self, read: Callable[[], bytes]) -> None:
        try:
            while chunk := read():
                self._chunks.put(chunk)
        except OSError:
            pass
        self._chunks.put(b"")

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._close()

    def _next_message(self, deadline: float) -> dict:
        while True:
            try:
                text = self._buffer.decode()
                obj, end = self._decoder.raw_decode(text.lstrip())
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
            else:
                self._buffer = text[len(text) - len(text.lstrip()) + end :].encode()
                return obj
            try:
                chunk = self._chunks.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise KeePassXCError(f"KeePassXC did not reply within {self.timeout}s") from None
            if not chunk:
                raise KeePassXCError("KeePassXC closed the connection")
            self._buffer += chunk

    def _exchange(self, envelope: dict, deadline: float) -> dict:
        self._write(json.dumps(envelope).encode())
        while True:
            reply = self._next_message(deadline)
            if reply.get("action") not in _PUSH_ACTIONS or "message" in reply:
                return reply

    def _handshake(self) -> None:
        reply = self._exchange(
            {
                "action": "change-public-keys",
                "publicKey": _b64(bytes(self._private.public_key)),
                "nonce": _b64(random_bytes(24)),
                "clientID": self._client_id,
            },
            time.monotonic() + self.timeout,
        )
        if "publicKey" not in reply:
            raise KeePassXCError("KeePassXC key exchange was refused")
        self._box = Box(self._private, PublicKey(_unb64(reply["publicKey"])))

    def request(self, message: dict) -> dict:
        """Send an encrypted request and return the decrypted JSON reply.

        Transparently retries once if the database is locked, after waiting
        for the ``database-unlocked`` push notification.
        """
        deadline = time.monotonic() + self.timeout
        reply = self._encrypted_exchange(message, deadline)
        if reply.get("errorCode") == _DATABASE_LOCKED_ERROR_CODE:
            self._await_unlock(deadline)
            reply = self._encrypted_exchange(message, deadline)
        if "error" in reply:
            raise KeePassXCError(
                f"{message['action']} refused [{reply.get('errorCode')}]: {reply['error']}"
            )
        return json.loads(self._box.decrypt(_unb64(reply["message"]), _unb64(reply["nonce"])).decode())

    def _encrypted_exchange(self, message: dict, deadline: float) -> dict:
        nonce = random_bytes(24)
        return self._exchange(
            {
                "action": message["action"],
                "message": _b64(self._box.encrypt(json.dumps(message).encode(), nonce).ciphertext),
                "nonce": _b64(nonce),
                "clientID": self._client_id,
                "triggerUnlock": "true",
            },
            deadline,
        )

    def _await_unlock(self, deadline: float) -> None:
        while True:
            message = self._next_message(deadline)
            if message.get("action") == _UNLOCKED_ACTION and "message" not in message:
                return

    def authenticate(self, association: dict) -> None:
        """Verify that ``association`` (an ``{"id", "key"}`` mapping) is still valid."""
        self.request({"action": "test-associate", "id": association["id"], "key": association["key"]})

    def logins(self, url: str, association: dict) -> list[dict]:
        """Return the KeePassXC entries matching ``url`` for the given association."""
        try:
            reply = self.request(
                {
                    "action": "get-logins",
                    "url": url,
                    "keys": [{"id": association["id"], "key": association["key"]}],
                }
            )
        except KeePassXCError as exc:
            if "[15]" in str(exc):
                return []
            raise
        return reply.get("entries", [])

    def associate(self) -> dict:
        """Pair with KeePassXC, prompting the user to approve the connection.

        Generates a fresh identity keypair, asks KeePassXC to associate it
        (the user must accept a dialog in the KeePassXC GUI), and returns the
        resulting association as ``{"id": <name>, "key": <base64 public key>}``
        — the exact shape expected by :meth:`authenticate` and
        :meth:`logins`, and the shape that should be persisted to an
        association file.
        """
        identity = PrivateKey.generate()
        identity_public_b64 = _b64(bytes(identity.public_key))
        reply = self.request(
            {
                "action": "associate",
                "key": _b64(bytes(self._private.public_key)),
                "idKey": identity_public_b64,
            }
        )
        name = reply.get("id")
        if not name:
            raise KeePassXCError("KeePassXC did not return an association id")
        return {"id": name, "key": identity_public_b64}
