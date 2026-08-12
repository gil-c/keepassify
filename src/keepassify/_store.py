"""Generic, project-agnostic KeePassXC secret store.

:class:`SecretStore` wraps :class:`keepassify._client.Client` with the
bits every consumer needs but that shouldn't be hardcoded in a shared
library: which entry URLs to query, where the association file lives, and
whether to skip work entirely in CI.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Sequence

from ._client import Client
from .errors import KeePassXCError

#: Env var that, if set, overrides the full path to the association file.
ASSOCIATION_PATH_ENV = "KEEPASSIFY_ASSOCIATION_PATH"

#: Env var that, if set, overrides the *directory* containing the
#: association file (the file itself is always named ``association.json``
#: within that directory). Takes precedence over the ``XDG_CONFIG_HOME``
#: based default, but is overridden by :data:`ASSOCIATION_PATH_ENV`.
SECRETS_HOME_ENV = "KEEPASSXC_SECRETS_HOME"

_ASSOCIATION_FILENAME = "association.json"
_ASSOCIATION_SUBDIR = "keepassxc-secrets"


def _default_config_home() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home()))
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))


def default_association_path() -> Path:
    """Resolve the association file path used when none is given explicitly.

    Resolution order:

    1. ``$KEEPASSIFY_ASSOCIATION_PATH`` — full file path override.
    2. ``$KEEPASSXC_SECRETS_HOME`` — directory override; the file is
       ``<dir>/association.json``.
    3. On Windows: ``%APPDATA%/keepassxc-secrets/association.json`` (or,
       if ``APPDATA`` is unset, ``~/keepassxc-secrets/association.json``).
       Elsewhere: ``$XDG_CONFIG_HOME/keepassxc-secrets/association.json``
       (or ``~/.config/keepassxc-secrets/association.json`` if unset).
    """
    explicit = os.environ.get(ASSOCIATION_PATH_ENV)
    if explicit:
        return Path(explicit)
    secrets_home = os.environ.get(SECRETS_HOME_ENV)
    if secrets_home:
        return Path(secrets_home) / _ASSOCIATION_FILENAME
    return _default_config_home() / _ASSOCIATION_SUBDIR / _ASSOCIATION_FILENAME


class SecretStore:
    """Fetch and inject secrets from KeePassXC entries matching given URLs.

    Args:
        urls: KeePassXC entry URLs to query for matching logins. Required —
            this is inherently specific to the calling project.
        timeout: Per-request timeout, in seconds, passed to the underlying
            :class:`~keepassify._client.Client`.
        association_path: Path to the browser-integration association file
            (as written by ``python -m keepassify associate``). Defaults to
            :func:`default_association_path` when not given.
        skip_in_ci: When true (the default), :meth:`fetch` and :meth:`inject`
            return immediately without contacting KeePassXC if the
            ``CI`` or ``GITHUB_ACTIONS`` environment variables are set.
    """

    def __init__(
        self,
        urls: Sequence[str],
        *,
        timeout: float = 60.0,
        association_path: Path | str | None = None,
        skip_in_ci: bool = True,
    ) -> None:
        self.urls = tuple(urls)
        self.timeout = timeout
        self.association_path = Path(association_path) if association_path else default_association_path()
        self.skip_in_ci = skip_in_ci
        self._cache: dict[str, str] | None = None

    def _in_ci(self) -> bool:
        return bool(os.environ.get("GITHUB_ACTIONS") or os.environ.get("CI"))

    def _load_association(self) -> dict:
        try:
            return json.loads(self.association_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KeePassXCError(f"no KeePassXC association at {self.association_path}") from exc

    def fetch(self) -> dict[str, str]:
        """Return all matching KeePassXC entries as a ``{name: password}`` dict.

        Results are cached on this instance after the first successful
        call; subsequent calls return the cached values without contacting
        KeePassXC again.
        """
        if self.skip_in_ci and self._in_ci():
            return {}
        if self._cache is None:
            self._cache = self._fetch_secrets()
        return dict(self._cache)

    def _fetch_secrets(self) -> dict[str, str]:
        association = self._load_association()
        values: dict[str, str] = {}
        with Client(timeout=self.timeout) as client:
            client.authenticate(association)
            for url in self.urls:
                for entry in client.logins(url, association):
                    name = (entry.get("login") or entry.get("name") or "").strip()
                    if name and entry.get("password"):
                        values[name] = entry["password"]
        return values

    def inject(self, names: list[str] | None = None) -> int:
        """Set requested KeePassXC values into ``os.environ``.

        Existing environment variables are never overwritten. Returns the
        number of variables actually set.
        """
        if self.skip_in_ci and self._in_ci():
            return 0
        values = self.fetch()
        selected = values.items() if names is None else ((name, values[name]) for name in names if name in values)
        added = 0
        for name, value in selected:
            if name not in os.environ:
                os.environ[name] = value
                added += 1
        return added

    def associate(self) -> dict:
        """Pair with KeePassXC and return the resulting association dict.

        Prompts the user to approve the connection in the KeePassXC GUI.
        Does not write the association file itself — see
        ``python -m keepassify associate`` (or call :func:`write_association`)
        to persist the result.
        """
        with Client(timeout=self.timeout) as client:
            return client.associate()


def write_association(association: dict, path: Path | str) -> Path:
    """Write ``association`` (an ``{"id", "key"}`` mapping) to ``path`` as JSON.

    Creates parent directories as needed and creates the file atomically
    with owner-only permissions (``0o600``) from the moment it exists —
    never write-then-chmod, since that leaves a window where the file (which
    grants access to the paired KeePassXC database) is readable under the
    process umask. The file is created with ``O_EXCL`` so a pre-planted
    symlink at ``path`` is rejected rather than followed; re-running
    ``associate`` against an existing *regular* file replaces it in place
    (the existing file, if any, is unlinked first only when it is a regular
    file, never a symlink or other special file). Returns the resolved path.
    """
    resolved = Path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(association, indent=2) + "\n"

    def _create() -> int:
        return os.open(str(resolved), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)

    try:
        fd = _create()
    except FileExistsError:
        # Only replace a pre-existing *regular* file (e.g. re-running
        # `associate`). Never follow/replace a symlink or other special
        # file planted at this path.
        if resolved.is_symlink() or not resolved.is_file():
            raise
        resolved.unlink()
        fd = _create()

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
    except BaseException:
        resolved.unlink(missing_ok=True)
        raise
    return resolved
