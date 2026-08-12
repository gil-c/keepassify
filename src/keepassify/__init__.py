"""keepassify: a generic KeePassXC Browser Integration bridge.

Fetch secrets stored in a KeePassXC database over the same encrypted
Unix-socket protocol used by browser extensions, and optionally inject
them into ``os.environ``.

Quick start::

    from keepassify import SecretStore

    store = SecretStore(urls=["https://example.local"])
    store.inject()  # sets missing env vars from matching KeePassXC entries

See the project README for the initial pairing step
(``python -m keepassify associate``) and the association file format.
"""

from __future__ import annotations

from ._client import Client
from ._store import (
    ASSOCIATION_PATH_ENV,
    SECRETS_HOME_ENV,
    SecretStore,
    default_association_path,
    write_association,
)
from .errors import KeePassXCError

__version__ = "0.1.0"

__all__ = [
    "SecretStore",
    "KeePassXCError",
    "Client",
    "default_association_path",
    "write_association",
    "ASSOCIATION_PATH_ENV",
    "SECRETS_HOME_ENV",
    "__version__",
]
