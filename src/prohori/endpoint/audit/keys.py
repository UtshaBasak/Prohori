# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The key that signs audit checkpoints, kept in the operating system's credential store.

**What the signature protects, and what it does not.** A key in the user's credential store
can be read by any program running as that user, an AI agent included. For a log kept by hand
(``--dir``), the signature stops other users and anyone editing a copied log offline from
forging checkpoints; it does not stop a program running as the same user. The installed service
keeps its key in a file only SYSTEM and Administrators can read (:class:`FileKeyStore`), so
there a program running as the user cannot forge checkpoints either. The checkpoint copy in a
second folder and the service's heartbeat are what make wholesale deletion visible (ADR-0063).

The key is never printed: :func:`key_id` gives a short fingerprint to show instead.
"""

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Any, Protocol

#: Where the key lives in the credential store (Windows Credential Manager, macOS Keychain,
#: the Secret Service on Linux).
SERVICE = "prohori-audit"
ACCOUNT = "checkpoint-key"
KEY_BYTES = 32


class KeyStoreError(Exception):
    """The credential store cannot be used (not installed, locked or refused)."""


def key_id(key: bytes) -> str:
    """A short fingerprint of ``key`` that is safe to show and store."""
    return hmac.new(key, b"prohori-audit-key-id", hashlib.sha256).hexdigest()[:12]


def _decode(stored: str) -> bytes:
    try:
        key = base64.b64decode(stored.strip(), validate=True)
    except ValueError:
        msg = "the stored audit key is not valid; it was changed outside Prohori"
        raise KeyStoreError(msg) from None
    if len(key) != KEY_BYTES:
        msg = "the stored audit key has the wrong length; it was changed outside Prohori"
        raise KeyStoreError(msg)
    return key


class KeyStore(Protocol):
    def get(self) -> bytes | None:
        """The key, or ``None`` if none was created yet. Never creates one."""

    def get_or_create(self) -> bytes:
        """The key, created and stored first if there is none."""


class MemoryKeyStore:
    """A key held in memory, for tests and one-off runs."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key

    def get(self) -> bytes | None:
        return self._key

    def get_or_create(self) -> bytes:
        if self._key is None:
            self._key = secrets.token_bytes(KEY_BYTES)
        return self._key


class KeyringKeyStore:
    """The key in the OS credential store, through ``keyring`` (the ``endpoint`` extra)."""

    def __init__(self, service: str = SERVICE, account: str = ACCOUNT) -> None:
        self.service = service
        self.account = account

    def _keyring(self) -> Any:  # noqa: ANN401 - an optional module
        try:
            import keyring
        except ImportError:
            msg = 'the credential store needs the endpoint extra: pip install "prohori[endpoint]"'
            raise KeyStoreError(msg) from None
        return keyring

    def get(self) -> bytes | None:
        keyring = self._keyring()
        try:
            stored = keyring.get_password(self.service, self.account)
        except Exception as exc:  # backends raise their own types
            msg = f"the credential store refused the read: {type(exc).__name__}"
            raise KeyStoreError(msg) from None
        if stored is None:
            return None
        return _decode(stored)

    def get_or_create(self) -> bytes:
        key = self.get()
        if key is not None:
            return key
        key = secrets.token_bytes(KEY_BYTES)
        keyring = self._keyring()
        try:
            keyring.set_password(self.service, self.account, base64.b64encode(key).decode())
        except Exception as exc:  # backends raise their own types
            msg = f"the credential store refused the write: {type(exc).__name__}"
            raise KeyStoreError(msg) from None
        return key


class FileKeyStore:
    """The key in a file, for the installed service.

    The file lives in ``C:\\ProgramData\\Prohori\\keys``, which only SYSTEM and Administrators
    can open; the service locks that folder down before it creates the key, so the key is never
    readable by anyone else, not even for a moment. From an ordinary prompt :meth:`get` reports
    that the key needs an administrator, and ``prohori audit verify`` checks the chain without
    the signatures.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def get(self) -> bytes | None:
        try:
            stored = self.path.read_text(encoding="ascii")
        except FileNotFoundError:
            return None
        except PermissionError:
            msg = "the service's audit key can be read only from an administrator prompt"
            raise KeyStoreError(msg) from None
        except (OSError, UnicodeDecodeError) as exc:
            msg = f"the audit key file cannot be read: {type(exc).__name__}"
            raise KeyStoreError(msg) from None
        return _decode(stored)

    def get_or_create(self) -> bytes:
        key = self.get()
        if key is not None:
            return key
        key = secrets.token_bytes(KEY_BYTES)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except FileExistsError:  # another writer was first: use its key
            return self.get_or_create()
        except OSError as exc:
            msg = f"the audit key file cannot be created: {type(exc).__name__}"
            raise KeyStoreError(msg) from None
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(base64.b64encode(key))
            handle.flush()
            os.fsync(handle.fileno())
        return key
