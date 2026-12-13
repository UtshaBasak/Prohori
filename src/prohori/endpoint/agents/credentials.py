# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Keys for MCP servers kept in Windows Credential Manager instead of a settings file
(step 51c, ADR-0086).

``prohori agents fix`` moves a key from a server's ``env`` into the credential store (through
``keyring``, the ``endpoint`` extra; Windows Credential Manager on Windows) and leaves a
reference in its place: ``prohori-credential:NAME``. The agent passes that text to Prohori's MCP
proxy as the variable's value; the proxy looks the key up (:func:`resolve`) and gives the real
value to the server it starts, and to nothing else. A server whose key cannot be found is not
started, and the proxy says which variable is missing, never its value.
"""

import re
from collections.abc import Mapping
from typing import Any, Protocol

#: The credential store entries Prohori writes (``keyring``'s "service").
SERVICE = "Prohori MCP"
#: How a settings file refers to a key in the credential store.
PREFIX = "prohori-credential:"
_NAME = re.compile(r"^[\w .@/-]{1,200}$")


class CredentialError(Exception):
    """A key could not be stored, read or removed (the message never holds the key)."""


class Credentials(Protocol):
    def get(self, name: str) -> str | None:
        """The key stored under ``name``, or ``None``."""

    def set(self, name: str, secret: str) -> None:
        """Store ``secret`` under ``name``."""

    def delete(self, name: str) -> None:
        """Remove ``name`` (nothing happens if it is not there)."""


class MemoryCredentials:
    """A credential store in memory, for tests."""

    def __init__(self) -> None:
        self.stored: dict[str, str] = {}

    def get(self, name: str) -> str | None:
        return self.stored.get(name)

    def set(self, name: str, secret: str) -> None:
        self.stored[name] = secret

    def delete(self, name: str) -> None:
        self.stored.pop(name, None)


class KeyringCredentials:
    """The OS credential store, through ``keyring``."""

    def _keyring(self) -> Any:  # noqa: ANN401 - an optional module
        try:
            import keyring
        except ImportError:
            msg = 'the credential store needs the endpoint extra: pip install "prohori[endpoint]"'
            raise CredentialError(msg) from None
        return keyring

    def get(self, name: str) -> str | None:
        try:
            found = self._keyring().get_password(SERVICE, name)
        except CredentialError:
            raise
        except Exception as error:  # backends raise their own types
            msg = f"the credential store refused the read: {type(error).__name__}"
            raise CredentialError(msg) from None
        return found if isinstance(found, str) else None

    def set(self, name: str, secret: str) -> None:
        try:
            self._keyring().set_password(SERVICE, name, secret)
        except CredentialError:
            raise
        except Exception as error:  # backends raise their own types
            msg = f"the credential store refused the write: {type(error).__name__}"
            raise CredentialError(msg) from None

    def delete(self, name: str) -> None:
        keyring = self._keyring()
        try:
            if keyring.get_password(SERVICE, name) is not None:
                keyring.delete_password(SERVICE, name)
        except Exception as error:  # backends raise their own types
            msg = f"the credential store refused the removal: {type(error).__name__}"
            raise CredentialError(msg) from None


def reference(name: str) -> str:
    """The text a settings file holds instead of the key."""
    return PREFIX + name


def referenced(value: object) -> str | None:
    """The name a value refers to (``prohori-credential:NAME``), or ``None``."""
    if isinstance(value, str) and value.startswith(PREFIX):
        name = value[len(PREFIX) :]
        if _NAME.match(name):
            return name
    return None


def resolve(env: Mapping[str, str], store: Credentials | None = None) -> dict[str, str] | None:
    """``env`` with every reference replaced by its key; ``None`` when nothing refers to the
    store (so ``keyring`` is not even loaded). Raises :class:`CredentialError` naming the
    variables whose key is missing."""
    wanted = {var: name for var, value in env.items() if (name := referenced(value))}
    if not wanted:
        return None
    store = store if store is not None else KeyringCredentials()
    resolved = dict(env)
    missing = []
    for var, name in wanted.items():
        secret = store.get(name)
        if secret is None:
            missing.append(var)
        else:
            resolved[var] = secret
    if missing:
        msg = (
            f"no key in the credential store for {', '.join(sorted(missing))}; "
            "undo the fix (prohori agents fix --list) or put the key back in the settings"
        )
        raise CredentialError(msg)
    return resolved
