import asyncio
import os
import sys
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from typing import Protocol
from uuid import uuid4

import keyring
from pydantic import BaseModel, ConfigDict, Field

from antigravity_proxy.db.session import SQLiteIdentityError
from antigravity_proxy.managed_proxy.types import (
    PASSWORD_REF,
    ProxyDatabaseIdentityError,
    ProxyError,
)

_SERVICE = "AntigravityProxy"


class CredentialBinding(BaseModel):
    model_config = ConfigDict(
        strict=True, extra="forbid", frozen=True, hide_input_in_errors=True
    )

    installation_id: str = Field(
        pattern=r"^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$",
        min_length=36,
        max_length=36,
    )
    data_dir_fingerprint: str = Field(
        pattern=r"^[a-f0-9]{64}$", min_length=64, max_length=64
    )

    @classmethod
    def new(cls, fingerprint: str) -> "CredentialBinding":
        return cls(installation_id=str(uuid4()), data_dir_fingerprint=fingerprint)


def data_dir_fingerprint(canonical_data_dir: Path) -> str:
    return sha256(os.fsencode(canonical_data_dir)).hexdigest()


class KeyringBackend(Protocol):
    def get_password(self, service: str, username: str) -> str | None: ...
    def set_password(self, service: str, username: str, password: str) -> None: ...
    def delete_password(self, service: str, username: str) -> None: ...


def _system_keyring() -> KeyringBackend:
    backend = keyring.get_keyring()
    if sys.platform == "win32":
        from keyring.backends.Windows import WinVaultKeyring

        if type(backend) is WinVaultKeyring:
            return backend
    elif sys.platform == "linux":
        from keyring.backends.SecretService import Keyring

        if type(backend) is Keyring:
            return backend
    raise ProxyError("proxy_secret_unavailable")


class CredentialStore:
    def __init__(self, backend: KeyringBackend | None = None):
        self._backend = backend

    async def _run[T](
        self,
        ref: str,
        binding: CredentialBinding,
        operation: Callable[[KeyringBackend, str], T],
        verify: Callable[[], None] | None,
    ) -> T:
        if ref != PASSWORD_REF:
            raise ProxyError("proxy_configuration_error")

        def invoke() -> T:
            backend = self._backend if self._backend is not None else _system_keyring()
            service = (
                f"{_SERVICE}.{binding.installation_id}.{binding.data_dir_fingerprint}"
            )
            if verify is not None:
                verify()
            result = operation(backend, service)
            if verify is not None:
                verify()
            return result

        try:
            return await asyncio.to_thread(invoke)
        except SQLiteIdentityError:
            raise ProxyDatabaseIdentityError() from None
        except Exception:
            # Never expose messages or tracebacks from external credential backends.
            pass
        raise ProxyError("proxy_secret_unavailable")

    async def get(
        self,
        ref: str,
        binding: CredentialBinding,
        *,
        verify: Callable[[], None] | None = None,
    ) -> str | None:
        return await self._run(
            ref, binding, lambda b, s: b.get_password(s, ref), verify
        )

    async def set(
        self,
        ref: str,
        binding: CredentialBinding,
        value: str,
        *,
        verify: Callable[[], None] | None = None,
    ) -> None:
        await self._run(
            ref, binding, lambda b, s: b.set_password(s, ref, value), verify
        )

    async def delete(
        self,
        ref: str,
        binding: CredentialBinding,
        *,
        verify: Callable[[], None] | None = None,
    ) -> None:
        def delete_if_present(backend: KeyringBackend, service: str) -> None:
            if backend.get_password(service, ref) is not None:
                if verify is not None:
                    verify()
                backend.delete_password(service, ref)

        await self._run(ref, binding, delete_if_present, verify)
