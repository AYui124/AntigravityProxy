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

from antigravity_proxy.managed_proxy.types import PASSWORD_REF, ProxyError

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


def data_dir_fingerprint(data_dir: Path) -> str:
    # Windows resolves existing components to their on-disk spelling. Keeping
    # that spelling also distinguishes genuinely case-sensitive directories.
    try:
        canonical = data_dir.resolve(strict=True)
        return sha256(os.fsencode(canonical)).hexdigest()
    except (OSError, RuntimeError, ValueError):
        pass
    raise ProxyError("proxy_secret_unavailable")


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
    ) -> T:
        if ref != PASSWORD_REF:
            raise ProxyError("proxy_configuration_error")

        def invoke() -> T:
            backend = self._backend if self._backend is not None else _system_keyring()
            service = (
                f"{_SERVICE}.{binding.installation_id}.{binding.data_dir_fingerprint}"
            )
            return operation(backend, service)

        try:
            return await asyncio.to_thread(invoke)
        except Exception:
            # Never expose messages or tracebacks from external credential backends.
            pass
        raise ProxyError("proxy_secret_unavailable")

    async def get(self, ref: str, binding: CredentialBinding) -> str | None:
        return await self._run(ref, binding, lambda b, s: b.get_password(s, ref))

    async def set(self, ref: str, binding: CredentialBinding, value: str) -> None:
        await self._run(ref, binding, lambda b, s: b.set_password(s, ref, value))

    async def delete(self, ref: str, binding: CredentialBinding) -> None:
        def delete_if_present(backend: KeyringBackend, service: str) -> None:
            if backend.get_password(service, ref) is not None:
                backend.delete_password(service, ref)

        await self._run(ref, binding, delete_if_present)
