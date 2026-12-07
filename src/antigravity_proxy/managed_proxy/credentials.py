import asyncio
import sys
from collections.abc import Callable
from typing import Protocol

import keyring

from antigravity_proxy.managed_proxy.types import PASSWORD_REF, ProxyError

_SERVICE = "AntigravityProxy"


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

    async def _run[T](self, ref: str, operation: Callable[[KeyringBackend], T]) -> T:
        if ref != PASSWORD_REF:
            raise ProxyError("proxy_configuration_error")

        def invoke() -> T:
            backend = self._backend if self._backend is not None else _system_keyring()
            return operation(backend)

        try:
            return await asyncio.to_thread(invoke)
        except Exception:
            # Never expose messages or tracebacks from external credential backends.
            pass
        raise ProxyError("proxy_secret_unavailable")

    async def get(self, ref: str) -> str | None:
        return await self._run(ref, lambda b: b.get_password(_SERVICE, ref))

    async def set(self, ref: str, value: str) -> None:
        await self._run(ref, lambda b: b.set_password(_SERVICE, ref, value))

    async def delete(self, ref: str) -> None:
        def delete_if_present(backend: KeyringBackend) -> None:
            if backend.get_password(_SERVICE, ref) is not None:
                backend.delete_password(_SERVICE, ref)

        await self._run(ref, delete_if_present)
