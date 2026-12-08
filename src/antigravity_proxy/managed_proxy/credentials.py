import asyncio
import ctypes
import re
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from threading import Lock
from typing import Protocol

import keyring

from antigravity_proxy.managed_proxy.types import PASSWORD_REF, ProxyError

_SERVICE = "AntigravityProxy"
_LEGACY_OWNER = "AntigravityProxy.managed-proxy-legacy-owner"
_injected_legacy_lock = Lock()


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


@contextmanager
def _legacy_lock() -> Iterator[None]:
    if sys.platform == "win32":
        from antigravity_proxy.agy.staging import _current_sid
        from antigravity_proxy.managed_proxy.windows_job import (
            HANDLE,
            U32,
            function,
            system_library,
        )

        kernel = system_library("kernel32")
        mutex = function(kernel, "CreateMutexW", HANDLE, HANDLE, U32, ctypes.c_wchar_p)(
            None, 0, "Global\\AntigravityProxy.ManagedProxyLegacy." + _current_sid()
        )
        if not mutex:
            raise OSError
        try:
            wait = function(kernel, "WaitForSingleObject", U32, HANDLE, U32)
            if wait(mutex, 5000) not in (0, 0x80):  # WAIT_OBJECT_0, WAIT_ABANDONED
                raise OSError
            try:
                yield
            finally:
                function(kernel, "ReleaseMutex", U32, HANDLE)(mutex)
        finally:
            function(kernel, "CloseHandle", U32, HANDLE)(mutex)
    else:
        from jeepney import DBusAddress, new_method_call  # type: ignore[import-not-found,import-untyped]
        from secretstorage import dbus_init  # type: ignore[import-not-found,import-untyped]

        # Scope ownership to the same session bus as the Secret Service backend.
        # D-Bus releases the name when the connection closes or the process dies.
        dbus = DBusAddress(
            "/org/freedesktop/DBus",
            bus_name="org.freedesktop.DBus",
            interface="org.freedesktop.DBus",
        )
        name = "org.antigravityproxy.ManagedProxyLegacy"
        with closing(dbus_init()) as connection:
            deadline = time.monotonic() + 5
            while (remaining := deadline - time.monotonic()) > 0:
                reply = connection.send_and_get_reply(
                    new_method_call(dbus, "RequestName", "su", (name, 4)),
                    timeout=remaining,
                )
                if reply.body == (1,):  # DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER
                    yield
                    return
                if reply.body != (3,):  # DBUS_REQUEST_NAME_REPLY_EXISTS
                    break
                time.sleep(min(0.05, remaining))
            raise OSError


class CredentialStore:
    def __init__(self, backend: KeyringBackend | None = None):
        self._backend = backend

    async def _run[T](
        self, ref: str, installation: str, operation: Callable[[KeyringBackend, str], T]
    ) -> T:
        if ref != PASSWORD_REF or not re.fullmatch(r"[a-f0-9]{32}", installation):
            raise ProxyError("proxy_configuration_error")

        def invoke() -> T:
            backend = self._backend if self._backend is not None else _system_keyring()
            return operation(backend, f"{_SERVICE}.{installation}")

        try:
            return await asyncio.to_thread(invoke)
        except Exception:
            # Never expose messages or tracebacks from external credential backends.
            pass
        raise ProxyError("proxy_secret_unavailable")

    async def get(self, ref: str, installation: str) -> str | None:
        return await self._run(ref, installation, lambda b, s: b.get_password(s, ref))

    async def adopt_legacy(self, ref: str, installation: str) -> str | None:
        def adopt(backend: KeyringBackend, service: str) -> str | None:
            lock = _legacy_lock() if self._backend is None else _injected_legacy_lock
            with lock:
                value = backend.get_password(service, ref)
                owner = backend.get_password(_LEGACY_OWNER, ref)
                if owner is not None and owner != installation:
                    return value
                legacy = backend.get_password(_SERVICE, ref)
                if legacy is None:
                    return value
                # Make the claim durable before copying. Only this installation
                # may finish a move interrupted before the legacy item is deleted.
                if owner is None:
                    backend.set_password(_LEGACY_OWNER, ref, installation)
                if value is None:
                    backend.set_password(service, ref, legacy)
                    value = legacy
                backend.delete_password(_SERVICE, ref)
                return value

        return await self._run(ref, installation, adopt)

    async def set(self, ref: str, installation: str, value: str) -> None:
        await self._run(ref, installation, lambda b, s: b.set_password(s, ref, value))

    async def delete(self, ref: str, installation: str) -> None:
        def delete_if_present(backend: KeyringBackend, service: str) -> None:
            if backend.get_password(service, ref) is not None:
                backend.delete_password(service, ref)

        await self._run(ref, installation, delete_if_present)
