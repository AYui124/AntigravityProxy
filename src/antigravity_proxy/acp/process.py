"""Own one ACP service generation and coordinate its process-backed sessions."""

import asyncio
import base64
import json
import os
import signal
import subprocess
import sys
from asyncio.streams import FlowControlMixin
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import (
    AbstractAsyncContextManager,
    AbstractContextManager,
    AsyncExitStack,
    asynccontextmanager,
    nullcontext,
    suppress,
)
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO

import psutil  # type: ignore[import-untyped]
from acp import PROTOCOL_VERSION, RequestError, connect_to_agent
from acp.client import ClientSideConnection
from acp.schema import (
    AgentCapabilities,
    Implementation,
    SessionConfigOptionBoolean,
    SessionConfigOptionSelect,
    SessionConfigSelectGroup,
    SessionNotification,
)
from pydantic import ValidationError

from antigravity_proxy.acp.client import (
    AcpClient,
    AcpClientContext,
    SessionUpdateTransport,
)
from antigravity_proxy.acp.session import AcpRuntimeError, AcpSession
from antigravity_proxy.agy import commands
from antigravity_proxy.agy.environment import is_proxy_variable
from antigravity_proxy.agy.locator import AgyLocator
from antigravity_proxy.agy.process_registry import hold_cli_launch
from antigravity_proxy.agy.types import AgyInstallation
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.managed_proxy.manager import AgyExecutionLease
from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.services.resources import ResourceError
from antigravity_proxy.services.workspaces import (
    ResolvedWorkspace,
    revalidate_workspace,
)

RPC_TIMEOUT = 5.0
RESTART_DELAYS = (0.1, 0.25, 0.5, 1.0, 2.0)
RESTART_RESET_AFTER = 30.0
type ConfigOptions = list[SessionConfigOptionSelect | SessionConfigOptionBoolean]


@dataclass(frozen=True)
class AcpServiceExit:
    reason: str
    returncode: int | None


@dataclass(frozen=True)
class _Stdio:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    exit_code: Callable[[], int | None]


# Python keeps the host loader environment with proxy settings stripped. Only the
# parent-encoded argv and environment go to the requested command.
_POSIX_DIRECTORY_EXEC = """\
import base64
import json
import os
import posixpath
import signal
import sys

directory, configuration, status = map(int, sys.argv[1:4])
try:
    os.set_inheritable(status, False)
    os.fchdir(directory)
    os.close(directory)
    with os.fdopen(configuration, 'rb') as source:
        payload = json.load(source)
    command = [base64.b64decode(value, validate=True) for value in payload['argv']]
    env = {base64.b64decode(key, validate=True): base64.b64decode(value, validate=True)
           for key, value in payload['env']}
    executable = command[0]
    candidates = (executable,)
    if b'/' not in executable:
        path = env.get(b'PATH', posixpath.defpath.encode('ascii'))
        candidates = (posixpath.join(parent, executable) for parent in path.split(b':'))
    # Python startup can ignore signals that Popen restored before the helper.
    for name in ('SIGPIPE', 'SIGXFZ', 'SIGXFSZ'):
        if (number := getattr(signal, name, None)) is not None:
            signal.signal(number, signal.SIG_DFL)
    os.write(status, b'R')
    for candidate in candidates:
        try:
            os.execve(candidate, command, env)
        except OSError:
            continue
    raise OSError('Could not exec terminal command')
except (OSError, ValueError):
    try:
        os.write(status, b'!')
    finally:
        os._exit(127)
"""


def _encode_posix_value(value: str) -> str:
    return base64.b64encode(os.fsencode(value)).decode("ascii")


def _spawn_posix_at_directory(
    directory: int, argv: tuple[str, ...], env: dict[str, str], stderr: int
) -> tuple[subprocess.Popen[bytes], int]:
    # Packaged Windows builds use CreateProcess. POSIX deployments run Python.
    if getattr(sys, "frozen", False):
        raise OSError("POSIX terminal launch requires a Python interpreter")
    with TemporaryFile("w+b") as source:
        payload = {
            "argv": [_encode_posix_value(value) for value in argv],
            "env": [
                (_encode_posix_value(key), _encode_posix_value(value))
                for key, value in env.items()
            ],
        }
        source.write(json.dumps(payload).encode("ascii"))
        source.seek(0)
        read_fd, write_fd = os.pipe()
        try:
            child = subprocess.Popen(
                (
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    _POSIX_DIRECTORY_EXEC,
                    str(directory),
                    str(source.fileno()),
                    str(write_fd),
                ),
                env={
                    key: value
                    for key, value in os.environ.items()
                    if not is_proxy_variable(key)
                },
                pass_fds=(directory, source.fileno(), write_fd),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr,
                shell=False,
                start_new_session=True,
            )
        except BaseException:
            os.close(read_fd)
            raise
        finally:
            os.close(write_fd)
    return child, read_fd


async def _wait_for_posix_exec(pipe: BinaryIO) -> None:
    reader = asyncio.StreamReader()
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), pipe
    )
    try:
        async with asyncio.timeout(commands.CLEANUP_TIMEOUT):
            if await reader.read(1) != b"R" or await reader.read(1):
                raise OSError("Could not launch ACP terminal")
    finally:
        transport.close()


@asynccontextmanager
async def _open_service(
    argv: tuple[str, ...], *, cwd: Path, env: dict[str, str]
) -> AsyncIterator[_Stdio]:
    async with _open_child(
        argv, cwd=lambda: nullcontext(cwd), env=env, agy_service=True
    ) as child:
        yield child


@asynccontextmanager
async def _open_child(
    argv: tuple[str, ...],
    *,
    cwd: Callable[[], AbstractContextManager[Path | int]],
    env: dict[str, str],
    stderr: int = subprocess.DEVNULL,
    agy_service: bool = False,
) -> AsyncIterator[_Stdio]:
    if sys.platform == "win32":
        async with commands.open_windows_child(
            argv,
            cwd=cwd,
            cli=agy_service,
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=stderr,
        ) as child:
            assert child.stdin is not None and child.stdout is not None
            yield _Stdio(child.stdout, child.stdin, lambda: child.returncode)
        return

    async with AsyncExitStack() as cleanup:
        async with hold_cli_launch() if agy_service else nullcontext():
            status_pipe = None
            with cwd() as directory:
                if isinstance(directory, int):
                    child_process, status_fd = _spawn_posix_at_directory(
                        directory, argv, env, stderr
                    )
                    status_pipe = cleanup.enter_context(
                        open(status_fd, "rb", buffering=0)
                    )
                else:
                    child_process = subprocess.Popen(
                        argv,
                        cwd=directory,
                        env=env,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=stderr,
                        shell=False,
                        start_new_session=True,
                    )
            assert child_process.stdin is not None and child_process.stdout is not None
            tree = commands.DescendantTracker(psutil.Process(child_process.pid))
            watcher = asyncio.create_task(tree.watch())
            await cleanup.enter_async_context(
                commands._reap_posix_on_exit(
                    child_process,
                    tree,
                    lambda pgid: os.killpg(pgid, signal.SIGKILL),
                    commands._group_has_live_members,
                    watcher,
                )
            )
        reader = asyncio.StreamReader()
        loop = asyncio.get_running_loop()
        read_transport = write_transport = None

        def exit_code() -> int | None:
            # The group leader remains unreaped until Task 1's finalizer.
            if child_process.returncode is not None:
                return child_process.returncode
            status = os.waitid(
                os.P_PID, child_process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
            )
            if status is None:
                return None
            return (
                status.si_status
                if status.si_code == os.CLD_EXITED
                else -status.si_status
            )

        try:
            if status_pipe is not None:
                await _wait_for_posix_exec(status_pipe)
            read_transport, _ = await loop.connect_read_pipe(
                lambda: asyncio.StreamReaderProtocol(reader), child_process.stdout
            )
            protocol = FlowControlMixin(loop=loop)
            write_transport, _ = await loop.connect_write_pipe(
                lambda: protocol, child_process.stdin
            )
            writer = asyncio.StreamWriter(write_transport, protocol, reader, loop)
            yield _Stdio(reader, writer, exit_code)
        finally:
            if write_transport is None:
                child_process.stdin.close()
            else:
                write_transport.close()
            if read_transport is None:
                child_process.stdout.close()
            else:
                read_transport.close()


@dataclass
class _SessionCallbacks:
    sessions: dict[str, AcpSession] = field(default_factory=dict)
    loading: set[str] = field(default_factory=set)

    def workspace_for(self, session_id: str) -> ResolvedWorkspace | None:
        session = self.sessions.get(session_id)
        return (
            session.workspace
            if session is not None and session.accepting_callbacks
            else None
        )

    def elicitation(self, session_id: str, question: str) -> bool:
        session = self.sessions.get(session_id)
        return session.elicitation(question) if session is not None else False

    def update(self, notification: SessionNotification) -> None:
        if (session := self.sessions.get(notification.session_id)) is not None:
            session.update(notification)

    def invalid_update(self, session_id: str) -> None:
        if (session := self.sessions.get(session_id)) is not None:
            session.invalid_update()

    def prompt_response(self, session_id: str) -> None:
        if (session := self.sessions.get(session_id)) is not None:
            session.prompt_response()

    def hold_prompt(
        self, session_id: str
    ) -> AbstractAsyncContextManager[Callable[[], bool]]:
        session = self.sessions.get(session_id)
        return (
            session.hold_prompt() if session is not None else nullcontext(lambda: False)
        )

    def disconnect(self, reason: str) -> None:
        for session in self.sessions.values():
            session.disconnect(reason)


@dataclass(frozen=True)
class _Service:
    agent: ClientSideConnection
    capabilities: AgentCapabilities
    callbacks: _SessionCallbacks
    client: AcpClient
    transport: SessionUpdateTransport
    lease: AgyExecutionLease

    def check_lease(self) -> None:
        if self.lease.loss_code:
            raise AcpRuntimeError(self.lease.loss_code)

    async def complete[T](self, operation: Awaitable[T]) -> T:
        try:
            result = await operation
        except (Exception, asyncio.CancelledError):
            if (loss := self.lease.loss_code) is None:
                raise
        else:
            if (loss := self.lease.loss_code) is None:
                return result
        # Leave the RPC exception handler before publishing a lease loss.
        raise AcpRuntimeError(loss)

    @property
    def supports_close(self) -> bool:
        capabilities = self.capabilities.session_capabilities
        return capabilities is not None and capabilities.close is not None


class AcpProcessManager:
    def __init__(
        self,
        installation: AgyInstallation,
        locator: AgyLocator,
        *,
        client_factory: Callable[[AcpClientContext], AcpClient] = AcpClient,
    ):
        if not installation.executable.is_absolute():
            raise ValueError("absolute executable required")
        self._argv = (
            str(installation.executable),
            "acp",
            "--process-per-session",
            "--sandbox",
        )
        self._installation = installation
        self._locator = locator
        self._client_factory = client_factory
        self._supervisor: asyncio.Task[None] | None = None
        self._stopping = False
        self._changed = asyncio.Event()
        self._service: _Service | None = None
        self._failure = "service_unavailable"
        self._workspaces: dict[str, ResolvedWorkspace] = {}
        self.last_exit: AcpServiceExit | None = None

    @property
    def supervising(self) -> bool:
        return self._supervisor is not None and not self._supervisor.done()

    async def start(self) -> None:
        if self._stopping:
            raise AcpRuntimeError("service_stopping")
        if self._supervisor is None or self._supervisor.done():
            self._supervisor = asyncio.create_task(self._supervise())
        await self._ready_service()

    async def stop(self) -> None:
        supervisor = self._supervisor
        if supervisor is None:
            return
        if not self._stopping:
            self._stopping = True
            if self._service is not None:
                self._service.callbacks.disconnect("service_stopped")
            self._changed.set()
            supervisor.cancel()
        try:
            await commands.wait_for_cleanup(
                asyncio.gather(supervisor, return_exceptions=True)
            )
        finally:
            if self._supervisor is supervisor:
                self._supervisor = None
                self._stopping = False

    async def _ready_service(self) -> _Service:
        while True:
            if self._stopping or self._supervisor is None:
                raise AcpRuntimeError("service_unavailable")
            if self._supervisor.done():
                raise AcpRuntimeError(self._failure)
            if (
                self._service is not None
                and not self._service.transport.disconnected.is_set()
            ):
                self._service.check_lease()
                return self._service
            self._changed.clear()
            await self._changed.wait()

    async def _supervise(self) -> None:
        try:
            await self._locator.provider.run("acp", self._restart_loop)
        except DomainError as exc:
            self._failure = exc.code
            self.last_exit = AcpServiceExit(exc.code, None)
        finally:
            self._changed.set()

    async def _restart_loop(self, lease: AgyExecutionLease) -> None:
        retries = 0
        initialized = False
        try:
            while True:
                started_at = asyncio.get_running_loop().time()
                try:
                    await self._serve(lease)
                except AcpRuntimeError as exc:
                    if exc.code == "service_cleanup_failed":
                        returncode = (
                            self.last_exit.returncode if self.last_exit else None
                        )
                        self.last_exit = AcpServiceExit(exc.code, returncode)
                        self._failure = exc.code
                        return
                    if exc.code == "protocol_version" or (
                        not initialized and exc.code != "service_lost"
                    ):
                        self._failure = exc.code
                        return
                else:
                    initialized = True
                    if (
                        asyncio.get_running_loop().time() - started_at
                        >= RESTART_RESET_AFTER
                    ):
                        retries = 0
                if retries == len(RESTART_DELAYS):
                    self._failure = "service_unavailable"
                    return
                await asyncio.sleep(RESTART_DELAYS[retries])
                retries += 1
        finally:
            self._changed.set()

    async def _serve(self, lease: AgyExecutionLease) -> None:
        callbacks = _SessionCallbacks()
        available = False
        returncode = None
        try:
            await self._locator.provider.guard_launch(
                lease,
                self._installation.executable,
                self._installation.identity,
                proof=self._installation.proof,
                windows=self._locator.windows,
            )
            env = self._locator.environment() | lease.environment
            async with _open_service(
                self._argv, cwd=self._locator.paths.cli_home, env=env
            ) as child:
                transport = SessionUpdateTransport(
                    child.reader,
                    child.writer,
                    callbacks.update,
                    callbacks.invalid_update,
                    callbacks.prompt_response,
                    callbacks.hold_prompt,
                )
                client = self._client_factory(
                    AcpClientContext(
                        callbacks.workspace_for, callbacks.elicitation, lease
                    )
                )
                agent = None
                try:
                    agent = connect_to_agent(
                        client,
                        transport,
                        use_unstable_protocol=client.capabilities.elicitation
                        is not None,
                    )
                    try:
                        initialized = await self._rpc(
                            agent.initialize(
                                protocol_version=PROTOCOL_VERSION,
                                client_capabilities=client.capabilities,
                                client_info=Implementation(
                                    name="antigravity-proxy", version="0.1.0"
                                ),
                            ),
                            "service_unavailable",
                        )
                    except AcpRuntimeError as exc:
                        if (
                            exc.code == "service_lost"
                            or child.exit_code() is not None
                            or transport.disconnected.is_set()
                        ):
                            if child.exit_code() is None:
                                await asyncio.sleep(0.02)
                            self.last_exit = AcpServiceExit(
                                "service_lost", child.exit_code()
                            )
                            raise AcpRuntimeError("service_lost") from None
                        raise
                    if initialized.protocol_version != PROTOCOL_VERSION:
                        raise AcpRuntimeError("protocol_version")
                    available = True
                    self._service = _Service(
                        agent,
                        initialized.agent_capabilities or AgentCapabilities(),
                        callbacks,
                        client,
                        transport,
                        lease,
                    )
                    self._changed.set()
                    returncode = await self._wait_for_loss(child, transport)
                finally:
                    self._service = None
                    callbacks.disconnect(
                        lease.loss_code
                        or ("service_stopped" if self._stopping else "service_lost")
                    )
                    if available and not self._stopping:
                        self.last_exit = AcpServiceExit("service_lost", returncode)
                    self._changed.set()
                    try:
                        if agent is not None:
                            with suppress(TimeoutError):
                                async with asyncio.timeout(commands.CLEANUP_TIMEOUT):
                                    await agent.close()
                    finally:
                        await commands.wait_for_cleanup(
                            asyncio.create_task(client.close())
                        )
        except (AcpRuntimeError, ProxyError):
            raise
        except Exception:
            code = "service_cleanup_failed" if available else "service_unavailable"
            raise AcpRuntimeError(code) from None

    @staticmethod
    async def _wait_for_loss(
        child: _Stdio, transport: SessionUpdateTransport
    ) -> int | None:
        while not transport.disconnected.is_set():
            if (code := child.exit_code()) is not None:
                # A worker can retain stdout. Give already-written frames time to drain.
                with suppress(TimeoutError):
                    async with asyncio.timeout(0.1):
                        await transport.disconnected.wait()
                return code
            with suppress(TimeoutError):
                async with asyncio.timeout(0.02):
                    await transport.disconnected.wait()
        if child.exit_code() is None:
            await asyncio.sleep(0.02)  # EOF may precede the child-exit callback.
        return child.exit_code()

    async def create_session(
        self,
        cwd: ResolvedWorkspace,
        model: str | None = None,
        effort: str | None = None,
    ) -> AcpSession:
        service = await self._ready_service()
        return await service.complete(self._create_session(service, cwd, model, effort))

    async def _create_session(
        self,
        service: _Service,
        cwd: ResolvedWorkspace,
        model: str | None,
        effort: str | None,
    ) -> AcpSession:
        path = await self._path(cwd)
        service.check_lease()
        response = await self._rpc(
            service.agent.new_session(cwd=path, mcp_servers=[]), "session_create_failed"
        )
        session_id = response.session_id
        if (
            not session_id
            or session_id in service.callbacks.sessions
            or session_id in service.callbacks.loading
        ):
            raise AcpRuntimeError("invalid_session_id")
        service.callbacks.loading.add(session_id)
        try:
            options = response.config_options or []
            if model is not None:
                options = await self._set_option(
                    service, session_id, options, "model", model
                )
            if effort is not None:
                await self._set_option(
                    service, session_id, options, "thought_level", effort
                )
            return self._register(service, session_id, cwd)
        except BaseException:
            if service.supports_close and not service.lease.revoked:
                closing = asyncio.create_task(
                    self._rpc(
                        service.agent.close_session(session_id=session_id),
                        "session_close_failed",
                    )
                )
                with suppress(AcpRuntimeError):
                    await commands.wait_for_cleanup(closing)
            raise
        finally:
            service.callbacks.loading.remove(session_id)

    async def resume_session(
        self, id: str, *, cwd: ResolvedWorkspace | None = None
    ) -> AcpSession:
        workspace = self._workspaces.get(id, cwd)
        if workspace is None or (cwd is not None and workspace != cwd):
            raise AcpRuntimeError("session_workspace_required")
        service = await self._ready_service()
        return await service.complete(self._resume_session(service, id, workspace))

    async def _resume_session(
        self, service: _Service, id: str, workspace: ResolvedWorkspace
    ) -> AcpSession:
        path = await self._path(workspace)
        service.check_lease()
        if (session := service.callbacks.sessions.get(id)) is not None:
            if session.usable:
                return session
            # The old worker can still be running on this connection.
            raise AcpRuntimeError("session_unavailable")
        if id in service.callbacks.loading:
            raise AcpRuntimeError("session_busy")
        service.callbacks.loading.add(id)
        try:
            session_capabilities = service.capabilities.session_capabilities
            if (
                session_capabilities is not None
                and session_capabilities.resume is not None
            ):
                await self._rpc(
                    service.agent.resume_session(
                        session_id=id, cwd=path, mcp_servers=[]
                    ),
                    "session_resume_failed",
                )
            elif service.capabilities.load_session:
                await self._rpc(
                    service.agent.load_session(session_id=id, cwd=path, mcp_servers=[]),
                    "session_resume_failed",
                )
            else:
                raise AcpRuntimeError("session_resume_unsupported")
            return self._register(service, id, workspace)
        finally:
            service.callbacks.loading.remove(id)

    def _register(
        self, service: _Service, session_id: str, cwd: ResolvedWorkspace
    ) -> AcpSession:
        service.check_lease()
        if self._service is not service or service.transport.disconnected.is_set():
            raise AcpRuntimeError("service_lost")

        async def retire(close_remote: bool) -> None:
            current = self._service
            if service.callbacks.sessions.get(session_id) is not session:
                return
            del service.callbacks.sessions[session_id]
            service.callbacks.loading.add(session_id)
            if (
                current is None
                or current is service
                or session_id not in current.callbacks.sessions
            ):
                self._workspaces.pop(session_id, None)
            try:
                try:
                    await service.client.release_session(session_id)
                finally:
                    if (
                        close_remote
                        and self._service is service
                        and not service.lease.revoked
                    ):
                        await self._rpc(
                            service.agent.close_session(session_id=session_id),
                            "session_close_failed",
                        )
            finally:
                service.callbacks.loading.remove(session_id)

        session = AcpSession(
            session_id,
            cwd,
            service.agent,
            supports_close=service.supports_close,
            on_retire=retire,
        )
        service.callbacks.sessions[session_id] = session
        self._workspaces[session_id] = cwd
        return session

    @staticmethod
    async def _path(workspace: ResolvedWorkspace) -> str:
        try:
            return str(await asyncio.to_thread(revalidate_workspace, workspace))
        except ResourceError:
            raise AcpRuntimeError("invalid_workspace") from None

    async def _set_option(
        self,
        service: _Service,
        session_id: str,
        options: ConfigOptions,
        category: str,
        value: str,
    ) -> ConfigOptions:
        service.check_lease()
        keys = {"model"} if category == "model" else {"effort", "thought_level"}
        code = "model_unavailable" if category == "model" else "effort_unavailable"
        candidates = [
            option
            for option in options
            if isinstance(option, SessionConfigOptionSelect)
            and (
                option.category == category
                or (option.category is None and option.id in keys)
            )
        ]
        if len(candidates) != 1:
            raise AcpRuntimeError(code)
        option = candidates[0]
        if option.current_value == value:
            return options
        values = {
            choice.value
            for item in option.options
            for choice in (
                item.options if isinstance(item, SessionConfigSelectGroup) else (item,)
            )
        }
        if value not in values:
            raise AcpRuntimeError(code)
        response = await self._rpc(
            service.agent.set_config_option(
                config_id=option.id, session_id=session_id, value=value
            ),
            code,
        )
        if not any(
            isinstance(updated, SessionConfigOptionSelect)
            and updated.id == option.id
            and updated.current_value == value
            for updated in response.config_options
        ):
            raise AcpRuntimeError(code)
        return response.config_options

    @staticmethod
    async def _rpc[T](result: Awaitable[T], code: str) -> T:
        try:
            async with asyncio.timeout(RPC_TIMEOUT):
                return await result
        except (RequestError, TimeoutError, ValidationError):
            pass
        except OSError:
            code = "service_lost"
        raise AcpRuntimeError(code)
