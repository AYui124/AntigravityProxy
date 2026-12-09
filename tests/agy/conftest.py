import os
from types import SimpleNamespace

import pytest_asyncio

from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import Settings


@pytest_asyncio.fixture
async def runtime(tmp_path):
    from antigravity_proxy.agy.locator import AgyLocator
    from antigravity_proxy.agy.manager import AgyManager
    from antigravity_proxy.agy.repository import InstallationRepository
    from antigravity_proxy.agy.types import CommandResult

    settings = Settings(data_dir=tmp_path / "proxy")
    run_migrations(settings.database_url)
    engine = create_engine(settings)
    sessions = session_factory(engine)
    paths = AppPaths.from_settings(settings)
    state = SimpleNamespace(calls=[], downloads=[], replies={}, hook=None)

    def binary(path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fake executable")
        path.chmod(0o700)
        return path.resolve()

    async def run(argv, *, env, cwd, timeout):
        state.calls.append((argv, env.copy(), cwd, timeout))
        if state.hook:
            await state.hook(argv)
        key = tuple(argv[1:])
        reply = state.replies.get((argv[0], key), state.replies.get(key))
        if isinstance(reply, Exception):
            raise reply
        if reply is None:
            reply = {
                ("--version",): (0, "agy 1.2.3"),
                ("acp", "--help"): (0, "Usage: agy acp [options]"),
                ("models",): (0, '{"models":[{"id":"gemini-3"}]}'),
                ("update",): (0, "updated"),
            }.get(key, (0, "unlabeled-private-text"))
        return CommandResult(*reply)

    async def download(url, destination, *, proxy):
        state.downloads.append((url, destination))
        destination.write_bytes(b"fixture installer")

    def manager(platform="linux", *, explicit=None, downloader=download):
        ambient = {
            "PATH": str(tmp_path / "search"),
            "HOME": str(tmp_path / "operator"),
            "USERPROFILE": str(tmp_path / "operator"),
            "LOCALAPPDATA": str(tmp_path / "local"),
            "SystemRoot": os.environ.get("SystemRoot", str(tmp_path / "windows")),
            "GOOGLE_ACCESS_TOKEN": "sensitive-env-value",
        }
        locator = AgyLocator(
            paths,
            InstallationRepository(sessions),
            platform=platform,
            environ=ambient,
            runner=run,
        )
        return locator, AgyManager(
            locator, explicit_path=explicit, downloader=downloader
        )

    state.manager, state.binary, state.paths = manager, binary, paths
    state.sessions, state.root = sessions, tmp_path
    try:
        yield state
    finally:
        await engine.dispose()
