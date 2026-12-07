import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import pytest_asyncio

from antigravity_proxy.agy.locator import AgyLocator
from antigravity_proxy.agy.repository import InstallationRepository
from antigravity_proxy.agy.types import AgyInstallation
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.services.workspaces import ResolvedWorkspace
from antigravity_proxy.settings import Settings


@pytest_asyncio.fixture
async def runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from antigravity_proxy.acp import process

    paths = AppPaths.from_data_dir(tmp_path / "proxy-data")
    settings = Settings(data_dir=paths.data_dir)
    run_migrations(settings.database_url)
    engine = create_engine(settings)
    locator = AgyLocator(paths, InstallationRepository(session_factory(engine)))
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    fake = Path(__file__).parents[1] / "fixtures" / "fake_acp_agent.py"
    agent = Path(shutil.copyfile(fake, tmp_path / "fake_acp_agent.py"))
    installation = AgyInstallation(Path(sys.executable).resolve(), "0.0.1")
    open_service = process._open_service

    def spawn(argv, *, cwd, env):
        return open_service(
            (argv[0], "-I", "-B", str(agent), *argv[1:]), cwd=cwd, env=env
        )

    monkeypatch.setattr(process, "_open_service", spawn)
    monkeypatch.setattr(process, "RESTART_DELAYS", (0.01, 0.02, 0.04))
    managers = []

    def manager(**kwargs):
        instance = process.AcpProcessManager(installation, locator, **kwargs)
        managers.append(instance)
        return instance

    yield SimpleNamespace(
        manager=manager,
        home=paths.cli_home,
        workspace=ResolvedWorkspace("workspace-id", "workspace", workspace, workspace),
    )
    for instance in managers:
        await instance.stop()
    await engine.dispose()
