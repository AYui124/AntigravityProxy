from pathlib import Path

import pytest
from sqlalchemy import select

from antigravity_proxy.db.models import CliInstallation

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("platform", ["win32", "linux", "darwin"])
async def test_candidate_order_and_stale_absolute_snapshot(
    runtime, platform, monkeypatch
):
    r = runtime
    monkeypatch.chdir(r.root)
    locator, _ = r.manager(platform)
    name = "agy.exe" if platform == "win32" else "agy"
    default = (
        r.root / "local/agy/bin"
        if platform == "win32"
        else r.root / "operator/.local/bin"
    ) / name
    managed = locator.managed_executable
    search = r.root / "search" / name
    explicit = Path("custom") / name
    for path in (default, search, managed, explicit):
        r.binary(path)
    found = await locator.discover(explicit)
    assert found.executable == explicit.resolve()
    assert found.version == "1.2.3"
    async with r.sessions() as session:
        saved = (await session.scalars(select(CliInstallation))).one()
        assert saved.executable_path == str(explicit.resolve())
        assert (saved.version, saved.status) == ("1.2.3", "ready")
    for expected in (explicit, managed, search, default):
        found = await locator.discover()
        assert found.executable == expected.resolve()
        expected.unlink()
    assert await locator.discover() is None
    assert not r.downloads
    assert all(Path(call[0][0]).is_absolute() for call in r.calls)


@pytest.mark.parametrize(
    ("args", "bad"),
    [
        (("--version",), (1, "agy 1.2.3")),
        (("--version",), (0, "other 1.2.3")),
        (("--version",), (0, "agy 1.2.3\nsecret payload")),
        (("--version",), TimeoutError()),
        (("acp", "--help"), (1, "Usage: agy acp")),
        (("acp", "--help"), (0, "Unknown command: acp")),
        (("acp", "--help"), (0, "Usage: agy [COMMAND]\nCommands: acp")),
    ],
)
async def test_invalid_probe_skips_duplicate_path_and_falls_back(runtime, args, bad):
    locator, _ = runtime.manager()
    invalid = runtime.binary(locator.managed_executable)
    valid = runtime.binary(runtime.root / "search/agy")
    runtime.replies[str(invalid), args] = bad
    found = await locator.discover(invalid)
    assert found.executable == valid
    assert sum(call[0] == (str(invalid), "--version") for call in runtime.calls) == 1
    assert all(0 < call[3] <= 10 for call in runtime.calls)


async def test_relative_database_path_and_directory_are_never_executed(
    runtime, monkeypatch
):
    monkeypatch.chdir(runtime.root)
    runtime.binary(Path("relative/agy"))
    async with runtime.sessions.begin() as db:
        db.add(
            CliInstallation(executable_path="relative/agy", version="1", status="ready")
        )
    locator, _ = runtime.manager()
    assert await locator.discover(runtime.root) is None
    assert not runtime.calls


async def test_windows_does_not_probe_command_wrappers(runtime):
    locator, _ = runtime.manager("win32")
    wrapper = runtime.binary(runtime.root / "agy.cmd")
    assert await locator.discover(wrapper) is None
    assert not runtime.calls


async def test_windows_looks_up_only_discovery_environment_values(runtime):
    from antigravity_proxy.agy.locator import AgyLocator

    class RestrictedEnvironment(dict):
        def __getitem__(self, key):
            if key == "GOOGLE_ACCESS_TOKEN":
                pytest.fail("ambient credential was read")
            return super().__getitem__(key)

        def items(self):
            return ((key, self[key]) for key in self)

    other, _ = runtime.manager("win32")
    locator = AgyLocator(
        runtime.paths,
        other.repository,
        runner=other.runner,
        platform="win32",
        environ=RestrictedEnvironment(
            sYsTeMroOt=str(runtime.root / "system"),
            pAtH=str(runtime.root / "bin"),
            GOOGLE_ACCESS_TOKEN="opaque",
        ),
    )
    binary = runtime.binary(runtime.root / "bin/agy.exe")
    assert (await locator.discover()).executable == binary


async def test_hardlinked_invalid_executable_is_probed_only_once(runtime):
    locator, _ = runtime.manager()
    invalid = runtime.binary(locator.managed_executable)
    alias = runtime.root / "alternate"
    alias.hardlink_to(invalid)
    runtime.replies[("--version",)] = (2, "invalid")
    assert await locator.discover(alias) is None
    assert len(runtime.calls) == 1


async def test_permission_denied_executable_is_skipped(runtime, monkeypatch):
    import os

    locator, _ = runtime.manager()
    candidate = runtime.binary(locator.managed_executable)
    original = os.access

    def can_access(path, mode):
        if path == candidate and mode == os.X_OK:
            return False
        return original(path, mode)

    monkeypatch.setattr(os, "access", can_access)
    assert await locator.discover() is None
    assert runtime.calls == []


async def test_older_valid_persisted_candidate_precedes_managed(runtime):
    locator, _ = runtime.manager()
    old = runtime.binary(runtime.root / "older")
    newest_valid = runtime.binary(runtime.root / "newest-valid")
    runtime.binary(locator.managed_executable)
    async with runtime.sessions.begin() as db:
        for path in (old, newest_valid, runtime.root / "stale", Path("relative")):
            db.add(
                CliInstallation(executable_path=str(path), version="1", status="ready")
            )
            await db.flush()
    assert (await locator.discover()).executable == newest_valid


@pytest.mark.parametrize("relative", [True, False])
async def test_persisted_entrypoint_must_match_recorded_absolute_target(
    runtime, relative
):
    locator, _ = runtime.manager()
    old = runtime.binary(runtime.root / "old")
    other = runtime.binary(runtime.root / "different")
    fallback = runtime.binary(locator.managed_executable)
    async with runtime.sessions.begin() as db:
        db.add(
            CliInstallation(
                executable_path=str(old),
                entrypoint_path="relative" if relative else str(other),
                version="1",
                status="ready",
            )
        )
    assert (await locator.discover()).executable == fallback
    assert all(call[0][0] == str(fallback) for call in runtime.calls)


@pytest.mark.parametrize(
    "key,value",
    [
        (
            "managed_proxy.config",
            {"enabled": True, "upstream_host": "proxy.example", "upstream_port": 1080},
        ),
        ("managed_proxy.route_ownership", {"owned": True}),
        ("managed_proxy.transition", {}),
    ],
)
async def test_unwired_locator_refuses_persisted_managed_state(runtime, key, value):
    from antigravity_proxy.api.errors import DomainError
    from antigravity_proxy.db.models import SystemSetting

    locator, _ = runtime.manager()
    runtime.binary(locator.managed_executable)
    async with runtime.sessions.begin() as db:
        db.add(SystemSetting(key=key, value=value))
    with pytest.raises(DomainError) as error:
        await locator.discover()
    assert error.value.code in {"proxy_configuration_error", "proxy_lost"}
    assert not runtime.calls
