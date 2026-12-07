import asyncio
import json
import os
import stat
import sys

import pytest

from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.paths import AppPaths


def test_runtime_state_and_asset_paths_do_not_overlap(tmp_path):
    paths = AppPaths.from_data_dir(tmp_path)
    managed = {
        paths.managed_proxy_assets,
        paths.managed_proxy_state,
        paths.managed_proxy_runtime,
    }
    assert len(managed) == 3 and all(path.is_relative_to(tmp_path) for path in managed)


@pytest.mark.asyncio
async def test_private_atomic_publish_and_remove_when_helper_is_ready(
    tmp_path, monkeypatch
):
    from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
    from antigravity_proxy.managed_proxy.sing_box import SecretDocument

    root = AppPaths.from_data_dir(tmp_path).managed_proxy_runtime
    files = PrivateRuntimeFiles(root)
    publish = os.replace
    published = []

    def observe_publish(src, dst):
        assert not dst.exists()
        published.append(json.loads(src.read_bytes()))
        if sys.platform != "win32":
            assert stat.S_IMODE(src.stat().st_mode) == 0o600
        publish(src, dst)

    monkeypatch.setattr(os, "replace", observe_publish)
    async with files.write_config(SecretDocument(b'{"password":"private"}')) as path:
        assert published == [{"password": "private"}]
        assert path.parent == root and json.loads(path.read_bytes()) == published[0]
        if sys.platform != "win32":
            assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert not path.exists()


@pytest.mark.asyncio
async def test_cancellation_and_competing_manager_cannot_remove_active_config(tmp_path):
    from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
    from antigravity_proxy.managed_proxy.sing_box import SecretDocument

    root = AppPaths.from_data_dir(tmp_path).managed_proxy_runtime
    files = PrivateRuntimeFiles(root)
    ready = asyncio.get_running_loop().create_future()

    async def launch():
        async with files.write_config(SecretDocument(b"first")) as path:
            ready.set_result(path)
            await asyncio.Event().wait()

    task = asyncio.create_task(launch())
    await asyncio.wait((task, ready), return_when=asyncio.FIRST_COMPLETED)
    if task.done():
        await task
    path = await ready
    try:
        with pytest.raises(ProxyError):
            async with PrivateRuntimeFiles(root).write_config(
                SecretDocument(b"second")
            ):
                pytest.fail("another manager published over a live config")
        assert path.read_bytes() == b"first"
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not path.exists()


@pytest.mark.asyncio
async def test_crash_recovery_removes_only_owned_config_names(tmp_path):
    from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
    from antigravity_proxy.managed_proxy.sing_box import SecretDocument

    root = AppPaths.from_data_dir(tmp_path).managed_proxy_runtime
    files = PrivateRuntimeFiles(root)
    async with files.write_config(SecretDocument(b"{}")) as path:
        pass
    path.write_bytes(b"stale secret")
    (root / "config.pending").write_bytes(b"partial stale secret")
    unrelated = root / "keep.json"
    unrelated.write_bytes(b"other state")
    PrivateRuntimeFiles(root).cleanup_stale()
    assert not path.exists() and not (root / "config.pending").exists()
    assert unrelated.read_bytes() == b"other state"


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "win32", reason="Windows ACL verification")
async def test_windows_inherited_acl_restricted_to_current_user(tmp_path):
    import subprocess

    from antigravity_proxy.agy.staging import _current_sid
    from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
    from antigravity_proxy.managed_proxy.sing_box import SecretDocument

    root = AppPaths.from_data_dir(tmp_path).managed_proxy_runtime
    async with PrivateRuntimeFiles(root).write_config(SecretDocument(b"{}")) as path:
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "$s = [IO.File]::GetAccessControl($env:PINNED_CONFIG); "
            "$t = [System.Security.Principal.SecurityIdentifier]; "
            "$s.GetAccessRules($true,$true,$t) "
            "| ForEach-Object { $_.IdentityReference.Value }"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            env=os.environ | {"PINNED_CONFIG": str(path)},
            check=True,
            capture_output=True,
            text=True,
        )
        assert set(result.stdout.split()) == {_current_sid()}, result.stderr
