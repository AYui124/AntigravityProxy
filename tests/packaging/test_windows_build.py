import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest
from test_managed_proxy_frozen import run_windows_script, stage_archive_fixture

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell build")
@pytest.mark.parametrize("stale_venv", [False, True])
def test_build_tests_and_freezes_with_the_environment_uv_synced(tmp_path, stale_venv):
    uv = shutil.which("uv")
    if not uv:
        pytest.skip("the Windows build requires uv")
    project = tmp_path / "build fixture"
    scripts = project / "packaging/windows"
    scripts.mkdir(parents=True)
    build = scripts / "build.ps1"
    shutil.copyfile(ROOT / "packaging/windows/build.ps1", build)
    shutil.copyfile(
        ROOT / "packaging/windows/fetch-managed-proxy-assets.ps1",
        scripts / "fetch-managed-proxy-assets.ps1",
    )
    stage_archive_fixture(project)
    (project / "web").mkdir()
    (project / "pyproject.toml").write_text(
        '[project]\nname="fixture"\nversion="0.0.0"\nrequires-python="==3.12.*"\n'
        "[dependency-groups]\nwindows-build=[]\n"
    )
    selected = project / "selected environment"
    env = os.environ | {
        "UV_PROJECT_ENVIRONMENT": str(selected) if stale_venv else selected.name,
        "UV_PYTHON": str(Path(sys.base_prefix) / "python.exe"),
        "UV_CACHE_DIR": str(project / ".uv-cache"),
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
    }
    subprocess.run([uv, "lock", "--offline"], cwd=project, env=env, check=True)
    if stale_venv:
        venv.EnvBuilder().create(project / ".venv")
    # Exercise real uv and interpreter selection without building a release in pytest.
    for module in ("pytest", "PyInstaller"):
        (project / f"{module}.py").write_text(
            "import sys\nfrom pathlib import Path\n"
            f"Path('{module}.prefix').write_text(sys.prefix, encoding='utf-8')\n"
        )
    (tmp_path / "npm.cmd").write_text("@exit /b 0\n")
    completed = run_windows_script(build, "-Offline", cwd=tmp_path, env=env, timeout=60)
    assert completed.returncode == 0, completed.stderr
    for module in ("pytest", "PyInstaller"):
        assert (
            Path((project / f"{module}.prefix").read_text(encoding="utf-8")) == selected
        )
