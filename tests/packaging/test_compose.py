import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy/docker"
APP_DATA = "/srv/antigravity-proxy/data"
CLI_HOME = f"{APP_DATA}/cli-home"


def artifact(path: Path) -> str:
    assert path.is_file(), f"Missing deployment artifact: {path.relative_to(ROOT)}"
    return path.read_text(encoding="utf-8")


def test_image_builds_frontend_and_only_copies_allowlisted_inputs():
    image = artifact(ROOT / "Dockerfile").replace("\\\n", " ")
    assert "RUN npm ci" in image and "RUN npm run build" in image
    assert "uv sync --locked --no-dev" in image
    assert re.search(r"(?m)^COPY --from=frontend /build/web/dist ", image)
    copies = re.findall(r"(?m)^(?:ADD|COPY) (.+)", image)
    assert copies and all(not line.startswith(". ") for line in copies)
    assert all(not re.search(r"(?:^|[ /])agy(?:[ /]|$)", line) for line in copies)
    ignore = artifact(ROOT / ".dockerignore").splitlines()
    assert ignore[0] == "**"
    assert not any(line in ignore for line in ("!web/**", "!deploy/**", "!**"))
    assert "!web/src/**/*.ts" in ignore and "!web/src/**/*.tsx" in ignore


def test_final_image_and_compose_run_with_nonroot_readonly_filesystem():
    image = artifact(ROOT / "Dockerfile")
    runtime = image[image.rindex("\nFROM ") :]
    assert re.findall(r"(?m)^USER (\S+)$", runtime) == ["1000:1000"]
    compose = artifact(ROOT / "compose.yml")
    assert 'user: "1000:1000"' in compose and "read_only: true" in compose
    assert "init: true" in compose and "cap_drop: [ALL]" in compose
    assert "privileged:" not in compose and "/dev/net/tun" not in compose


def test_persistent_mounts_preserve_app_cli_binary_and_keyring_paths():
    compose = artifact(ROOT / "compose.yml")
    mounts = {
        "proxy-data": APP_DATA,
        "managed-agy": f"{CLI_HOME}/.local/bin",
        "cli-home": CLI_HOME,
        "keyring": f"{CLI_HOME}/.local/share/keyrings",
    }
    volumes = compose.rsplit("\nvolumes:\n", 1)[-1]
    for name, path in mounts.items():
        assert re.search(rf"(?m)^\s+- {name}:{re.escape(path)}$", compose)
        assert f"  {name}:" in volumes
    assert f"{CLI_HOME}/.run:uid=1000,gid=1000,mode=0700" in compose
    image = artifact(ROOT / "Dockerfile")
    assert f"ANTIGRAVITY_PROXY_DATA_DIR={APP_DATA}" in image
    assert f"DBUS_SESSION_BUS_ADDRESS=unix:path={CLI_HOME}/.run/bus" in image


def test_workspace_requires_an_existing_explicit_host_bind():
    compose = artifact(ROOT / "compose.yml")
    assert "- type: bind" in compose
    assert "${ANTIGRAVITY_WORKSPACE_DIR:?" in compose
    assert "target: /workspaces" in compose
    assert "create_host_path: false" in compose


def test_unlock_is_file_backed_and_health_command_has_no_secret():
    compose = artifact(ROOT / "compose.yml")
    assert "secrets: [keyring_unlock]" in compose
    assert 'file: "${AGY_KEYRING_SECRET_FILE:?' in compose
    health = compose.split("    healthcheck:\n", 1)[1].split("\n\n", 1)[0]
    assert (
        'test: ["CMD", "python", "/opt/antigravity-proxy/deploy/docker/healthcheck.py"]'
        in health
    )
    environment = compose.split("    environment:\n", 1)[1].split("    ports:", 1)[0]
    assert environment.strip() == (
        'ANTIGRAVITY_PROXY_TRUSTED_PROXIES: "${ANTIGRAVITY_PROXY_TRUSTED_PROXIES:-[]}"'
    )
    entrypoint = artifact(DEPLOY / "entrypoint.sh")
    assert "secret=/run/secrets/keyring_unlock" in entrypoint
    assert '< "$secret"' in entrypoint
    assert entrypoint.index("dbus-daemon --session") < entrypoint.index(
        "gnome-keyring-daemon --unlock"
    )
    assert entrypoint.index("unlocked || fail") < entrypoint.index('exec "$@"')


def load_module(name: str):
    path = DEPLOY / f"{name}.py"
    artifact(path)
    spec = importlib.util.spec_from_file_location(f"docker_{name}", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("response", "locked", "expected"),
    [(200, False, 0), (503, False, 1), (200, True, 1)],
)
def test_health_requires_loopback_http_success_and_unlocked_collection(
    monkeypatch, tmp_path, capsys, response, locked, expected
):
    health = load_module("healthcheck")

    class Liveness(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(response if self.path == "/health/live" else 404)
            self.end_headers()

        def log_message(self, *_):
            pass

    check = tmp_path / "keyring-check.py"
    check.write_text(f"raise SystemExit({int(locked)})", encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Liveness)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        monkeypatch.setattr(health, "PORT", server.server_port)
        monkeypatch.setattr(health, "KEYRING_CHECK", (sys.executable, str(check)))
        assert health.main() == expected
        assert capsys.readouterr() == ("", "")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def docker_admin_client(monkeypatch, tmp_path, capsys):
    asgi = load_module("asgi")
    dist = tmp_path / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text("<html>Admin SPA</html>", encoding="utf-8")
    (assets / "app.js").write_text("export {};", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("outside asset path", encoding="utf-8")
    try:
        (assets / "escape.txt").symlink_to(tmp_path / "outside.txt")
    except OSError:
        pass  # Traversal is tested below on every host, including unprivileged Windows.
    monkeypatch.setattr(asgi, "DIST", dist)
    monkeypatch.setenv("ANTIGRAVITY_PROXY_DATA_DIR", str(tmp_path / "data"))

    with TestClient(asgi.create_app()) as client:
        capsys.readouterr()  # Keep the ephemeral test setup token out of failures.
        yield client


def test_admin_spa_history_and_asset_mount_preserve_api_and_file_boundaries(
    docker_admin_client,
):
    for path in ("/admin", "/admin/settings", "/admin/deep/link", "/admin/api-status"):
        assert docker_admin_client.get(path).text == "<html>Admin SPA</html>"
    assert docker_admin_client.get("/assets/app.js").text == "export {};"
    assert docker_admin_client.get("/health/live").json() == {"status": "ok"}
    assert docker_admin_client.get("/admin/api/auth/session").status_code == 401
    for path in (
        "/admin/api",
        "/admin/api/",
        "/admin/api/unknown",
        "/admin/%61pi/unknown",
        "/assets/escape.txt",
        "/assets/%2e%2e/%2e%2e/outside.txt",
        "/outside.txt",
    ):
        assert docker_admin_client.get(path).status_code == 404


def test_admin_api_keeps_trailing_slash_redirect(docker_admin_client):
    response = docker_admin_client.get(
        "/admin/api/auth/session/", follow_redirects=False
    )
    assert response.status_code == 307
    assert response.headers["location"] == "http://testserver/admin/api/auth/session"


def test_admin_api_keeps_method_not_allowed_response(docker_admin_client):
    response = docker_admin_client.get("/admin/api/auth/login")
    assert response.status_code == 405
    assert response.headers["allow"] == "POST"


def test_shell_entrypoint_parses():
    entrypoint = DEPLOY / "entrypoint.sh"
    artifact(entrypoint)
    shell = shutil.which("sh")
    if shell is None and (git := shutil.which("git")):
        candidate = Path(git).resolve().parents[1] / "bin/sh.exe"
        if candidate.exists():
            shell = str(candidate)
    if shell is None:
        pytest.skip("POSIX shell unavailable")
    subprocess.run([shell, "-n", entrypoint.as_posix()], check=True, timeout=5)


@pytest.fixture
def native_compose(tmp_path):
    if os.environ.get("ANTIGRAVITY_DOCKER_INTEGRATION") != "1":
        pytest.skip("opt-in Linux Docker and Compose integration")
    assert sys.platform == "linux" and shutil.which("docker")
    assert os.geteuid() == 1000, "Use host UID 1000 with standard Docker UID mapping."
    project = f"agy-task8-{uuid.uuid4().hex[:12]}"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    unlock = tmp_path / "unlock"
    fd = os.open(unlock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "w") as stream:
        stream.write(secrets.token_hex(32))
    env = os.environ | {
        "AGY_KEYRING_SECRET_FILE": str(unlock),
        "ANTIGRAVITY_WORKSPACE_DIR": str(workspace),
        "ANTIGRAVITY_PROXY_PORT": "0",
        "ANTIGRAVITY_PROXY_TRUSTED_PROXIES": "[]",
    }

    def compose(*args, check=True, timeout=90):
        result = subprocess.run(
            ["docker", "compose", "-f", "compose.yml", "-p", project, *args],
            cwd=ROOT,
            env=env,
            timeout=timeout,
            capture_output=True,
            text=True,
        )
        if check:
            # Startup output can contain an administrator setup token.
            assert result.returncode == 0, f"Compose {args[0]} failed for {project}"
        return result

    try:
        compose("build", "proxy", timeout=600)
        yield compose, project
    finally:
        compose("down", "--volumes", "--remove-orphans")


def test_native_compose_recreates_container_and_retains_four_volumes(native_compose):
    compose, _ = native_compose
    config = json.loads(compose("config", "--format", "json").stdout)
    service = config["services"]["proxy"]
    assert service["read_only"] and service["user"] == "1000:1000"
    volumes = {
        mount["source"] for mount in service["volumes"] if mount["type"] == "volume"
    }
    assert volumes == {"proxy-data", "managed-agy", "cli-home", "keyring"}
    compose("up", "-d", "--wait", "proxy")
    before = compose("ps", "-q", "proxy").stdout.strip()
    assert before
    compose(
        "exec",
        "-T",
        "proxy",
        "sh",
        "-ec",
        'test "$(id -u)" = 1000; test ! -w /opt/antigravity-proxy; '
        'test ! -e "$HOME/.local/bin/agy"; test -z "$(command -v agy || :)"; '
        "touch /workspaces/marker",
    )
    compose(
        "exec",
        "-T",
        "proxy",
        "python",
        "-c",
        """
import os
import sqlite3
from pathlib import Path
from keyring.backends.SecretService import Keyring
home = Path.home()
(home / ".local/bin/binary-marker").touch()
(home / "home-marker").touch()
db = Path(os.environ["ANTIGRAVITY_PROXY_DATA_DIR"]) / "antigravity_proxy.sqlite3"
with sqlite3.connect(db) as connection:
    connection.execute("CREATE TABLE docker_test_marker (value INT)")
    connection.execute("INSERT INTO docker_test_marker VALUES (4)")
Keyring().set_password("docker-spike-fixture", "marker", "synthetic-marker")
assert (home / ".local/share/keyrings/login.keyring").is_file()
""",
    )
    compose("down")
    compose("up", "-d", "--wait", "proxy")
    after = compose("ps", "-q", "proxy").stdout.strip()
    assert after and before != after
    compose(
        "exec",
        "-T",
        "proxy",
        "python",
        "-c",
        """
import os
import sqlite3
from pathlib import Path
from urllib.request import urlopen
from keyring.backends.SecretService import Keyring
assert (Path.home() / ".local/bin/binary-marker").is_file()
assert (Path.home() / "home-marker").is_file()
assert Path("/workspaces/marker").is_file()
db = Path(os.environ["ANTIGRAVITY_PROXY_DATA_DIR"]) / "antigravity_proxy.sqlite3"
with sqlite3.connect(db) as connection:
    assert connection.execute("SELECT value FROM docker_test_marker").fetchone() == (4,)
assert Keyring().get_password("docker-spike-fixture", "marker") == "synthetic-marker"
with urlopen("http://127.0.0.1:8000/admin/settings", timeout=3) as response:
    assert response.status == 200 and b"/assets/" in response.read()
""",
    )


def wait_for_marker(check):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if check().returncode == 0:
            return
        time.sleep(0.25)
    pytest.fail("Interruption checkpoint never became ready")


INSTALL_FIXTURE = r"""
import asyncio
import sys
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.db.session import create_engine, session_factory
from antigravity_proxy.settings import load_settings

partial = '''#!/bin/sh
set -eu
printf 'incomplete' > "$HOME/.local/bin/agy"
chmod 0700 "$HOME/.local/bin/agy"
touch "$HOME/install-entered"
exec sleep 180
'''
complete = r'''#!/bin/sh
set -eu
cat > "$HOME/.local/bin/agy" <<'FAKE'
#!/bin/sh
case "$*" in
    --version) printf '%s\n' 'agy 1.2.3' ;;
    'acp --help') printf '%s\n' 'Usage: agy acp' ;;
    *) exit 1 ;;
esac
FAKE
chmod 0700 "$HOME/.local/bin/agy"
'''

async def main():
    settings = load_settings()
    engine = create_engine(settings)
    manager = AgyManager.from_settings(settings, session_factory(engine))
    try:
        assert (await manager.status()).state == "missing"
        if sys.argv[1] == "status":
            return

        async def download(url, destination, *, proxy):
            destination.write_text(partial if sys.argv[1] == "interrupt" else complete)

        manager.downloader = download
        assert (await manager.install()).state == "ready"
    finally:
        await engine.dispose()

asyncio.run(main())
"""


def test_native_compose_interrupted_install_allows_retry(native_compose):
    compose, _ = native_compose
    compose("up", "-d", "--wait", "proxy")
    compose("exec", "-d", "-T", "proxy", "python", "-c", INSTALL_FIXTURE, "interrupt")
    wait_for_marker(
        lambda: compose(
            "exec",
            "-T",
            "proxy",
            "test",
            "-f",
            f"{CLI_HOME}/install-entered",
            timeout=5,
            check=False,
        )
    )
    compose("kill", "--signal", "SIGKILL", "proxy")
    compose("up", "-d", "--wait", "proxy")
    compose("exec", "-T", "proxy", "python", "-c", INSTALL_FIXTURE, "status")
    compose("exec", "-T", "proxy", "python", "-c", INSTALL_FIXTURE, "retry")
    compose("down")
    compose("up", "-d", "--wait", "proxy")
    result = compose("exec", "-T", "proxy", f"{CLI_HOME}/.local/bin/agy", "--version")
    assert result.stdout.strip() == "agy 1.2.3"


def test_native_compose_interrupted_migration_rolls_back_and_restarts(native_compose):
    compose, project = native_compose
    compose(
        "run",
        "--rm",
        "--no-deps",
        "proxy",
        "alembic",
        "upgrade",
        "0005_managed_proxy_audit",
    )
    container = f"{project}-migration"
    try:
        compose(
            "run",
            "-d",
            "--no-deps",
            "--name",
            container,
            "proxy",
            "python",
            "-c",
            """
import sqlite3
import time
from alembic.runtime.migration import MigrationContext
from antigravity_proxy.db.session import run_migrations
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import load_settings

settings = load_settings()
paths = AppPaths.from_settings(settings)
with sqlite3.connect(paths.database) as connection:
    connection.execute("CREATE TABLE docker_test_marker (value INT)")
    connection.execute("INSERT INTO docker_test_marker VALUES (5)")

upgrade = MigrationContext.run_migrations

def pause_before_commit(self, **kwargs):
    upgrade(self, **kwargs)
    (paths.data_dir / "migration-entered").touch()
    time.sleep(180)

MigrationContext.run_migrations = pause_before_commit
run_migrations(settings.database_url)
""",
        )
        wait_for_marker(
            lambda: subprocess.run(
                [
                    "docker",
                    "exec",
                    container,
                    "test",
                    "-f",
                    f"{APP_DATA}/migration-entered",
                ],
                capture_output=True,
                timeout=5,
            )
        )
        subprocess.run(
            ["docker", "kill", "--signal", "SIGKILL", container],
            check=True,
            capture_output=True,
            timeout=20,
        )
    finally:
        subprocess.run(
            ["docker", "rm", "--force", container], capture_output=True, timeout=20
        )

    verify = """
import sqlite3
import sys
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import load_settings
with sqlite3.connect(AppPaths.from_settings(load_settings()).database) as connection:
    assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    revision = connection.execute("SELECT version_num FROM alembic_version").fetchone()
    assert revision == (sys.argv[1],)
    assert connection.execute("SELECT value FROM docker_test_marker").fetchone() == (5,)
"""
    compose(
        "run",
        "--rm",
        "--no-deps",
        "proxy",
        "python",
        "-c",
        verify,
        "0005_managed_proxy_audit",
    )
    compose("up", "-d", "--wait", "proxy")
    compose("exec", "-T", "proxy", "python", "-c", verify, "0007_proxy_installation")
