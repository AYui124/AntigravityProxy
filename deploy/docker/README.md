# Linux Docker deployment

Use a Linux Docker Engine with Compose v2 and BuildKit. Run these commands from the repository root. The image runs a single Proxy process as UID/GID 1000. Its root filesystem is read-only. The published HTTP port is bound to host loopback for an HTTPS reverse proxy.

## First start

Choose one Compose project name for the lifetime of the deployment. Set an existing absolute workspace root with the permissions UID 1000 needs for its work. The example creates a private workspace owned by the operator, whose host UID is 1000. With a different Docker UID mapping, provision the workspace and unlock file for the mapped container user.

```sh
export COMPOSE_PROJECT_NAME=antigravity-proxy
export ANTIGRAVITY_WORKSPACE_DIR="$HOME/antigravity-workspaces"
export AGY_KEYRING_SECRET_FILE="$HOME/.local/share/antigravity-proxy/keyring-unlock"

umask 077
install -d -m 0700 "$ANTIGRAVITY_WORKSPACE_DIR"
install -d -m 0700 "$(dirname "$AGY_KEYRING_SECRET_FILE")"
# Run this once. Reuse the same file for every subsequent start.
( set -C; openssl rand -hex 32 | tr -d '\n' > "$AGY_KEYRING_SECRET_FILE" ) || exit 1
test "$(wc -c < "$AGY_KEYRING_SECRET_FILE")" -eq 64 || exit 1
chmod 0400 "$AGY_KEYRING_SECRET_FILE"

docker compose build --pull proxy
docker compose up -d --wait proxy
curl --fail --silent http://127.0.0.1:8000/health/live
docker compose exec -T proxy /usr/local/bin/proxy-entrypoint --check
```

Set `ANTIGRAVITY_PROXY_PORT` before starting if the host needs a different port. The container always listens on port 8000.

Terminate HTTPS at the edge before using the admin console. Route the public origin to `http://127.0.0.1:8000`, preserve the public Host, forward WebSocket upgrades, and replace client-supplied forwarding headers with values set by the edge. Enable `https` forwarding metadata from the edge and configure the actual edge address seen by the container as a trusted CIDR. On first start, set `ANTIGRAVITY_PROXY_TRUSTED_PROXIES` to a JSON array of these CIDRs. When settings are already stored, use Admin → Settings to update trusted proxies and restart. Allow only the CIDRs used by the edge.

In a private terminal, run `docker compose logs --tail 50 proxy` to retrieve the one-time setup token. Use `https://<public-host>/admin/setup` to bootstrap the administrator and store the recovery codes securely. Sign in at `/admin/login`. In `/admin/agy`, confirm the backend Install operation, wait for a verified version, and start CLI login. Open the official authorization page and submit the code directly in the console. Keep the setup token, authorization URL, codes and credentials out of shared logs and recordings.

The workspace bind appears under `/workspaces`. Register individual allowed directories under that path via the workspace API. To expose additional roots, add explicit bind mounts at distinct container paths and register those paths.

## Persistent state

| Volume | Container path and state |
| --- | --- |
| `proxy-data` | `/srv/antigravity-proxy/data` contains SQLite, its WAL and application state. |
| `cli-home` | `…/data/cli-home` contains CLI config, state and cache. |
| `managed-agy` | `…/cli-home/.local/bin` holds the backend-installed executable entry point. Keep `cli-home` with it since an installer may add files elsewhere in the home. |
| `keyring` | `…/cli-home/.local/share/keyrings` holds GNOME Keyring collections. |

The session socket and D-Bus runtime files use a private tmpfs. The entrypoint reads the file-backed secret on stdin, checks that the persistent login collection is unlocked, and sets it as the default before starting Proxy. Keep the unlock file together with the keyring backup. Compose file secrets use the host file's permissions with the effective UID mapping.

Use `docker compose down` followed by `docker compose up -d --wait proxy` to recreate the container with the same project name and volumes. Retain all four volumes and the original unlock file during upgrades and restarts.

## Verify a real install and login survive recreation

From the authenticated console, refresh `agy` health and record the installed release and authenticated quota classification. The following command makes a real, bounded quota request through the same CLI manager with closed stdin for the CLI. It prints only the parsed classification.

```sh
agy_smoke() {
    docker compose exec -T proxy python - <<'PY'
import asyncio

from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.agy.parsers import parse_usage
from antigravity_proxy.db.session import create_engine, session_factory
from antigravity_proxy.settings import load_settings

async def smoke():
    settings = load_settings()
    engine = create_engine(settings)
    try:
        manager = AgyManager.from_settings(settings, session_factory(engine))
        assert (await manager.status()).state == "ready", "CLI absent or unverifiable"
        reply = await manager.run_readonly(("-p", "/usage", "--output-format", "json"), timeout=45)
        state = parse_usage(reply.stdout).state
        assert reply.returncode == 0 and state in {"available", "exhausted"}, "Quota probe failed"
        print(state)
    finally:
        await engine.dispose()

asyncio.run(smoke())
PY
}

agy_smoke
before="$(docker compose ps -q proxy)"
test -n "$before" || exit 1
docker compose down
docker compose up -d --wait proxy
after="$(docker compose ps -q proxy)"
test -n "$after" && test "$before" != "$after" || exit 1
docker compose exec -T proxy /usr/local/bin/proxy-entrypoint --check
agy_smoke
```

Confirm the existing administrator can sign in, saved application settings and workspace files still exist, and the console still reports the installed version. Successful authenticated quota on both runs without a new Google login is the real login persistence gate. Record Engine/Compose versions, the agy release, the two exit statuses and quota classifications. Raw service responses and account information stay private.

## Verify interruption recovery

Run the opt-in tests on an isolated Linux Docker host as UID 1000 with standard Docker UID mapping. The tests create their own Compose projects, generate their own unlock files and remove their temporary volumes on exit.

```sh
ANTIGRAVITY_DOCKER_INTEGRATION=1 uv run pytest tests/packaging/test_compose.py \
    -k native_compose -vv
```

- `test_native_compose_recreates_container_and_retains_four_volumes` checks real mounts, SQLite, files, the SPA and a synthetic Secret Service marker before and after recreation.
- `test_native_compose_interrupted_install_allows_retry` supplies a local test installer to the real backend manager. It kills the container after the installer writes an incomplete executable, confirms detection classifies it as missing on startup, manually retries, and verifies the valid executable after recreation.
- `test_native_compose_interrupted_migration_rolls_back_and_restarts` seeds SQLite at the prior Alembic revision, kills the migration container after the upgrade runs inside the open transaction, verifies the original revision and committed rows, and then starts the production service to finish the migration.

After an interrupted official install, run `docker compose up -d --wait proxy`, then check `/admin/agy`. A verified release can continue in service. A missing or unusable release requires a confirmed backend Install from the console. Installation requests are initiated explicitly.

If startup fails during migration, stop the Proxy with `docker compose stop proxy`. Inspect the error privately with `docker compose logs --tail 50 proxy`. Verify the original volume is present and writable by UID 1000, correct permissions or free space, and retry with `docker compose up -d --wait proxy`. For a corrupt database or an unsupported revision, keep the failed volume for recovery and restore the known-good, consistent application volume backup with its SQLite state before restarting the matching Proxy image. For a locked keyring, restore the original unlock file and matching keyring volume before trying again.

Linux Docker startup, the interruption cases, and real Google login persistence require execution on the target Linux environment.
