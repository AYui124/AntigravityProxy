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

## Managed TUN on Linux

The managed overlay requires Linux amd64, a local Docker Engine with BuildKit, Compose v2.24.4 or newer (for `!override`), and a working `/dev/net/tun`. Use the existing workspace, unlock file, four volumes and private HTTPS admin console from First start. For the destructive test below, provision these specifically for project `agy-tun-gate` on a disposable host, with its own empty workspace and unlock file. Keep the same project name throughout.

Supply a resolver reachable from the container before enable whose ordinary unicast DNS traffic the TUN can capture after enable. Use an address distinct from the mixed upstream and outside the management bypass ranges. The overlay bind-mounts your real file onto `/etc/resolv.conf` read-only. Docker's embedded `127.0.0.11`, host loopback stubs, link-local and private management resolvers fail preflight. Keep the Docker bridge subnet distinct from the TUN's `172.19.0.0/30` and `fdfe:dcba:9876::/126`.

```sh
# Set COMPOSE_PROJECT_NAME to your actual project for an ordinary deployment.
export COMPOSE_PROJECT_NAME=agy-tun-gate
: "${ANTIGRAVITY_WORKSPACE_DIR:?Complete the First start workspace setup}"
: "${AGY_KEYRING_SECRET_FILE:?Complete the First start unlock-file setup}"
: "${ANTIGRAVITY_RESOLV_CONF:?Export the absolute path of your prepared resolv.conf}"
test -c /dev/net/tun && test -r "$ANTIGRAVITY_RESOLV_CONF" || exit 1
export ANTIGRAVITY_RESOLV_CONF
dc() { docker compose -f compose.yml -f compose.managed-tun.yml "$@"; }
dc config --quiet && dc build proxy && dc up -d --wait proxy
dc exec -T proxy /usr/local/bin/proxy-entrypoint --check
```

The image build selects sing-box 1.14.8 from the project's asset lock and verifies the archive and executable SHA-256 values before installation. The base profile drops all capabilities and applies `no-new-privileges`. The overlay admits NET_ADMIN to the bounding set for sing-box and the fixed namespace egress helper. The entrypoint clears inheritable and ambient capabilities before running any application code. The image strips setuid/setgid bits from image executables. Use trusted workspace and data mounts, since the overlay permits file-capability transitions.

The managed overlay bind-mounts the local Engine host's `/proc/1/ns/net` read-only at a fixed, root-owned image path. The native helper validates both network namespace handles and refuses preflight, inspection, installation and removal when the active namespace matches the host or the reference is unusable. Managed TUN requires a private container network namespace. If preflight reports `proxy_route_failed`, check that the managed overlay and its namespace mount are present and that the service uses a private network before retrying.

The entrypoint starts the private D-Bus session and unlocks the keyring. The Proxy reads its durable network settings and reconciles outstanding route ownership. A clean disabled startup leaves the device, helper, privileges and resolver untouched. Enable or enabled restoration arms an nftables output guard in the private container network namespace before starting sing-box. The guard permits the TUN, pinned upstream TCP endpoint, local management traffic and replies to inbound connections. It blocks public and DNS fallback over the physical interface through process drain. The Proxy verifies the interface, DNS routes, and Google HTTPS before admitting work. A failed restoration leaves the managed runtime fenced.

If you previously saved an upstream password with a pre-release build, enter it once in **Settings → Managed proxy** after upgrading. Enter it again when you move or copy the database to a different data directory inside the container. When a live backup carries a route ownership record, select **Recover copied database** (恢复复制的数据库) in the target's managed proxy panel and confirm that it came from another data directory. The target checks its journal, namespace, TUN and routing state before clearing the copied record. After recovery, enter the upstream password on the target to verify and enable the tunnel with its own keyring item.

If the target cannot prove that its namespace is clear, keep it fenced. On the source, select **Disable** and wait for the panel to show **Disabled** after route verification. Stop the source before taking the replacement backup so another enable cannot overlap it. Use SQLite's online backup command `.backup` on the source's `antigravity_proxy.sqlite3` to make a new standalone database copy. Start the target with this file in a fresh data volume and a fresh container network namespace. Enter the upstream password in the target panel and enable it explicitly. Preserve the original backup and route journal. For ordinary restarts and recreation of the same installation, retain the data and keyring volumes and the same data directory inside the container.

For an explicit provisioning check, run the following command before enabling managed TUN. The separate container proves private namespace authority, checks helper execution, locally inspects the resolver routes, then sends each supplied resolver an A query for `www.google.com.` within a shared five-second deadline.

```sh
dc --progress quiet run --rm --no-deps -T --entrypoint /usr/bin/setpriv proxy \
    --inh-caps=-all --ambient-caps=-all -- python /opt/antigravity-proxy/deploy/docker/managed-proxy-check.py
```

A configured upstream hostname retains its single-host bootstrap lookup. Use a literal upstream IP to verify zero direct DNS packets on restart. For the restart-during-outage evidence row, keep the test container's path to that endpoint unavailable across restart and start an independent packet counter on the isolated Docker bridge before restarting. Observe from process startup through suspension, then restore the test path and verify ready. Record only the counts and classifications. The harness's in-container counters begin after entrypoint execution.

In Admin → Settings, enter your mixed upstream's reachable address and port. It must support SOCKS5 on a port other than 53, which the Linux guard reserves for DNS through the TUN. A host-local upstream needs a host address reachable **from this container**. Configure any upstream credentials privately in the console. Enable managed proxy and wait for helper, route, DNS and HTTPS checks to pass. Then install agy and complete CLI login in Admin → Agy. Refresh health to perform an authenticated `/usage`. The upstream process remains under the deployer's control.

## Disposable Linux outage and persistence gate

Run on the disposable project's local, rootful Linux Docker Engine as host UID 1000 with standard UID mapping, `uv`, `sudo`, `nsenter`, `nft` and `ip` from iproute2. Configure the disposable Engine's Compose bridge to provide usable IPv4 and IPv6 physical default routes for the two single-family route-loss trials. Prepare an authenticated mixed upstream and usable account quota for the real secret, login and ACP tests. Set global concurrency to **1** in Admin → Settings. For this timed test use the supplied upstream's literal IP, a managed probe interval of **10 seconds**, a probe timeout of **5 seconds**, and the default Google HTTPS target. Set the same IP and port in the shell without credentials (IPv4 `address:port` or IPv6 `[address]:port`). The harness never searches for an upstream or calls its control interface.

```sh
: "${ANTIGRAVITY_TEST_UPSTREAM:?Export the literal mixed upstream IP and port}"
export ANTIGRAVITY_TEST_UPSTREAM
test "$(id -u)" = 1000 && test "$COMPOSE_PROJECT_NAME" = agy-tun-gate || exit 1
sudo -v && sudo -n true || exit 1
install -d -m 0700 "$ANTIGRAVITY_WORKSPACE_DIR/tun-gate"

# Set up the disposable scheduler's bound workspace once. The generated API key
# is discarded in memory. Its public ID supplies the scheduler's audit identity.
dc exec -T proxy python - <<'PY'
import asyncio
from antigravity_proxy.db.session import create_engine, session_factory
from antigravity_proxy.services.api_keys import ApiKeyService
from antigravity_proxy.services.workspaces import WorkspaceService
from antigravity_proxy.settings import load_settings

async def provision():
    engine = create_engine(load_settings())
    try:
        factory = session_factory(engine)
        keys, spaces = ApiKeyService(factory), WorkspaceService(factory)
        found = [k for k in await keys.list() if k.name == "tun-gate"]
        key = found[0] if found else await keys.create("tun-gate")
        found = [w for w in await spaces.list_workspaces() if w.name == "tun-gate"]
        space = found[0] if found else await spaces.create("/workspaces/tun-gate", "tun-gate")
        assert space.path == "/workspaces/tun-gate"
        await spaces.bind(key.id, space.id, True)
    finally:
        await engine.dispose()
asyncio.run(provision())
PY

# Demonstrate fail-closed resolver handling before touching the healthy service.
(
    bad_resolver=$(mktemp) || exit 1
    trap 'rm -f "$bad_resolver"' EXIT
    printf 'nameserver 127.0.0.11\n' > "$bad_resolver" || exit 1
    chmod 0444 "$bad_resolver" || exit 1
    if diagnostic=$(ANTIGRAVITY_RESOLV_CONF="$bad_resolver" dc --progress quiet run --rm --no-deps -T \
        --entrypoint /usr/bin/setpriv proxy --inh-caps=-all --ambient-caps=-all \
        -- python /opt/antigravity-proxy/deploy/docker/managed-proxy-check.py 2>&1); then
        exit 1
    else
        test "$?" -eq 1 || exit 1
    fi
    test "$diagnostic" = proxy_dns_failed
) || { printf '%s\n' 'Negative resolver check did not return the expected diagnostic.' >&2; exit 1; }

ANTIGRAVITY_DESTRUCTIVE_TUN=1 uv run --locked pytest \
    tests/system/test_managed_tun_docker.py -q -s --tb=line || exit 1
ANTIGRAVITY_DESTRUCTIVE_TUN=1 ANTIGRAVITY_TUN_FAULT=helper-exit uv run --locked pytest \
    'tests/system/test_managed_tun_docker.py::test_native_docker_network_gate[managed]' -q -s --tb=line || exit 1
for fault in route-loss-v4 route-loss-v6; do
    ANTIGRAVITY_DESTRUCTIVE_TUN=1 ANTIGRAVITY_TUN_FAULT="$fault" uv run --locked pytest \
        'tests/system/test_managed_tun_docker.py::test_native_docker_network_gate[managed]' -q -s --tb=line || exit 1
done
ANTIGRAVITY_HOST_NETNS_GATE=1 uv run --locked pytest \
    tests/system/test_managed_tun_docker.py::test_native_docker_refuses_host_networking -q -s --tb=line || exit 1
dc exec -T proxy /usr/local/bin/proxy-entrypoint --check
```

The default test builds a fresh project, checks disabled readiness, attempts enable and compares its route/rule fingerprint. The managed test recreates **only** the prepared Proxy service with a test driver mounted alongside the production ASGI factory. The driver uses the real manager, Secret Service, monitor, scheduler and ACP. Before inducing loss, it measures a deliberate DNS lookup to the supplied resolver and a TLS-verified Google HTTPS request to an address from that answer. The host counts both flows on the TUN interface and waits for a fetch event from the selected running turn while another task is queued. It then drops only traffic to the supplied mixed upstream IP and port inside the verified container network namespace. After suspension, the guest scans its private PID namespace for every process started after its pre-application baseline, including renamed or reparented children.

Recovery removes the outage rule and keeps the packet counters active through retry, a fresh ACP fetch and verification that the old task rows remain terminal. The gate requires new TUN and upstream packets and zero unexpected direct egress or direct DNS before removing its observation table. The driver checks persisted state and fresh authenticated usage after both recreation and restart, then restores the normal service command. For recovery after an interrupted harness run use `dc up -d --force-recreate --wait proxy` on the disposable project. Recreating the container also discards its private network namespace and test table. Keep the volumes and the original unlock file.

The three additional runs use fresh namespaces and the same active-turn, queued-task and packet barriers. `helper-exit` kills only the verified sing-box child with SIGKILL and observes the TUN disappear. Each route-loss run removes one family's TUN routes from sing-box's private table. For the removed family, the guest confirms HTTPS and DNS flows would select a physical interface. The other family's flows must still select the TUN. All three runs require zero unexpected direct egress and zero direct DNS packets through task failure, process-tree reap and denied new admission. The harness recreates the service to recover from uncertain route ownership.

The separate host-network check builds a throwaway Compose project on the disposable host. It verifies that the managed mount supports proof in a private namespace, then runs the operator preflight with host networking and the same read-only reference. It requires the fixed `proxy_route_failed` diagnostic, absence of the production nftables table and TUN interface, and an unchanged host route/rule fingerprint.

Copy only the version summary, numeric counters, detection time and pass/fail observations into the [Linux release evidence](../../docs/deployment/evidence/managed-tun-linux.md). Record the interactive login under TUN separately. Native evidence remains pending until the Linux run completes.
