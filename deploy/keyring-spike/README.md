# Persistent Antigravity CLI login spike

**UNVERIFIED — environment unavailable**

The implementation host runs Windows without Docker, a WSL Linux distribution or a real `agy`. The commands below require a Linux Docker Engine with Compose v2, a compatible official Linux `agy` executable and an administrator able to authorize one Google account. A successful run demonstrates that the CLI can retrieve its own credentials after a container restart.

## Prepare the isolated service

Run these commands in a private Linux terminal from the repository root. The operator performing the example owns UID 1000. For a different Docker UID mapping, provision the secret file so container UID 1000 has read access and other users cannot read it. Set `AGY_LINUX_BINARY` to an existing executable, resolving a symlink to its actual binary.

```sh
cd deploy/keyring-spike
export COMPOSE_PROJECT_NAME=agy-keyring-spike
export AGY_LINUX_BINARY="$(realpath /absolute/path/to/official/linux/agy)"
test -x "$AGY_LINUX_BINARY"

# Create this once and retain it securely for the lifetime of the keyring volume.
umask 077
install -d -m 0700 "$HOME/.local/share/agy-keyring-spike"
export AGY_KEYRING_SECRET_FILE="$HOME/.local/share/agy-keyring-spike/unlock"
( set -C; openssl rand -hex 32 | tr -d '\n' > "$AGY_KEYRING_SECRET_FILE" ) || exit 1
test "$(wc -c < "$AGY_KEYRING_SECRET_FILE")" -eq 64 || exit 1
chmod 0400 "$AGY_KEYRING_SECRET_FILE"

docker compose build --pull spike
docker compose up -d --wait spike
docker compose exec -T spike /usr/local/bin/keyring-entrypoint --check
docker compose exec -T spike /opt/agy/bin/agy --version
```

For later runs, set the same three exported variables and reuse the original secret. Compose supplies its file-backed Docker secret at `/run/secrets/keyring_unlock`. The named `keyring-home` volume contains the CLI HOME and `.local/share/keyrings`. The session socket lives on a private tmpfs under that HOME. The CLI binary is mounted read-only at runtime. The daemon receives unlock bytes on stdin. The collection health check reads only its lock flag. A startup or health failure stops the procedure.

## Authorize and restart

```sh
docker compose exec spike /opt/agy/bin/agy acp --login
```

Open the official authorization link in your browser and enter the one-time code directly at the CLI prompt. If this CLI version requires a local callback, another credential store or a different flow, record that behavior as a failure. Keep the authorization URL and code out of transcripts. Use a private terminal without session recording.

```sh
# Establish that this account has recognized quota information before restart.
docker compose exec -T spike timeout 45 /opt/agy/bin/agy -p /usage --output-format json </dev/null
printf 'before restart exit=%s\n' "$?"

# Retain both the named volume and original unlock secret.
container="$(docker compose ps -q spike)"
docker inspect --format 'before {{.State.StartedAt}}' "$container"
docker compose restart spike
docker compose up -d --wait spike
docker inspect --format 'after  {{.State.StartedAt}}' "$(docker compose ps -q spike)"
docker compose exec -T spike /usr/local/bin/keyring-entrypoint --check

# Run with closed stdin, no TTY and a deadline.
docker compose exec -T spike timeout 45 /opt/agy/bin/agy -p /usage --output-format json </dev/null
printf 'after restart exit=%s\n' "$?"
```

Inspect each usage response locally. Passing requires a successful official login, a later start timestamp, an unlocked login collection after restart and authenticated account quota information returned with exit 0 and no interactive prompt. An error encoded in a JSON response, a timeout, a new authorization request or an empty result fails the gate. Record the exit statuses and a short description of the quota fields seen. Omit raw usage, account identifiers, URLs, codes, cookies and keyring contents.

`docker compose down` stops the service and retains its named volume. For another test with the same account, keep the same Compose project name, volume and secret.

## Evidence

| Observation | Result |
| --- | --- |
| Date, Docker Engine and Compose versions | Pending |
| Image ID and official Linux agy version | Pending |
| Non-root startup and unlocked login collection | Pending |
| Interactive authorization-code login and exit status | Pending |
| Authenticated quota result and exit status before restart | Pending |
| Container start timestamps before and after restart | Pending |
| Unlocked persistent collection after restart | Pending |
| Silent authenticated quota result and exit status after restart | Pending |
| Final pass/fail and any failure stage | UNVERIFIED — environment unavailable |
