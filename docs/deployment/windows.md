# Windows single executable

Run one AntigravityProxy instance per deployment. The executable contains Python, the admin frontend and the database migrations. Supply a private, absolute data directory on a local volume and grant the runtime account Modify access. The installation directory can grant the account only Read & execute. PyInstaller extracts its runtime into a temporary directory for each process. The account needs a writable Windows temp directory. Choose a data directory outside the extracted runtime since the bootloader removes that tree at exit.

## Console and HTTPS

Start the proxy in the foreground under the Windows account that will run it in production. The following example uses an existing private data directory.

```powershell
$exe = 'C:\Program Files\AntigravityProxy\AntigravityProxy.exe'
$data = 'D:\Proxy Data'
$tempDir = New-Item -ItemType Directory -Force -Path (Join-Path $data 'runtime-temp')
$env:TEMP = $env:TMP = $tempDir.FullName
& $exe serve --data-dir $data
```

Setting both temp variables before launch keeps bootloader extraction inside the data directory too. Use a short private temp path so nested runtime DLL names fit within Windows loader path limits. The listener defaults to `127.0.0.1:8000`. Use `--port` to select another port. The executable reads `ANTIGRAVITY_PROXY_DATA_DIR` when `--data-dir` is omitted. The first start migrates SQLite and prints a one-time setup token to the local console. Complete setup at `https://<your-host>/admin`. Keep the token private.

The reverse proxy owns HTTPS. Forward HTTP and WebSocket traffic to the loopback listener and preserve the public Host header. Configure the proxy's trusted address in AntigravityProxy and replace incoming forwarding headers at the reverse proxy. To initialize trust for a new instance using a loopback reverse proxy, set `$env:ANTIGRAVITY_PROXY_TRUSTED_PROXIES = '["127.0.0.1"]'` before first start. Authenticated admin requests use Secure cookies.

SQLite, its WAL, the managed CLI home and CLI temp files live under the data directory. The admin installer places its external CLI under `cli-home\AppData\Local\agy\bin`. You can also set `ANTIGRAVITY_PROXY_AGY_EXECUTABLE` to an existing absolute path or use CLI discovery. Register existing workspace paths through the admin API. Windows Credential Manager retains credentials for the runtime identity. **The service and the user completing `agy` login must use the same Windows identity.**

For recovery, run `& $exe admin-reset --data-dir $data` in a private console. It revokes existing administrator sessions and prints a new setup token. To upgrade, stop the running instance, back up its data directory and workspaces, replace the EXE, then restart with the same account and data directory.

## Optional Windows service

An existing service wrapper such as NSSM can run the console executable. First complete initialization in the console, then stop that process. From an elevated PowerShell window, open the NSSM installation dialog using the helper from the source tree.

```powershell
.\packaging\windows\install-service.ps1 -NssmPath 'C:\Tools\nssm.exe' -Executable $exe -DataDir $data
```

Enter the printed application path, startup directory and arguments in the Application tab. Set `TEMP` and `TMP` to the private runtime-temp path in the Environment tab. In **Log on**, select **This account** and supply the same account used for CLI login. Provide “Log on as a service” rights as required by your Windows policy. Click **Install service**, then run `Start-Service AntigravityProxy`. Stop it with `Stop-Service AntigravityProxy` before returning to console mode. Keep NSSM at its registered location.

## Build and smoke-test

From the repository root on Windows x64, use CPython 3.12, uv and Node.js 24 with npm. The build uses the Windows build group in `uv.lock` and npm's lockfile, runs backend and frontend tests, builds the SPA and writes `dist\AntigravityProxy.exe`. It downloads the two Windows x64 ZIPs specified in `packaging\managed-proxy-assets.lock.json` into `build\managed-proxy-assets`. The fetcher verifies the ZIP hashes and the spec verifies both the ZIPs and the binaries inside them before embedding them. After the initial build populates the worktree's uv, npm and asset caches, repeat it offline with the same toolchain. The offline build requires both verified ZIPs in the cache.

To use a custom Python environment, set `UV_PROJECT_ENVIRONMENT` before building and keep it set for the smoke test.

```powershell
.\packaging\windows\build.ps1
.\packaging\windows\build.ps1 -Offline
$env:ANTIGRAVITY_TEST_EXE = (Resolve-Path '.\dist\AntigravityProxy.exe').Path
try {
    uv --cache-dir .uv-cache run --no-sync --offline python -m pytest tests/packaging/test_windows_executable.py tests/packaging/test_managed_proxy_frozen.py -q
} finally {
    Remove-Item Env:ANTIGRAVITY_TEST_EXE
}
```

The smoke test requires an NTFS temp directory, the Windows .NET Framework 4.x C# compiler and a local loopback port. It copies the EXE to a disposable read-only directory containing spaces and Chinese characters, builds a synthetic external `agy.exe`, starts the proxy, loads the admin page and its assets, checks API routing, and verifies the migration revision and detected CLI version in SQLite. It checks bootloader cleanup, local admin reset, absence of managed proxy files while disabled and the exact archive hashes embedded in the EXE.

## Managed TUN

Managed TUN is off by default. An ordinary unelevated start serves admin and login without checking Windows privilege, loading Wintun or changing routes. The one-file runtime carries the locked sing-box 1.14.8 and Wintun 0.14.1 ZIPs as data. On first privileged enable, Proxy verifies and extracts `sing-box.exe` and `wintun.dll` as ordinary files under `<data-dir>\managed-proxy-assets`. Keep that directory private to the runtime identity. Each subsequent launch of the helper verifies the installed dependencies again.

Enter the explicit mixed upstream host and port under **Settings → Managed proxy**. Enter optional credentials in that panel. For a mixed listener on the same machine, arrange its outbound route so it cannot loop back into this tunnel. Test the upstream, then accept the separate Windows global-route confirmation to enable TUN. Managed TUN can change IPv4 and IPv6 default routing for the whole machine. Windows Firewall must enforce local application rules on all relevant profiles and interfaces. Existing VPNs, traffic filters and policy that disallows local rules can prevent safe enable or recovery.

If enable reports `proxy_privilege_required`, stop the unelevated instance and start the same executable with **Run as administrator** under the same Windows identity and data directory. An already-saved enable intent is verified on startup. Start normally without elevation for deployments that keep managed TUN disabled. An enabled deployment also requires elevation on subsequent starts, including after Windows sign-in. Use the runtime identity that owns the data, upstream credential and CLI login.

If you previously saved an upstream password with a pre-release build, enter it once in **Settings → Managed proxy** after upgrading. Repeat this step if you move or copy the database to a different data directory. When a live backup carries a route ownership record, select **Recover copied database** (恢复复制的数据库) in the elevated target's managed proxy panel and confirm that it came from another data directory. The target checks its journal, Wintun adapter, routes and firewall policy before clearing the copied record. After recovery, enter the upstream password on the target to verify and enable the tunnel with its own Credential Manager item. Restarts using the same physical directory and Windows user can use the existing saved password.

If the target cannot prove route ownership is absent, keep it fenced. On the source, select **Disable** and wait for **Disabled** after route verification. Exit the source to prevent another enable during backup, then use SQLite's `.backup` command on its `antigravity_proxy.sqlite3` to create a new standalone database copy. On a Windows system with verified clean routing and firewall policy, put that file in a fresh target data directory. Start Proxy, enter the password, then explicitly enable with the Windows route-impact confirmation. Preserve the original backup and route journal.

### Recovery

When the tunnel loses readiness, wait for Proxy to finish stopping the managed processes. Restore the upstream or reverse the interfering network change and use **Retry** in the managed proxy panel. Submit a new task after readiness returns. The panel can also disable managed TUN once route restoration succeeds.

If the panel remains in `error` with `proxy_route_failed`, keep the machine on its management console and leave the route journal and application-managed firewall rules in place. The journal is `<data-dir>\managed-proxy-state\windows-routes.json`. Restore the affected physical adapter, its original interface metrics, routes and DNS settings using the host's known good network configuration. Verify that the application-owned Wintun adapter and route entries are gone and that the physical default routes match the baseline. Use **Retry** to let Proxy verify restoration and clear its own guard. If a disable was pending, successful Retry completes it and the panel shows disabled. If the panel still shows an enabled configuration after recovery, select **Disable** to stop the tunnel. Compare active and persistent firewall policy for any remaining group named `AntigravityProxy-<32 hex digits>`. If the panel still reports an error, preserve the journal and restore the host network or VM from its pre-enable snapshot with console access. Keep managed jobs suspended until you can prove restoration.

For `proxy_helper_invalid`, stop Proxy and verify the one-file distribution and the private data directory ACL. After a successful shutdown and confirmed route restoration, remove only the invalid copies of `sing-box.exe` or `wintun.dll` from the managed asset directory. The next privileged start of the enabled feature can re-extract the locked binaries. Keep the database, credential store and route journal intact.

### Disposable VM release gate

Use a clean Windows x64 VM with console access, a private recoverable snapshot, a second virtual NIC and an independently controlled password-protected mixed upstream. Keep the default route, DNS and interface baseline privately. Use the Windows Firewall management tools to inspect rules in the active and persistent stores. Set `ANTIGRAVITY_PROXY_AGY_EXECUTABLE` to a canonical local official `agy.exe`, with its SHA-256 obtained through a trusted release channel. Browse the admin UI through a trusted HTTPS loopback reverse proxy. Supply the upstream password only through the UI. Keep traffic capture and admin output on the VM.

In PowerShell, configure the same paths, listener port and explicit upstream for every checkpoint. Create the private data directory before recording Baseline. Use a fresh evidence directory outside the data directory and choose a read-only installation directory with spaces and non-ASCII characters for the EXE. Run all checkpoints under the same Windows user and elevate that user's shell when required.

```powershell
$gate = @{
    RunDestructiveGate = $true
    UpstreamHost = '192.0.2.5'  # Replace with the reachable mixed upstream.
    UpstreamPort = 1080
    AgyExe = 'C:\Trusted Tools\agy.exe'
    AgySha256 = $trustedReleaseDigest
    ProxyExe = $exe
    ProxyPort = 8000
    DataDirectory = $data
    EvidenceDirectory = 'C:\Private VM Evidence'
}
.\packaging\windows\Test-ManagedTunnel.ps1 @gate -Checkpoint Baseline
```

When the table calls for starting or restarting Proxy, use `& $exe serve --data-dir $data --port $gate.ProxyPort` in its own console. The backend must bind directly to `127.0.0.1` on that port. Send HTTPS traffic from the browser to the reverse proxy's separate port. Repeat the gate command with the checkpoint name from the table. Enter the live local `__Host-admin_session` cookie value from the browser's storage inspector at the secure prompt. Clear the clipboard afterward if you copied it. The gate verifies the direct loopback listener's process, executable path and explicit `serve` arguments before querying its admin API. Both restart checkpoints require a changed Proxy process identity, and Windows restart also requires a new boot.

The gate records OS and binary identity, fixed statuses, interface indexes, route and Wintun inventory fingerprints and numeric packet observations. It links records to the same endpoint and instance using Windows-user-protected trial state under `<data-dir>\vm-gate-state`. Keep this private directory through all checkpoints and exclude it from evidence and support output. The interactive prompts require observations made on the VM. Proxy and the operator perform the network changes.

| Checkpoint | Operator action and evidence |
| --- | --- |
| `Baseline` | Capture the pre-enable snapshot and record the checkpoint in an unelevated shell with Proxy stopped. |
| `Disabled` | Start Proxy unelevated with fresh private data, complete admin setup, sign in, and verify no helper, Wintun or route changes. |
| `PrivilegeRequired` | Enter and test the mixed upstream. Confirm and attempt enable in the same unelevated instance. Verify the privilege error, then disable and stop the instance. |
| `Ready` | Start as administrator with the same identity and data. Enable with explicit global-route confirmation. Verify the winning public routes go via Wintun and the mixed upstream route stays physical. Verify managed DNS and keep the release Google HTTPS probe set to `https://www.google.com/generate_204`. Complete the built-in CLI login flow (`agy acp --login`), run a fresh `/usage` via Proxy, complete an ACP task and use an internal network tool. |
| `InterfaceAdded`, `InterfaceRemoved` | Attach and detach the second NIC one change at a time, recording each checkpoint after revalidation. Inspect active rules and their program/interface filters for the verified canonical `agy.exe`. Check that the physical-interface set is covered and that an unrelated network client can still connect. |
| `Outage` | Start a long-running ACP turn with network activity and queue a second turn, then disconnect the mixed upstream independently of the VM. Capture traffic from before the loss through reap and sustained suspension. Correlate process identities and lifetimes from guest process events with packet/flow observations on every active physical interface, for IPv4, IPv6 and DNS. Verify that all known descendants exited, both tasks failed, and new work is denied. Record zero direct agy public and DNS packets plus a positive control count from an unrelated working client. |
| `Recovered` | Restore only the mixed upstream. Verify a new task and internal network tool succeed and both old tasks stay failed. |
| `ProxyRestart`, `WindowsRestart` | Restart Proxy once, then reboot Windows separately. After Windows sign-in, start Proxy elevated under the same identity and with the same paths. At each checkpoint verify enabled settings, password-protected upstream access, retained CLI login and a fresh authenticated `/usage` using the saved credentials. |
| `RouteRestoreError` | In the disposable VM, temporarily change a physical route or interface metric used in the ready baseline, and request disable while the mismatch is present. Verify `error` with `proxy_route_failed` and suspended admission. |
| `Restored` | Restore the original physical settings and select Retry. Verify that the panel shows disabled and select Disable only if the configuration still shows enabled. Verify firewall and Wintun cleanup and baseline networking, then record the secret scan. |

Secret-scan the EXE, its decompressed PyInstaller contents (including nested managed ZIPs), and the exact extracted support output intended for sharing. Use a unique disposable upstream credential for this trial. Read it interactively into the local scanner and search for its UTF-8, UTF-16LE and URL-encoded bytes. Record the match count only and require zero. Keep raw captures, command output, endpoint details and account data private. Transfer only sanitized observations to the Windows release evidence sheet.

[Windows release evidence](evidence/managed-tun-windows.md)
