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

Setting both temp variables before launch keeps bootloader extraction inside the data directory too. The listener defaults to `127.0.0.1:8000`. Use `--port` to select another port. The executable reads `ANTIGRAVITY_PROXY_DATA_DIR` when `--data-dir` is omitted. The first start migrates SQLite and prints a one-time setup token to the local console. Complete setup at `https://<your-host>/admin`. Keep the token private.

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

From the repository root on Windows x64, use CPython 3.12, uv and Node.js 24 with npm. The build uses the Windows build group in `uv.lock` and npm's lockfile, runs backend and frontend tests, builds the SPA and writes `dist\AntigravityProxy.exe`. After the initial build has populated the worktree's uv and npm caches, repeat it offline with the same toolchain.

To use a custom Python environment, set `UV_PROJECT_ENVIRONMENT` before building and keep it set for the smoke test.

```powershell
.\packaging\windows\build.ps1
.\packaging\windows\build.ps1 -Offline
$env:ANTIGRAVITY_TEST_EXE = (Resolve-Path '.\dist\AntigravityProxy.exe').Path
try {
    uv --cache-dir .uv-cache run --no-sync --offline python -m pytest tests/packaging/test_windows_executable.py -q
} finally {
    Remove-Item Env:ANTIGRAVITY_TEST_EXE
}
```

The smoke test requires an NTFS temp directory, the Windows .NET Framework 4.x C# compiler and a local loopback port. It copies the EXE to a disposable read-only directory containing spaces and Chinese characters, builds a synthetic external `agy.exe`, starts the proxy, loads the admin page and its assets, checks API routing, and verifies the migration revision and detected CLI version in SQLite. It also checks bootloader cleanup and local admin reset using disposable data.
