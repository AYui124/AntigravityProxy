# Managed TUN Windows release evidence

Fill this sheet after the disposable Windows VM trial in the [Windows runbook](../windows.md#disposable-vm-release-gate). Use `PASS`, `FAIL` or `PENDING`. Record numeric versions, hashes, fixed statuses, route and interface identifiers, counts and durations. Keep endpoints, usernames, credentials, cookies, command output, prompts, full paths, firewall exports and packet payloads private.

| Build identity | Observed |
| --- | --- |
| UTC date, worktree commit and EXE SHA-256 | PENDING |
| Windows version and architecture | PENDING |
| Lock-verified sing-box and Wintun versions | PENDING |
| Official agy version and trusted SHA-256 | PENDING |
| Two offline builds with the same EXE SHA-256 | PENDING |

| Native observation | Result |
| --- | --- |
| Unelevated disabled startup from the read-only non-ASCII install directory, with working admin setup/login, unchanged routes and no Wintun or extracted helpers | PENDING |
| Unelevated enable returned `proxy_privilege_required` before extraction, with unchanged routes | PENDING |
| Privileged enable required explicit global-route confirmation and extracted ordinary, digest-verified files to private data | PENDING |
| Wintun interface index, winning public-route indexes, upstream route exclusion and successful managed DNS and Google HTTPS probes | PENDING |
| Official `agy acp --login`, fresh authenticated `/usage`, normal ACP and internal network tool with positive TUN packet count | PENDING |
| Physical interface added and removed. For both changes, active per-program firewall rules covered only the canonical `agy.exe` and all active physical interfaces | PENDING |
| Sustained outage while one task ran and one queued. Known process trees reaped, both tasks failed and new work denied | PENDING |
| Outage control-client physical packets positive. Direct agy public and DNS packet counts each zero through reap and suspension | PENDING |
| Restored upstream accepted new work. Previously failed tasks stayed failed without replay | PENDING |
| Proxy restart recovered enabled configuration, proxy credential, CLI login and fresh authenticated `/usage` | PENDING |
| Windows reboot, user sign-in and elevated start recovered enabled configuration, proxy credential, CLI login and fresh authenticated `/usage` | PENDING |
| Deliberate restoration failure left `error` with `proxy_route_failed` and blocked admission. After manual repair and Retry, verify disabled state, clear owned rules through Proxy, and confirm physical routes and metrics match baseline. Use Disable only if the configuration remains enabled | PENDING |
| Secret scan of release EXE, expanded bundle and extracted support output returned zero matches | PENDING |
