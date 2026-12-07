# Managed TUN Linux release evidence

Fill this out on the disposable Linux host after running the commands in
[the deployment guide](../../../deploy/docker/README.md#managed-tun-on-linux).
Use `PASS`, `FAIL` or `PENDING` for each observation. Record numeric releases,
hashes, counts, durations and fixed classifications only. Keep endpoints, DNS
addresses, account identifiers, tokens, cookies, keyring contents, OAuth flow,
prompts, command output, application logs and traffic payloads private.

| Build identity | Observed |
| --- | --- |
| UTC date and commit | PENDING |
| Engine / Compose / Linux kernel / CPU architecture | PENDING |
| Runtime image ID (sha256) | PENDING |
| Lock-verified sing-box version / installed agy version | PENDING |

| Native observation | Result |
| --- | --- |
| Default image built; Proxy healthy and disabled; enable reported `proxy_privilege_required`; namespace routes unchanged | PENDING |
| Opt-in Compose merged successfully; UID 1000, read-only root, original four named volumes, workspace and unlock file retained | PENDING |
| Managed profile refused Docker's loopback DNS; operator's TCP and UDP resolver paths passed after enabling | PENDING |
| Only sing-box held NET_ADMIN; Proxy had none in effective, permitted, inheritable or ambient sets | PENDING |
| TUN present inside container; host route/rule fingerprint unchanged at ready, suspended, recovery, recreate and restart | PENDING |
| Explicit upstream direct; managed DNS and Google HTTPS passed; nonzero TUN and mixed-upstream counters | PENDING |
| Real install and interactive login under TUN; authenticated fresh /usage with usable quota | PENDING |
| ACP task completed with a successful built-in fetch | PENDING |
| Running and queued tasks both failed, queued task never started, Agy and its owned descendants reaped; new admission denied | PENDING |
| Upstream-path outage: detection and reap ms / dropped upstream packets / TUN packets / mixed packets / direct packets / direct DNS packets (last two required 0) | PENDING |
| Upstream remained independently running; removing only the test rule restored reachability; fresh task succeeded and old rows stayed failed | PENDING |
| Recreated container had a different ID; restart retained ID. Enabled settings, saved proxy credential, unlocked login and fresh authenticated /usage recovered on both | PENDING |
| Ordinary Compose service restored after driver exited; final health check passed | PENDING |
