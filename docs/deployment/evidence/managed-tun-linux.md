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
| Managed override mounted the host namespace reference read-only; private namespace proof succeeded | PENDING |
| Host network preflight with the trusted mount refused with exactly `proxy_route_failed`; production nftables table and TUN interface absent, host route/rule fingerprint unchanged | PENDING |
| Managed profile started disabled without TUN preflight or DNS traffic; explicit operator provisioning rejected the Docker loopback resolver with exactly `proxy_dns_failed`; each configured resolver answered and TCP/UDP routes passed after enable | PENDING |
| Restart during a sustained upstream outage with persisted managed enable and a literal upstream: zero direct resolver packets from process startup through suspension; on restoration each supplied resolver answered through the verified TUN | PENDING |
| NET_ADMIN was confined to sing-box and the fixed native guard boundary; Proxy had none in effective, permitted, inheritable or ambient sets | PENDING |
| TUN present inside container; host route/rule fingerprint unchanged at ready, suspended, recovery, recreate and restart | PENDING |
| Explicit upstream direct; measured managed DNS and Google HTTPS passed; TUN packets to the selected resolver:53 and pinned Google address:443 (counts only) | PENDING |
| Real install and interactive login under TUN; authenticated fresh /usage with usable quota | PENDING |
| ACP task completed with a successful built-in fetch | PENDING |
| Observed the selected running turn's fetch with the second task queued; both failed, queued task never started; private PID namespace returned to pre-application identities and new admission was denied | PENDING |
| Upstream-path outage: detection and reap ms / dropped upstream packets / TUN packets / mixed packets / direct packets / direct DNS packets (last two required 0) | PENDING |
| Abrupt sing-box SIGKILL with active fetch and queued task: observed TUN removal and task failure, all children reaped, new admission denied, direct packets and direct DNS packets both 0 | PENDING |
| IPv4 TUN default-route loss with a physical IPv4 fallback and an intact IPv6 TUN route: both tasks failed, all children reaped, new admission denied, unexpected direct packets and direct DNS packets both 0 | PENDING |
| IPv6 TUN default-route loss with a physical IPv6 fallback and an intact IPv4 TUN route: both tasks failed, all children reaped, new admission denied, unexpected direct packets and direct DNS packets both 0 | PENDING |
| Upstream remained independently running; removing only the outage rule restored reachability; fresh task succeeded and old rows stayed failed. Recovery TUN and upstream packet deltas positive, direct egress and direct DNS counters zero through the fresh fetch | PENDING |
| Recreated container had a different ID; restart retained ID. Enabled settings, saved proxy credential, unlocked login and fresh authenticated /usage recovered on both | PENDING |
| Ordinary Compose service restored after driver exited; final health check passed | PENDING |
