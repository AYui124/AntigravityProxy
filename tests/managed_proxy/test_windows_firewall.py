import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID

import pytest

from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy


@pytest.fixture
def rules(tmp_path):
    from antigravity_proxy.managed_proxy.windows_firewall import WindowsGuard

    agy = tmp_path / "agy.exe"
    agy.touch()
    topology = {7: "Wi-Fi", 19: "Ethernet 2", 99: "AntigravityProxy"}
    calls = []
    reaped = []
    verified = VerifiedAgy.capture(agy)
    guard = WindowsGuard(
        lambda: verified,
        lambda: (99, topology.copy()),
        lambda: bool(reaped),
        UUID(int=43),
        lambda op, entries: calls.extend((op, entry) for entry in entries),
    )
    return agy, topology, guard, calls, reaped


@pytest.mark.asyncio
async def test_file_replaced_after_verification_before_first_rule(tmp_path):
    from antigravity_proxy.managed_proxy.windows_firewall import WindowsGuard

    exe = tmp_path / "agy.exe"
    exe.write_bytes(b"verified")
    identity = VerifiedAgy.capture(exe)
    new = tmp_path / "replacement"
    new.write_bytes(b"other")
    new.replace(exe)
    run = Mock()
    guard = WindowsGuard(
        lambda: identity,
        lambda: (8, {8: "TUN", 6: "Ethernet"}),
        lambda: False,
        UUID(int=1),
        run,
    )
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        await guard.install(exe)
    run.assert_not_called()


@pytest.mark.asyncio
async def test_guard_blocks_only_exact_program_on_each_other_interface(rules):
    agy, _, guard, calls, reaped = rules
    await guard.install(agy)
    added = [env for op, env in calls if op == "add"]
    assert [(e["AG_ALIAS"], e["AG_PROGRAM"]) for e in added] == [
        ("Wi-Fi", str(agy)),
        ("Ethernet 2", str(agy)),
    ]
    await guard.install(agy)
    assert sum(op == "add" for op, _ in calls) == 2
    with pytest.raises(ProxyError):
        await guard.remove()
    assert all(op != "remove" for op, _ in calls)
    reaped.append(True)
    await guard.remove()
    assert calls[-1][0] == "remove"


@pytest.mark.parametrize("alias", ["*", "Ethernet[12]", "Wi-Fi\n;whoami", "", "-All"])
@pytest.mark.asyncio
async def test_unrepresentable_interface_rejects_entire_batch(rules, alias):
    agy, topology, guard, calls, _ = rules
    topology[55] = alias
    with pytest.raises(ProxyError):
        await guard.install(agy)
    assert not calls


@pytest.mark.asyncio
async def test_other_program_or_unverified_same_name_never_receives_rules(rules):
    agy, _, guard, calls, _ = rules
    alt = agy.parent / "other" / "agy.exe"
    alt.parent.mkdir()
    alt.touch()
    for candidate in (alt, Path("agy.exe"), agy.with_name("other.exe")):
        with pytest.raises(ProxyError):
            await guard.install(candidate)
    assert not calls


@pytest.mark.parametrize("change", ["add", "rename", "remove"])
@pytest.mark.asyncio
async def test_live_rule_reconciliation_refuses_changed_topology(rules, change):
    agy, topology, guard, calls, _ = rules
    await guard.install(agy)
    previous = calls.copy()
    if change == "add":
        topology[9] = "USB"
    elif change == "rename":
        topology[7] = "Wireless"
    else:
        del topology[19]
    with pytest.raises(ProxyError, match="proxy_lost"):
        await guard.reconcile()
    assert calls == previous


def test_powershell_uses_system_binary_fixed_code_and_discards_output(monkeypatch):
    from antigravity_proxy.managed_proxy import windows_firewall as fw

    system = Path("C:/Windows/System32")
    monkeypatch.setattr(fw, "system_directory", lambda: system)
    run = Mock(return_value=subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(subprocess, "run", run)
    fw.run_rules(
        "add",
        [
            {
                "AG_ALIAS": "Ethernet 2",
                "AG_PROGRAM": "C:/Priv/agy.exe",
                "AG_GROUP": "AntigravityProxy-" + "a" * 32,
                "AG_RULE": "AntigravityProxy-" + "b" * 32,
            }
        ],
    )
    args, kw = run.call_args
    argv = args[0]
    assert argv[0] == str(system / "WindowsPowerShell/v1.0/powershell.exe")
    assert "-NoProfile" in argv and "-NonInteractive" in argv
    cmd = " ".join(argv[argv.index("-Command") + 1 :])
    assert "New-NetFirewallRule" in cmd and "-Direction Outbound" in cmd
    assert "-Action Block" in cmd and "-Program $env:AG_PROGRAM" in cmd
    assert "-InterfaceAlias $env:AG_ALIAS" in cmd and "Ethernet 2" not in cmd
    assert kw["stdout"] == kw["stderr"] == kw["stdin"] == subprocess.DEVNULL
    assert kw["shell"] is False
    run.return_value.returncode = 1
    with pytest.raises(ProxyError, match="^proxy_route_failed$"):
        fw.run_rules("remove", [{"AG_GROUP": "AntigravityProxy-" + "a" * 32}])


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell 5.1 parser")
@pytest.mark.parametrize("operation", ["add", "check", "remove"])
def test_native_parser_accepts_fixed_cmdlets_without_executing_them(
    operation, monkeypatch
):
    from antigravity_proxy.managed_proxy import windows_firewall as fw

    native_run = subprocess.run
    parse = (
        "$tokens=$null; $errors=$null; "
        "$null=[Management.Automation.Language.Parser]::ParseInput("
        "$env:AG_PARSE, [ref]$tokens, [ref]$errors); exit $errors.Count"
    )

    def parse_only(args, **kw):
        kw["env"]["AG_PARSE"] = args[-1]
        return native_run([*args[:-1], parse], **kw)

    monkeypatch.setattr(subprocess, "run", parse_only)
    values = {"AG_GROUP": "AntigravityProxy-" + "a" * 32}
    if operation != "remove":
        values.update(
            AG_RULE="AntigravityProxy-" + "b" * 32,
            AG_ALIAS="Wi-Fi",
            AG_PROGRAM=r"C:\private\agy.exe",
        )
    fw.run_rules(operation, [values])
