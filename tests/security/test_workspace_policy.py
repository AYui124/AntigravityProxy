import os
import sys
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest

from antigravity_proxy.services.resources import ResourceError
from antigravity_proxy.services.workspaces import ResolvedWorkspace


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path.resolve() / "workspace"
    cwd = root / "selected"
    cwd.mkdir(parents=True)
    return ResolvedWorkspace("test", "test", root, cwd)


@pytest.fixture
def policy(workspace):
    from antigravity_proxy.security.workspace_policy import WorkspacePolicy

    return WorkspacePolicy(workspace)


def test_default_directory_and_entire_approved_root(policy, workspace):
    assert policy.resolve("note.txt") == workspace.path / "note.txt"
    assert policy.resolve(workspace.root / "sibling.txt") == (
        workspace.root / "sibling.txt"
    )


@pytest.mark.parametrize(
    "path", ["../elsewhere.txt", "child/../note.txt", "missing/note.txt", "", "a\0b"]
)
def test_invalid_relative_target_is_denied(policy, path):
    with pytest.raises(ResourceError, match="workspace_denied"):
        policy.resolve(path)


def test_absolute_sibling_prefix_is_outside_the_root(policy, tmp_path):
    sibling = tmp_path / "workspace-sibling"
    sibling.mkdir()
    with pytest.raises(ResourceError, match="workspace_denied"):
        policy.resolve(sibling / "target.txt")


def test_allows_checks_type_without_mutating_workspace(policy, workspace):
    target = workspace.path / "new.txt"
    assert policy.allows(target, "write") == (sys.platform in {"linux", "win32"})
    assert not target.exists()
    assert not policy.allows(target, "read")
    assert not policy.allows(target, "terminal")
    assert not policy.allows(workspace.path, "delete")
    assert not policy.allows(workspace.path, "write")
    assert policy.allows(workspace.path, "terminal")


def redirect_directory(
    path: Path, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform == "win32":
        from _winapi import CreateJunction

        try:
            CreateJunction(str(target), str(path))
        except PermissionError:
            # The managed Windows runner can forbid new reparse points.
            path.mkdir(exist_ok=True)
            resolve = Path.resolve

            def redirected(candidate, strict=False):
                if candidate == path or candidate.is_relative_to(path):
                    return target / candidate.relative_to(path)
                return resolve(candidate, strict=strict)

            monkeypatch.setattr(Path, "resolve", redirected)
    else:
        path.symlink_to(target, target_is_directory=True)


@pytest.mark.parametrize("replace_selected", [False, True])
def test_directory_redirect_invalidates_prior_decision(
    policy, workspace, tmp_path, replace_selected, monkeypatch
):
    directory = workspace.path if replace_selected else workspace.path / "child"
    directory.mkdir(exist_ok=True)
    target = directory / "note.txt"
    assert policy.allows(target, "write") == (sys.platform in {"linux", "win32"})
    directory.rmdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    redirect_directory(directory, outside, monkeypatch)
    assert not policy.allows(target, "write")
    assert not policy.allows(directory, "terminal")


@pytest.mark.parametrize("replace_workspace_object", [False, True])
def test_approved_root_identity_survives_same_spelling_replacement(
    workspace, replace_workspace_object
):
    from antigravity_proxy.security.workspace_policy import WorkspacePolicy

    assert WorkspacePolicy(workspace).allows(workspace.path, "terminal")
    workspace.root.rename(workspace.root.with_name("original"))
    workspace.path.mkdir(parents=True)
    if replace_workspace_object:
        workspace = replace(workspace, path=workspace.root)
    assert not WorkspacePolicy(workspace).allows(workspace.path, "terminal")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handle disposition")
def test_failed_final_check_rolls_back_exclusive_creation(
    policy, workspace, monkeypatch
):
    from antigravity_proxy.security import workspace_policy

    target = workspace.path / "new.txt"
    inspect = policy._inspect
    original_open = workspace_policy._open_regular
    created = False

    def open_regular(*args, **kwargs):
        nonlocal created
        fd = original_open(*args, **kwargs)
        created = True
        return fd

    def inspect_after_create(path):
        if created:
            raise ResourceError("workspace_denied", 403)
        return inspect(path)

    monkeypatch.setattr(workspace_policy, "_open_regular", open_regular)
    monkeypatch.setattr(policy, "_inspect", inspect_after_create)
    with pytest.raises(ResourceError, match="workspace_denied"):
        with policy.open_file(str(target), write=True):
            pytest.fail("An invalidated creation reached the writer")
    assert created
    assert not target.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handle disposition")
def test_replacement_between_cleanup_check_and_unlink_is_preserved(
    policy, workspace, monkeypatch
):
    from antigravity_proxy.security import workspace_policy

    target = workspace.path / "new.txt"
    incoming = workspace.path / "replacement.txt"
    incoming.write_text("keep me", encoding="utf-8")
    inspect = policy._inspect
    open_regular = workspace_policy._open_regular
    unlink = Path.unlink
    created = False

    def open_then_deny(*args, **kwargs):
        nonlocal created
        fd = open_regular(*args, **kwargs)
        created = True
        return fd

    def fail_final_check(path):
        if created:
            raise ResourceError("workspace_denied", 403)
        return inspect(path)

    def replace_before_unlink(path, *args, **kwargs):
        if path == target:
            path.rename(workspace.path / "denied-original.txt")
            incoming.rename(path)
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(workspace_policy, "_open_regular", open_then_deny)
    monkeypatch.setattr(policy, "_inspect", fail_final_check)
    monkeypatch.setattr(Path, "unlink", replace_before_unlink)
    with pytest.raises(ResourceError, match="workspace_denied"):
        with policy.open_file(str(target), write=True):
            pytest.fail("An invalidated creation reached the writer")
    remaining = incoming if incoming.exists() else target
    assert remaining.exists()
    assert remaining.read_text(encoding="utf-8") == "keep me"
    assert not target.exists()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux openat2 lookup")
def test_rollback_follows_open_parent_after_a_rename(
    policy, workspace, tmp_path, monkeypatch
):
    from antigravity_proxy.security import workspace_policy

    parent = workspace.path / "parent"
    parent.mkdir()
    moved = tmp_path / "moved-parent"
    original_open_regular = workspace_policy._open_regular

    def move_before_unsafe_create(*args, **kwargs):
        parent.rename(moved)
        descriptor = original_open_regular(*args, **kwargs)
        # No named file should be created through a detached parent descriptor.
        if (moved / "new.txt").exists():
            workspace_policy.os.close(descriptor)
            pytest.fail("A detached parent obtained a new entry")
        return descriptor

    monkeypatch.setattr(workspace_policy, "_open_regular", move_before_unsafe_create)
    if create_beneath := getattr(workspace_policy, "_create_beneath", None):

        def move_before_rooted_create(*args, **kwargs):
            parent.rename(moved)
            return create_beneath(*args, **kwargs)

        monkeypatch.setattr(
            workspace_policy, "_create_beneath", move_before_rooted_create
        )
    with pytest.raises(ResourceError, match="workspace_denied"):
        with policy.open_file(str(parent / "new.txt"), write=True):
            pytest.fail("A moved parent reached the writer")
    assert not (moved / "new.txt").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux openat2 lookup")
def test_rooted_create_uses_current_ordinary_in_root_ancestor(
    policy, workspace, monkeypatch
):
    from antigravity_proxy.security import workspace_policy

    parent = workspace.path / "parent"
    parent.mkdir()
    previous = parent.with_name("previous-parent")
    target = parent / "new.txt"
    create_beneath = workspace_policy._create_beneath

    def replace_before_lookup(*args, **kwargs):
        parent.rename(previous)
        parent.mkdir()
        return create_beneath(*args, **kwargs)

    monkeypatch.setattr(workspace_policy, "_create_beneath", replace_before_lookup)
    with policy.open_file(str(target), write=True) as fd:
        os.write(fd, b"created in the current in-root directory")
    assert target.read_bytes() == b"created in the current in-root directory"
    assert not (previous / target.name).exists()


def test_non_linux_posix_launch_passes_a_descriptor_without_dev_fd(
    policy, workspace, monkeypatch
):
    from antigravity_proxy.security import workspace_policy

    location = policy._inspect(workspace.path)
    monkeypatch.setattr(policy, "_inspect", lambda path: location)
    monkeypatch.setattr(workspace_policy, "sys", SimpleNamespace(platform="freebsd14"))

    @contextmanager
    def hold_directories(*args, **kwargs):
        yield 37

    monkeypatch.setattr(workspace_policy, "_hold_directories", hold_directories)
    original_stat = Path.stat

    def forbid_descriptor_path(path, **kwargs):
        if path.as_posix().startswith("/dev/fd/"):
            pytest.fail("Non-Linux POSIX directory descriptors need no path lookup")
        return original_stat(path, **kwargs)

    monkeypatch.setattr(Path, "stat", forbid_descriptor_path)
    with policy.launch_directory(None) as directory:
        assert directory == 37


def test_non_linux_posix_denies_missing_leaf_before_open(
    policy, workspace, monkeypatch
):
    from antigravity_proxy.security import workspace_policy

    target = workspace.path / "new.txt"
    location = policy._inspect(target)
    monkeypatch.setattr(policy, "_inspect", lambda path: location)
    monkeypatch.setattr(workspace_policy, "sys", SimpleNamespace(platform="freebsd14"))

    def forbid_open(*args, **kwargs):
        pytest.fail("Unsupported POSIX platform attempted a missing-leaf open")

    monkeypatch.setattr(workspace_policy, "_hold_directories", forbid_open)
    assert not policy.allows(target, "write")
    with pytest.raises(ResourceError, match="workspace_denied"):
        with policy.open_file(str(target), write=True):
            pytest.fail("Unsupported POSIX platform exposed a new file")
    assert not target.exists()


@pytest.mark.parametrize(
    "value",
    [
        r"D:\Approved\note.txt",
        r"C:\approved\note.txt",
        r"C:\Approved-Sibling\note.txt",
        r"C:note.txt",
        r"\Approved\note.txt",
        r"\\server\share\note.txt",
        r"\\?\C:\Approved\note.txt",
        r"\\.\C:\Approved\note.txt",
        r"C:\Approved\aux.txt",
        r"C:\Approved\note.txt:stream",
        r"C:\Approved\trailing.",
        r"C:\Approved\trailing ",
    ],
)
def test_windows_noncanonical_or_ambiguous_spelling_is_denied(value):
    from antigravity_proxy.security.workspace_policy import _relative_parts

    with pytest.raises(ResourceError, match="workspace_denied"):
        _relative_parts(PureWindowsPath(value), PureWindowsPath(r"C:\Approved"))


def test_windows_drive_letter_and_separators_normalize():
    from antigravity_proxy.security.workspace_policy import _relative_parts

    assert _relative_parts(
        PureWindowsPath("c:/Approved/folder/note.txt"), PureWindowsPath(r"C:\Approved")
    ) == ("folder", "note.txt")
