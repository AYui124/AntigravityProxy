import sys
from dataclasses import replace
from pathlib import Path, PureWindowsPath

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
    assert policy.allows(target, "write")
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
    assert policy.allows(target, "write")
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


@pytest.mark.skipif(sys.platform == "win32", reason="Windows locks directory renames")
def test_rollback_follows_open_parent_after_a_rename(
    policy, workspace, tmp_path, monkeypatch
):
    from antigravity_proxy.security import workspace_policy

    parent = workspace.path / "parent"
    parent.mkdir()
    moved = tmp_path / "moved-parent"
    original_open = workspace_policy._open_regular

    def move_before_create(*args, **kwargs):
        parent.rename(moved)
        return original_open(*args, **kwargs)

    monkeypatch.setattr(workspace_policy, "_open_regular", move_before_create)
    with pytest.raises(ResourceError, match="workspace_denied"):
        with policy.open_file(str(parent / "new.txt"), write=True):
            pytest.fail("A moved parent reached the writer")
    assert not (moved / "new.txt").exists()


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
