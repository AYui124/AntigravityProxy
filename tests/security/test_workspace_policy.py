import sys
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
