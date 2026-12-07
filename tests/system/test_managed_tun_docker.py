"""Opt-in, disposable Linux Docker gate. See deploy/docker/README.md."""

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(
    os.environ.get("ANTIGRAVITY_DESTRUCTIVE_TUN") != "1",
    reason="requires explicitly provisioned Linux Docker outage gate",
)
@pytest.mark.parametrize("profile", ["default", "managed"])
def test_native_docker_network_gate(profile, tmp_path):
    from .managed_tun_host import Gate

    Gate(ROOT, tmp_path, profile).run()
