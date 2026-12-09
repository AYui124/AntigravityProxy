"""Opt in with RUN_MANAGED_TUN_LINUX=1 and an absolute MANAGED_TUN_LINUX_HELPER.

All links, routes, and servers live in two disposable namespaces. The outer
PID namespace also owns the test children if a deadline or assertion fires.
"""

import asyncio
import base64
import json
import os
import shutil
import socketserver
import ssl
import struct
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest

PIN = "198.51.100.5"
TARGET = "203.0.113.12"
DIRECT_TRAP = "203.0.113.99"
DOH = "192.0.2.53"
SCRIPT = Path(__file__).resolve()


@pytest.mark.managed_tun_linux
def test_managed_tun_linux(tmp_path):
    if sys.platform != "linux":
        pytest.skip("requires Linux network, mount and PID namespaces and /dev/net/tun")
    if os.environ.get("RUN_MANAGED_TUN_LINUX") != "1":
        pytest.skip("set RUN_MANAGED_TUN_LINUX=1 to run the isolated namespace test")
    helper = Path(os.environ.get("MANAGED_TUN_LINUX_HELPER", ""))
    if not helper.is_absolute() or not helper.is_file():
        pytest.skip(
            "set MANAGED_TUN_LINUX_HELPER to the installed pinned absolute path"
        )
    info = helper.stat()
    if not info.st_uid or not info.st_gid:
        pytest.skip("helper must be installed with the production non-root uid and gid")
    if not Path("/dev/net/tun").is_char_device():
        pytest.skip("requires /dev/net/tun (Linux character device 10:200)")
    if not all(shutil.which(tool) for tool in ("unshare", "mount")):
        pytest.skip("requires util-linux unshare and mount")
    capabilities = dict(
        line.split(":", 1)
        for line in Path("/proc/self/status").read_text().splitlines()
        if ":" in line
    )
    required = sum(1 << number for number in (0, 6, 7, 12, 21))
    if int(capabilities["CapEff"], 16) & required != required:
        pytest.skip(
            "fixture setup requires CHOWN, SETGID, SETUID, NET_ADMIN and SYS_ADMIN"
        )
    isolation = [
        "unshare",
        "--net",
        "--mount",
        "--propagation",
        "private",
        "--pid",
        "--mount-proc",
        "--fork",
        "--kill-child",
    ]
    if subprocess.run([*isolation, "true"], check=False).returncode:
        pytest.skip(
            "kernel or security profile denies network/mount/PID namespace creation"
        )
    subprocess.run(
        [*isolation, sys.executable, SCRIPT, "lab", tmp_path, helper],
        timeout=60,
        check=True,
    )


def _certificate(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "namespace fixture")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address(DOH))]), False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    pem, private = directory / "fixture.pem", directory / "fixture.key"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(pem, private)
    return tls


class _Doh(BaseHTTPRequestHandler):
    def _answer(self, wire):
        import dns.message
        import dns.rdatatype
        import dns.rrset

        query = dns.message.from_wire(wire)
        (question,) = query.question
        assert question.name.to_text() == "namespace-test.invalid."
        response = dns.message.make_response(query)
        if question.rdtype == dns.rdatatype.A:
            response.answer.append(
                dns.rrset.from_text(question.name, 0, "IN", "A", TARGET)
            )
        self.server.events.append("remote-dns")
        data = response.to_wire()
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self._answer(self.rfile.read(int(self.headers["Content-Length"])))

    def do_GET(self):
        (encoded,) = parse_qs(urlsplit(self.path).query)["dns"]
        self._answer(base64.urlsafe_b64decode(encoded + "==="))

    def log_message(self, *args):
        pass


class _Socks(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        version, count = self.rfile.read(2)
        assert version == 5 and 0 in self.rfile.read(count)
        self.wfile.write(b"\x05\x00")
        assert self.rfile.read(3) == b"\x05\x01\x00"
        kind = self.rfile.read(1)
        if kind == b"\x01":
            dest = str(ip_address(self.rfile.read(4)))
        else:
            assert kind == b"\x03"
            dest = self.rfile.read(self.rfile.read(1)[0]).decode("ascii")
        (port,) = struct.unpack("!H", self.rfile.read(2))
        if (dest, port) == (TARGET, 2345):
            self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
            assert self.rfile.read(4) == b"ping"
            self.server.events.append("proxy-stream")
            self.wfile.write(b"via-socks")
        elif (dest, port) == (DOH, 443):
            self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
            with self.server.tls.wrap_socket(self.connection, server_side=True) as tls:
                _Doh(tls, self.client_address, self.server)
        else:
            if (dest, port) == (DIRECT_TRAP, 2345):
                self.server.events.append("socks-denied")
            self.wfile.write(b"\x05\x05\x00\x01" + bytes(6))


class _DirectTrap(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.events.append("unexpected-direct")
        self.request.sendall(b"leaked")


def _lab(directory, helper):
    from pyroute2 import IPRoute

    # unshare(1) established the outer lab; no mount propagation into the host.
    assert os.getpid() == 1
    resolv = directory / "resolv.conf"
    resolv.write_text("nameserver 8.8.8.8\n")
    subprocess.run(["mount", "--bind", resolv, "/etc/resolv.conf"], check=True)
    with IPRoute() as ipr:
        ipr.link("set", index=1, state="up")
        ipr.addr("add", index=1, address=PIN, prefixlen=32)
        ipr.addr("add", index=1, address=DIRECT_TRAP, prefixlen=32)
        ipr.link("add", ifname="peer0", kind="veth", peer="proxy0")
        (peer,) = ipr.link_lookup(ifname="peer0")
        ipr.addr("add", index=peer, address="198.18.0.1", prefixlen=30)
        ipr.link("set", index=peer, state="up")
    with (
        socketserver.ThreadingTCPServer((PIN, 0), _Socks) as socks,
        socketserver.ThreadingTCPServer((DIRECT_TRAP, 2345), _DirectTrap) as trap,
    ):
        socks.daemon_threads = True
        socks.tls = _certificate(directory)
        socks.events = []
        trap.events = socks.events
        Thread(target=trap.serve_forever, daemon=True).start()
        Thread(target=socks.serve_forever, daemon=True).start()
        command = [
            sys.executable,
            SCRIPT,
            "client",
            directory,
            helper,
            str(socks.server_address[1]),
        ]
        with subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE
        ) as client:
            try:
                assert client.stdout.readline() == b"isolated\n"
                with IPRoute() as ipr:
                    (index,) = ipr.link_lookup(ifname="proxy0")
                    ipr.link("set", index=index, net_ns_pid=client.pid)
                client.stdin.write(b"link\n")
                client.stdin.flush()
                assert client.wait(timeout=40) == 0
            finally:
                if client.poll() is None:
                    client.kill()
        assert {"remote-dns", "proxy-stream", "socks-denied"} <= set(socks.events)
        assert "unexpected-direct" not in socks.events


async def _exercise(directory, helper, port):
    from antigravity_proxy.managed_proxy.platforms.linux import LinuxTunnelPlatform
    from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
    from antigravity_proxy.managed_proxy.sing_box import SecretDocument, SingBoxCompiler
    from antigravity_proxy.managed_proxy.types import ManagedProxyConfig

    adapter = LinuxTunnelPlatform(helper, directory / "platform-state")
    await adapter.preflight()
    config = ManagedProxyConfig(
        enabled=True,
        upstream_host=PIN,
        upstream_port=port,
        remote_dns_url=f"https://{DOH}/dns-query",
    )
    doc = SingBoxCompiler.compile(config, None, (ip_address(PIN),), "linux")
    # Trust only the lab's private DoH CA for the fixture remote endpoint.
    obj = json.loads(doc.to_bytes())
    obj["dns"]["servers"][0]["tls"] = {
        "enabled": True,
        "certificate_path": str(directory / "fixture.pem"),
    }
    files = PrivateRuntimeFiles(directory / "runtime")
    claimed = []
    try:
        async with asyncio.timeout(18):
            async with files.write_config(
                SecretDocument(json.dumps(obj).encode())
            ) as path:
                await adapter.start(path, (ip_address(PIN),), claimed.append)
                await claimed[0].wait_ready()
            await claimed[0].check_ready()
            assert await adapter.dns_probe("namespace-test.invalid") == (
                ip_address(TARGET),
            )
            await adapter.route_probe(ip_address(TARGET), 2345)
            reader, writer = await asyncio.open_connection(TARGET, 2345)
            try:
                writer.write(b"ping")
                await writer.drain()
                assert await reader.readexactly(9) == b"via-socks"
            finally:
                writer.close()
                await writer.wait_closed()
            try:
                async with asyncio.timeout(3):
                    reader, writer = await asyncio.open_connection(DIRECT_TRAP, 2345)
                    try:
                        assert await reader.read(8) == b""
                    finally:
                        writer.close()
                        await writer.wait_closed()
            except (TimeoutError, ConnectionError):
                pass
    finally:
        if claimed:
            await claimed[0].terminate()
        await adapter.stop()


def _client(directory, helper, port):
    from pyroute2 import IPRoute

    os.unshare(os.CLONE_NEWNET)
    print("isolated", flush=True)
    assert sys.stdin.readline() == "link\n"
    with IPRoute() as ipr:
        ipr.link("set", index=1, state="up")
        (peer,) = ipr.link_lookup(ifname="proxy0")
        ipr.addr("add", index=peer, address="198.18.0.2", prefixlen=30)
        ipr.link("set", index=peer, state="up")
        ipr.route("add", dst="default", gateway="198.18.0.1")
    # The privileged launcher prepares the namespace. Exercise the production
    # adapter as the installed helper's owner without CAP_NET_ADMIN.
    info = helper.stat()
    uid, gid = info.st_uid, info.st_gid
    assert uid and gid
    with TemporaryDirectory(dir="/tmp", prefix="managed-tun-client-") as work:
        client_dir = Path(work)
        shutil.copyfile(directory / "fixture.pem", client_dir / "fixture.pem")
        os.chown(client_dir / "fixture.pem", uid, gid)
        os.chown(client_dir, uid, gid)
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
        assert os.getresuid() == (uid, uid, uid) and os.getresgid() == (gid, gid, gid)
        assert not os.getgroups()
        fields = dict(
            line.split(":", 1)
            for line in Path("/proc/self/status").read_text().splitlines()
            if ":" in line
        )
        assert all(
            int(fields[k], 16) & (1 << 12) == 0 for k in ("CapEff", "CapPrm", "CapAmb")
        )
        asyncio.run(_exercise(client_dir, helper, port))


if __name__ == "__main__":
    directory, helper = map(Path, sys.argv[2:4])
    if sys.argv[1] == "lab":
        _lab(directory, helper)
    elif sys.argv[1] == "client":
        _client(directory, helper, int(sys.argv[4]))
