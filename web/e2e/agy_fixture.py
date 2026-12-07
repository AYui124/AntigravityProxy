"""Disposable TLS and command fixtures for the production admin browser flow."""

import asyncio
import ipaddress
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from antigravity_proxy.agy.login_process import open_terminal
from antigravity_proxy.agy.types import CommandResult
from antigravity_proxy.db.models import Administrator, AdminSession
from antigravity_proxy.security.secrets import digest


def https_config(root):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem, private = root / "fixture.pem", root / "key.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return {"ssl_certfile": str(pem), "ssl_keyfile": str(private)}


def configure(app, token):
    lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def fixture(app):
        async with lifespan(app):
            async with app.state.session_factory.begin() as db:
                admin = Administrator(username="fixture", password_hash="unused")
                db.add(admin)
                await db.flush()
                db.add(
                    AdminSession(
                        admin_id=admin.id,
                        token_hash=digest(token),
                        expires_at=datetime.now(UTC).replace(tzinfo=None)
                        + timedelta(hours=1),
                    )
                )

            manager = app.state.agy_manager
            locator = manager.locator
            path = locator.managed_executable
            fixtures = (
                Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "agy"
            )
            marker = locator.paths.cli_home / "login-completed"
            quota_probes = 0

            async def download(url, destination, *, proxy):
                destination.write_bytes(b"fixture only")

            async def run(argv, **kwargs):
                nonlocal quota_probes
                if argv[0] != str(path):
                    await asyncio.sleep(0.5)
                    path.write_bytes(b"fixture only")
                    path.chmod(0o700)
                    return CommandResult(0, "")
                if argv[1:] == ("--version",):
                    return CommandResult(0, "agy 1.2.3")
                if argv[1:] == ("acp", "--help"):
                    return CommandResult(0, "Usage: agy acp [options]")
                if argv[1:] == ("models",):
                    return CommandResult(0, (fixtures / "models.json").read_text())
                if argv[1:] == ("-p", "/usage", "--output-format", "json"):
                    if marker.exists():
                        quota_probes += 1
                        file = (
                            "exhausted.json" if quota_probes == 1 else "restored.json"
                        )
                    else:
                        file = "auth.json"
                    return CommandResult(0, (fixtures / file).read_text())
                return CommandResult(1, "fixture native failure")

            @asynccontextmanager
            async def login(argv, *, env, cwd):
                assert argv[1:] == ("acp", "--login")
                source = (
                    "from pathlib import Path\n"
                    "print('https://accounts.google.com/o/oauth2/auth?state=fixture')\n"
                    "print('Enter code:', flush=True)\n"
                    "if input() != 'fixture-authorization': raise SystemExit(2)\n"
                    "Path('login-completed').touch()\n"
                )
                async with open_terminal(
                    (sys.executable, "-I", "-u", "-c", source), env=env, cwd=cwd
                ) as child:
                    yield child

            manager.downloader = download
            locator._system_candidates = lambda: iter((path,))
            locator.runner = run
            app.state.agy_login.opener = login
            yield

    app.router.lifespan_context = fixture
