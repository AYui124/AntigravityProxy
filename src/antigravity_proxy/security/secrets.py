import hashlib
import hmac
import os
import secrets
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography.fernet import Fernet


def new_token() -> str:
    return secrets.token_urlsafe(32)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def csrf_token(session_token: str) -> str:
    return hmac.digest(session_token.encode(), b"admin-session-csrf-v1", "sha256").hex()


def valid_csrf(session_token: str, supplied: str) -> bool:
    return secrets.compare_digest(supplied.encode(), csrf_token(session_token).encode())


def totp_cipher(data_dir: Path, *, create: bool = False) -> Fernet:
    # Creation runs under the SQLite setup write transaction. Publish the whole
    # key atomically, including after a crash during the first enrollment.
    directory = data_dir / "secrets"
    path = directory / "totp.key"
    if create and not path.exists():
        directory.mkdir(mode=0o700, exist_ok=True)
        temporary = NamedTemporaryFile(dir=directory, delete=False)
        try:
            with temporary:
                temporary.write(Fernet.generate_key())
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(temporary.name, path)
        finally:
            Path(temporary.name).unlink(missing_ok=True)
    return Fernet(path.read_bytes())
