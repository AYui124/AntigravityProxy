from hashlib import file_digest
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from antigravity_proxy.managed_proxy.assets import AssetManifest
from antigravity_proxy.managed_proxy.types import ProxyError

root = Path(SPECPATH).parent
managed = root / "src/antigravity_proxy/managed_proxy"
datas = [
    (str(root / "web/dist/index.html"), "web/dist"),
    (str(root / "web/dist/assets/*.js"), "web/dist/assets"),
    (str(root / "web/dist/assets/*.css"), "web/dist/assets"),
    (str(root / "alembic.ini"), "."),
    (str(root / "migrations/env.py"), "migrations"),
    (str(root / "migrations/versions/[0-9]*.py"), "migrations/versions"),
    (str(root / "packaging/managed-proxy-assets.lock.json"),
     "antigravity_proxy/managed_proxy"),
    (str(managed / "windows_firewall.ps1"), "antigravity_proxy/managed_proxy"),
]

# Keep the ZIPs inert in the bundle. The Windows platform verifies and extracts
# ordinary private copies of the helper and driver on managed enable.
try:
    asset_manifest = AssetManifest.load()
    for component in ("sing-box", "wintun"):
        asset = asset_manifest.select(component, "win32", "amd64")
        archive = root / "build/managed-proxy-assets" / asset.url.rsplit("/", 1)[1]
        with archive.open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != asset.archive_sha256:
                raise ValueError
            stream.seek(0)
            with ZipFile(stream) as bundle, bundle.open(asset.member) as member:
                if file_digest(member, "sha256").hexdigest() != asset.sha256:
                    raise ValueError
        datas.append((str(archive), "managed-proxy-assets"))
except (BadZipFile, KeyError, OSError, ProxyError, ValueError):
    raise SystemExit(
        "Managed proxy asset verification failed. Run packaging/windows/build.ps1."
    ) from None

analysis = Analysis(
    [str(root / "packaging/windows/launcher.py")],
    pathex=[str(root / "src")],
    datas=datas,
    # The SQLAlchemy dialect loads its DB-API driver using __import__.
    hiddenimports=["sqlalchemy.dialects.sqlite.aiosqlite", "aiosqlite"],
    excludes=["pytest", "_pytest", "mypy", "ruff", "tkinter"],
)

# PyInstaller emits these bootstrap modules in discovery order. Keep their
# original bytecode and ZIP metadata but make the one-file payload reproducible.
library = Path(workpath) / "base_library.zip"
ordered_library = library.with_suffix(".ordered.zip")
with ZipFile(library) as original, ZipFile(ordered_library, "w") as ordered:
    for name in sorted(original.namelist()):
        ordered.writestr(original.getinfo(name), original.read(name))
ordered_library.replace(library)

exe = EXE(
    PYZ(analysis.pure),
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="AntigravityProxy",
    console=True,
    upx=False,
)
