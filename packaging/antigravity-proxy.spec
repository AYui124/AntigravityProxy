from pathlib import Path
from zipfile import ZipFile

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
