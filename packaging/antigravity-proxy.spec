from pathlib import Path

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
